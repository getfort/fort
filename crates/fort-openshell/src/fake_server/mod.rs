//! `FakeOpenShellServer`: a gRPC server answering the `openshell.v1.OpenShell` RPCs that
//! `OpenShellRuntime` calls, the way OpenShell v0.1.5 did in the M0 spike (design/06 §7.1).
//! It speaks operator mTLS on loopback, keeps `request_id` replay, label selectors, policy
//! revisions and watch streams, and calls a configured gateway interceptor exactly as the gateway
//! would. Feature `fake-server` only (M08a). It lives in this crate, not in `fort-testkit`,
//! because the generated OpenShell types are private here (ARC-001; owner decision A on PR
//! #103). Every public item names only std, `fort-core` or external non-OpenShell types, and
//! `fort-testkit::openshell_server` re-exports it.

mod global;
mod hold;
pub(crate) mod interceptor;
pub(crate) mod json;
mod providers;
mod reads;
mod requests;
mod selectors;
mod service;
mod state;
mod tls;
mod watch;

#[cfg(test)]
mod tests_api;
#[cfg(test)]
mod tests_hold;
#[cfg(test)]
mod tests_intercept;
#[cfg(test)]
mod tests_providers;
#[cfg(test)]
mod tests_scripts;
#[cfg(test)]
mod tests_support;
#[cfg(test)]
mod tests_watch;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fort_core::runtime::{PolicyLoadStatus, SandboxPhase};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;
use tonic::transport::Server;
use tonic::transport::server::TcpIncoming;

pub use hold::{Hold, HoldMode};
pub use interceptor::{FakeJwt, InterceptorEndpoint, InterceptorTarget};
pub use tls::FakeCerts;

use crate::pb::openshell::v1;
use state::World;

/// The watch response stream.
pub(crate) type Events =
    Pin<Box<dyn futures_core::Stream<Item = Result<v1::SandboxStreamEvent, tonic::Status>> + Send>>;

/// The fake could not start, or a script named something that does not exist.
#[derive(thiserror::Error, Debug)]
pub enum FakeServerError {
    /// Certificates or TLS configuration.
    #[error("tls: {0}")]
    Tls(String),
    /// The listener.
    #[error("bind: {0}")]
    Bind(String),
    /// The interceptor connection or key.
    #[error("interceptor: {0}")]
    Interceptor(String),
    /// No sandbox, revision or provider by that name.
    #[error("not found: {0}")]
    NotFound(String),
    /// `hold_next` names an RPC the fake cannot hold.
    #[error("cannot hold {0}")]
    Unsupported(String),
}

/// How to start the fake.
#[derive(Clone, Debug, Default)]
pub struct FakeServerOptions {
    /// Interceptors to call; `None` allows every write.
    pub interceptor: Option<InterceptorTarget>,
}

/// One interceptor call, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterceptPhase {
    /// `VALIDATE` sent.
    Validate,
    /// `POST_COMMIT` sent.
    PostCommitStarted,
    /// `POST_COMMIT` answered (absent when the caller went away first).
    PostCommitDone,
}

/// One write the fake received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedRequest {
    /// The RPC, e.g. `CreateSandbox`.
    pub rpc: String,
    /// The workspace it named.
    pub workspace: Option<String>,
    /// The sandbox, workspace or provider name.
    pub name: String,
    /// Its `request_id`.
    pub request_id: String,
    /// Labels sent (RTM-001).
    pub labels: BTreeMap<String, String>,
    /// Annotations sent.
    pub annotations: BTreeMap<String, String>,
    /// Answered from the replay table, with no effect (L-G3).
    pub replayed: bool,
}

/// One policy revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeRevision {
    /// Monotonic per sandbox.
    pub version: u32,
    /// The gateway's hash.
    pub policy_hash: String,
    /// Its load status.
    pub status: PolicyLoadStatus,
    /// The `UpdateConfig` annotations it was stored with (empty for revision 1, L-G1).
    pub provenance: BTreeMap<String, String>,
}

/// One sandbox as the fake holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeSandbox {
    /// Its workspace.
    pub workspace: String,
    /// Its name.
    pub name: String,
    /// OpenShell's id.
    pub id: String,
    /// Labels.
    pub labels: BTreeMap<String, String>,
    /// Annotations.
    pub annotations: BTreeMap<String, String>,
    /// Phase.
    pub phase: SandboxPhase,
    /// In-place restarts.
    pub restart_count: u32,
    /// The revision in force.
    pub current_policy_version: u32,
    /// Every revision, oldest first.
    pub revisions: Vec<FakeRevision>,
}

/// A scripted per-sandbox provider readiness (`GetSandboxProviderStatus`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderReadiness {
    /// Applied.
    Ready,
    /// Not yet.
    Pending,
    /// Held back.
    Withheld,
    /// Failed.
    Failed,
}

/// A scripted credential-refresh outcome (`GetProviderRefreshStatus`).
#[derive(Clone, Copy, Debug)]
pub struct RefreshScript<'a> {
    /// The status string, e.g. `refreshed`, `failed`.
    pub status: &'a str,
    /// The structured recovery action.
    pub recovery: RefreshRecovery,
    /// The failure code, empty when none.
    pub failure_code: &'a str,
}

/// What an operator must do after a failed refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefreshRecovery {
    /// Nothing.
    None,
    /// Retry later.
    Retry,
    /// Re-authorise the credential.
    Reauthorize,
    /// Fix the provider's configuration.
    FixConfiguration,
    /// Investigate.
    Investigate,
}

/// A negotiated extension's kind (`GetGatewayInfo`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtensionKind {
    /// A gateway interceptor.
    GatewayInterceptor,
    /// A supervisor middleware.
    SupervisorMiddleware,
}

pub(crate) struct Shared {
    world: Mutex<World>,
    interceptor: Option<interceptor::Interceptor>,
    /// Requests that carried an `authorization` header.
    authorization: std::sync::atomic::AtomicU64,
    /// Calls held by `hold_next`.
    holds: hold::Holds,
}

/// The running fake; stops when dropped.
pub struct FakeOpenShellServer {
    shared: Arc<Shared>,
    addr: SocketAddr,
    certs: FakeCerts,
    cancel: CancellationToken,
}

impl std::fmt::Debug for FakeOpenShellServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeOpenShellServer")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

mod control;

impl FakeOpenShellServer {
    /// Binds `127.0.0.1:0` with fresh certificates and serves until dropped.
    pub async fn start(opts: FakeServerOptions) -> Result<Self, FakeServerError> {
        // With both rustls back ends compiled into one test binary (the workspace), rustls
        // cannot choose a process default itself; this fake and its clients use aws-lc-rs. An
        // earlier install (by a test or another fake) is kept.
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let certs = FakeCerts::generate()?;
        let cancel = CancellationToken::new();
        let interceptor = match &opts.interceptor {
            Some(t) => Some(interceptor::Interceptor::new(t, &cancel).await?),
            None => None,
        };
        let shared = Arc::new(Shared {
            world: Mutex::new(World::new()),
            interceptor,
            authorization: std::sync::atomic::AtomicU64::new(0),
            holds: hold::Holds::default(),
        });
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|e| FakeServerError::Bind(e.to_string()))?;
        let addr = listener
            .local_addr()
            .map_err(|e| FakeServerError::Bind(e.to_string()))?;
        let router = Server::builder()
            .tls_config(certs.server_tls())
            .map_err(|e| FakeServerError::Tls(e.to_string()))?
            .add_service(v1::open_shell_server::OpenShellServer::new(
                service::Service(Arc::clone(&shared)),
            ));
        let stop = cancel.clone();
        tokio::spawn(async move {
            let _ = router
                .serve_with_incoming_shutdown(TcpIncoming::from(listener), stop.cancelled_owned())
                .await;
        });
        Ok(Self {
            shared,
            addr,
            certs,
            cancel,
        })
    }

    /// `https://127.0.0.1:<port>`; connect with TLS name [`FakeCerts::server_name`].
    pub fn endpoint(&self) -> String {
        format!("https://{}", self.addr)
    }

    /// The certificates (CA, operator and user client pairs).
    pub fn certs(&self) -> &FakeCerts {
        &self.certs
    }

    /// The SPKI PEM to configure a real interceptor with, when a JWT is configured.
    pub fn jwt_public_key_pem(&self) -> Option<String> {
        self.shared
            .interceptor
            .as_ref()
            .and_then(|i| i.public_key_pem().map(str::to_owned))
    }

    /// Stops serving.
    pub fn shutdown(self) {
        self.stop();
    }

    /// Ends every open watch (tonic's graceful shutdown waits for open streams), then stops
    /// serving.
    fn stop(&self) {
        for sbx in self.world().sandboxes.values_mut() {
            sbx.hub.close();
        }
        self.cancel.cancel();
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.shared
            .world
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl Drop for FakeOpenShellServer {
    fn drop(&mut self) {
        self.stop();
    }
}
