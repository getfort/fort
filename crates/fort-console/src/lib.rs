//! The operator console (design/17): browser sign-in with authorization code + PKCE, in-memory
//! sessions, and the request guard in front of the API's gRPC-web path (M22a); the listener,
//! TLS, embedded assets and security headers (M22b: `serve`, `assets`, `headers`).
//!
//! The browser never holds an IdP token: fortd keeps them and injects the session's bearer
//! into each API call, which the same `AuthzLayer` as `api.listen` authorises (CON-002,
//! CON-004, CON-009). Every check fails closed (ENF-011). No cookie, code, `state`, nonce,
//! verifier or token is ever logged (SEC-002).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod assets;
mod auth_routes;
pub mod config;
mod grpcweb;
mod guard;
mod headers;
mod idle;
mod idp;
mod local;
mod login;
pub mod metrics;
mod rand;
mod ratelimit;
mod record;
pub mod serve;
mod session;
mod tokens;

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use fort_authn::{Authenticator, OidcSettings};
use fort_config::auth::AuthConfig;
use fort_config::console::ConsoleConfig;
use fort_core::clock::Clock;
use fort_core::ledger::DurableSink;
use hyper::body::{Body as HttpBody, Bytes};
use tokio_util::sync::CancellationToken;
use tonic::body::Body;
use tonic::codegen::http::{self, Method, StatusCode};
use tonic::transport::server::TcpConnectInfo;
use tower::{Service, ServiceExt as _};

pub use config::console_audience;
pub use metrics::ConsoleMetrics;
pub use serve::{
    HEADER_READ_TIMEOUT, IDLE_TIMEOUT, Limits, MAX_CONNECTIONS, Running, load_tls, serve, start,
};

use assets::Assets;
use auth_routes::{AuthState, json_error};
use guard::Guard;
use idp::IdpClient;
use login::PendingLogins;
use record::Recorder;
use session::{SessionStore, StoreParts};
use tokens::TokenChecks;

/// What the console needs (design/17 §2.3).
pub struct ConsoleDeps {
    /// `[console]`.
    pub config: ConsoleConfig,
    /// `[auth]`: the selected issuer's `bearer` and `scopes`.
    pub auth: AuthConfig,
    /// The resolved issuer settings (keys for the ID-token check).
    pub oidc: OidcSettings,
    /// The API's own authenticator chain (callback and refresh checks).
    pub verifier: Arc<dyn Authenticator>,
    /// The ledger, for the `console_*` entries.
    pub ledger: Arc<dyn DurableSink>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The console's metrics.
    pub metrics: Arc<ConsoleMetrics>,
    /// Local sign-in, when `auth.local.enabled` (design/18); `None` keeps every local route
    /// absent.
    pub local: Option<Arc<fort_authn::local::LocalAuth>>,
    /// The local confirmation backend (design/18 §4). With `local` it serves
    /// `GET`/`POST /auth/local/confirm/<id>`; without either, those routes are absent.
    pub confirm: Option<Arc<dyn fort_authn::local::LocalConfirmation>>,
    /// The apply pre-approval confirmation backend (design/18 §4, M08h5). With `local` it serves
    /// `GET`/`POST /auth/local/apply/<id>`; without either, those routes are absent.
    pub apply_confirm: Option<Arc<dyn fort_authn::local::LocalApplyConfirmation>>,
}

/// The API as `api.listen` serves it: `api_routes` inside fort-api's `DeadlineLayer`, built by
/// `bins/fortd`.
pub type ApiService =
    tower::util::BoxCloneService<http::Request<Body>, http::Response<Body>, Infallible>;

/// Why the console cannot start (exit 78).
#[derive(thiserror::Error, Debug)]
pub enum ConsoleError {
    /// CON-006.
    #[error("console.listen {0} is not loopback and no console TLS certificate is configured")]
    PlainNotLoopback(SocketAddr),
    /// `console.public_url` is unusable.
    #[error("console.public_url invalid: {0}")]
    PublicUrl(&'static str),
    /// No issuer to sign in with.
    #[error("no OIDC issuer configured; the console needs one")]
    NoIssuer,
    /// TLS files unusable (M22b).
    #[error("TLS: {0}")]
    Tls(&'static str),
    /// Listener I/O (M22b).
    #[error("I/O: {0}")]
    Io(#[from] std::io::Error),
    /// `console.oidc.client_secret_file` is unusable; the message never holds the secret.
    #[error("console client secret {0}")]
    ClientSecret(String),
    /// The IdP HTTP client cannot be built.
    #[error("console IdP client: {0}")]
    Idp(&'static str),
    /// `[auth]` and the OIDC settings disagree (fort-config should have refused this).
    #[error("console configuration: {0}")]
    ConfigInvalid(&'static str),
    /// `console_listener {started}` could not be recorded, so the listener does not start
    /// (design/17 §6; M22b).
    #[error("console_listener not recorded")]
    Ledger,
}

/// The console's HTTP service: `/auth/*`, the guarded API path, the static files for every
/// other `GET`, and 405 for everything else; §3.8's headers on every answer.
#[derive(Clone)]
pub struct ConsoleService {
    #[cfg(test)]
    auth_state: Arc<AuthState>,
    auth: axum::Router,
    guard: Guard,
    assets: Assets,
    /// Whether the console serves TLS (`console.tls()`): decides HSTS, and `serve` checks it.
    tls: bool,
    recorder: Recorder,
    /// Cancelled when the listener shuts down: ends open API streams with `UNAVAILABLE`.
    streams: CancellationToken,
}

impl std::fmt::Debug for ConsoleService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsoleService").finish_non_exhaustive()
    }
}

/// Builds the console around `api`.
pub fn console_service(deps: ConsoleDeps, api: ApiService) -> Result<ConsoleService, ConsoleError> {
    let resolved = config::resolve(&deps)?;
    let c = &deps.config;
    let timeout = c.oidc.http_timeout.get();
    let (idp, checks) = oidc_checks(&deps, &resolved, timeout)?;
    let recorder = Recorder {
        sink: deps.ledger.clone(),
        clock: deps.clock.clone(),
        metrics: deps.metrics.clone(),
        timeout,
    };
    let sessions = SessionStore::new(StoreParts {
        idle: c.session_idle.get(),
        max: c.session_max.get(),
        capacity: usize::try_from(c.max_sessions).unwrap_or(usize::MAX),
        per_principal: usize::try_from(c.max_sessions_per_principal).unwrap_or(usize::MAX),
        clock: deps.clock.clone(),
        metrics: deps.metrics.clone(),
        recorder: recorder.clone(),
        checks: checks.clone(),
        local: deps.local.clone(),
    });
    let pending_cap = usize::try_from(c.max_pending_logins).unwrap_or(usize::MAX);
    let streams = CancellationToken::new();
    let tls = c.tls();
    let guard = Guard {
        origin: resolved.origin.clone(),
        sessions: sessions.clone(),
        metrics: deps.metrics.clone(),
        clock: deps.clock.clone(),
        api: grpcweb::web_api(api, streams.clone()),
    };
    let auth_state = Arc::new(AuthState {
        pending: PendingLogins::new(pending_cap, deps.clock.clone()),
        login_limit: ratelimit::LoginLimiter::new(c.login_rate_limit, deps.clock.clone()),
        resolved,
        idp,
        sessions,
        checks,
        recorder: recorder.clone(),
        local: deps
            .local
            .map(|auth| local::LocalState::new(auth, pending_cap, deps.clock.clone())),
        confirm: deps.confirm,
        apply_confirm: deps.apply_confirm,
        metrics: deps.metrics,
        clock: deps.clock,
    });
    let auth = auth_routes::router(auth_state.clone());
    Ok(ConsoleService {
        #[cfg(test)]
        auth_state,
        auth,
        guard,
        assets: Assets::embedded(),
        tls,
        recorder,
        streams,
    })
}

/// [`token_checks`] when an issuer is configured; nothing on a local-only console.
#[allow(clippy::type_complexity, reason = "a pair of optional collaborators")]
fn oidc_checks(
    deps: &ConsoleDeps,
    resolved: &config::Resolved,
    timeout: std::time::Duration,
) -> Result<(Option<Arc<IdpClient>>, Option<Arc<TokenChecks>>), ConsoleError> {
    match &resolved.oidc {
        Some(oidc) => {
            let (idp, checks) = token_checks(deps, oidc, timeout)?;
            Ok((Some(idp), Some(checks)))
        }
        None => Ok((None, None)),
    }
}

/// The IdP client and the token checks it backs (§3.1).
fn token_checks(
    deps: &ConsoleDeps,
    resolved: &config::OidcResolved,
    timeout: std::time::Duration,
) -> Result<(Arc<IdpClient>, Arc<TokenChecks>), ConsoleError> {
    let idp = Arc::new(IdpClient::new(
        resolved.settings.issuer.as_str(),
        resolved.settings.allow_insecure_http,
        timeout,
        resolved.client_id.clone(),
        resolved.client_secret.clone(),
    )?);
    let checks = Arc::new(TokenChecks {
        idp: idp.clone(),
        verifier: deps.verifier.clone(),
        oidc: deps.oidc.clone(),
        issuer: resolved.settings.name.clone(),
        client_id: resolved.client_id.clone(),
        bearer: resolved.bearer(),
        clock: deps.clock.clone(),
    });
    Ok((idp, checks))
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = Result<T, Infallible>> + Send>>;

impl<B> Service<http::Request<B>> for ConsoleService
where
    B: HttpBody<Data = Bytes> + Send + 'static,
    B::Error: Into<tonic::codegen::StdError>,
{
    type Response = http::Response<Body>;
    type Error = Infallible;
    type Future = BoxFuture<http::Response<Body>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let req = req.map(Body::new);
        let me = self.clone();
        let tls = self.tls;
        Box::pin(async move {
            let mut resp = me.route(req).await;
            // Every answer, from every route, carries §3.8's headers (CON-005).
            headers::secure(resp.headers_mut(), tls);
            Ok(resp)
        })
    }
}

impl ConsoleService {
    async fn route(self, req: http::Request<Body>) -> http::Response<Body> {
        // Every request comes from a TCP peer the listener recorded; anything else is refused.
        let peer = req
            .extensions()
            .get::<TcpConnectInfo>()
            .and_then(TcpConnectInfo::remote_addr);
        if peer.is_none() {
            return json_error(StatusCode::INTERNAL_SERVER_ERROR, "internal").map(Body::new);
        }
        let path = req.uri().path();
        // §2.2 lists GET and POST routes only; HEAD is refused here, before axum (which answers
        // HEAD for its GET routes) sees `/auth/*` (CON-001).
        if req.method() == Method::HEAD {
            return json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed").map(Body::new);
        }
        if path.starts_with("/auth/") {
            let Ok(resp) = self.auth.oneshot(req).await;
            return resp.map(Body::new);
        }
        // Root-only provisioning (M25d) is never reachable from a browser session: refused
        // before any session, authorisation or forwarding, whoever asks.
        if path.starts_with("/fort.v1.LocalAdminService/") {
            return json_error(StatusCode::NOT_FOUND, "not_found").map(Body::new);
        }
        if req.method() == Method::POST && path.starts_with("/fort.v1.") {
            return self.guard.handle(req).await;
        }
        if req.method() == Method::GET {
            return self.assets.respond(path);
        }
        json_error(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed").map(Body::new)
    }

    /// The service with `assets` instead of the embedded files (tests).
    #[cfg(test)]
    pub(crate) fn with_assets(mut self, assets: Assets) -> Self {
        self.assets = assets;
        self
    }

    /// The service as if `console.tls()` said `tls` (tests of HSTS and `serve`).
    #[cfg(test)]
    pub(crate) fn with_tls(mut self, tls: bool) -> Self {
        self.tls = tls;
        self
    }
}

#[cfg(test)]
mod tests;
