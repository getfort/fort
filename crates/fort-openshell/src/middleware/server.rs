//! The listener: TLS with the gate leaf, stream and message limits, and the drain on shutdown
//! (design/02 §6.2–§6.4).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use fort_config::gate::GateConfig;
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Identity, Server, ServerTlsConfig};

use super::keys::Keys;
use super::service::Service;
use super::{MiddlewareDeps, MiddlewareError};
use crate::beats::{IDLE_TICK, Ticked};
use crate::pb::openshell::middleware::v1::supervisor_middleware_server::SupervisorMiddlewareServer;
use fort_core::Heartbeat;

/// The largest gRPC message decoded (design/02 §6.2); larger is `RESOURCE_EXHAUSTED`.
const MAX_DECODE_BYTES: usize = 5 * 1024 * 1024;

/// What every RPC shares.
pub(crate) struct Shared {
    pub(crate) cfg: GateConfig,
    pub(crate) deps: MiddlewareDeps,
    pub(crate) keys: Arc<Keys>,
    pub(crate) drain: Drain,
}

/// In-flight evaluations, the draining flag, and the closed flag set at the drain cutoff.
#[derive(Default)]
pub(crate) struct Drain {
    draining: AtomicBool,
    closed: AtomicBool,
    inflight: AtomicUsize,
    idle: Notify,
}

/// One in-flight evaluation; dropping it ends it.
pub(crate) struct InFlight<'a>(&'a Drain);

impl Drain {
    /// Counts an evaluation in, or `None` once draining (it is answered `arc_fail_draining`).
    pub(crate) fn enter(&self) -> Option<InFlight<'_>> {
        self.inflight.fetch_add(1, Ordering::SeqCst);
        if self.draining.load(Ordering::SeqCst) {
            self.leave();
            return None;
        }
        Some(InFlight(self))
    }

    /// Past the drain cutoff: an evaluation finishing now answers `arc_fail_draining`, so
    /// nothing is allowed after `gate.drain_timeout` (connection tasks may outlive the server).
    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    fn leave(&self) {
        if self.inflight.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.idle.notify_waiters();
        }
    }

    /// Starts draining and waits until no evaluation is in flight, or `timeout` passes.
    async fn finish(&self, timeout: Duration) {
        self.draining.store(true, Ordering::SeqCst);
        let idle = async {
            loop {
                let notified = self.idle.notified();
                if self.inflight.load(Ordering::SeqCst) == 0 {
                    return;
                }
                notified.await;
            }
        };
        let _ = tokio::time::timeout(timeout, idle).await;
    }
}

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.leave();
    }
}

/// Makes aws-lc-rs the process's rustls provider (already rustls's choice in this workspace).
/// When feature unification enables both backends rustls cannot choose and would panic at the
/// first handshake; an existing default is kept.
pub(crate) fn crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

/// The TLS identity from `gate.tls_cert_path` / `gate.tls_key_path`.
pub(crate) fn tls(cfg: &GateConfig) -> Result<ServerTlsConfig, MiddlewareError> {
    crypto_provider();
    let read = |p: &std::path::Path| {
        std::fs::read(p).map_err(|e| MiddlewareError::Tls(format!("{}: {e}", p.display())))
    };
    let identity = Identity::from_pem(read(&cfg.tls_cert_path)?, read(&cfg.tls_key_path)?);
    Ok(ServerTlsConfig::new().identity(identity))
}

/// The accepted connections, each with `TCP_NODELAY` (ENF-009). `Server::builder()`'s own
/// `tcp_nodelay` applies only to the listeners it binds, never to an incoming stream, so without
/// this every answer waits for the supervisor's delayed ACK: about 40 ms on Linux (SPA-672).
fn incoming(listener: TcpListener) -> TcpIncoming {
    TcpIncoming::from(listener).with_nodelay(Some(true))
}

/// Loads the TLS identity, then returns the server: it serves on `listener` until `shutdown`,
/// then drains: new evaluations are refused `arc_fail_draining` while in-flight ones finish, and
/// `gate.drain_timeout` after `shutdown` the server closes, dropping any connection still open
/// (an evaluation cut off this way never answers, which OpenShell's `fail_closed` turns into a
/// denial; design/02 §6.4).
pub(crate) fn run(
    listener: TcpListener,
    tls: ServerTlsConfig,
    shared: Arc<Shared>,
    accept: Heartbeat,
    shutdown: CancellationToken,
) -> Result<impl Future<Output = Result<(), MiddlewareError>> + Send, MiddlewareError> {
    let max_streams = shared.cfg.grpc.max_concurrent_streams;
    let drain_timeout = shared.cfg.drain_timeout.get();
    let service = SupervisorMiddlewareServer::new(Service(Arc::clone(&shared)))
        .max_decoding_message_size(MAX_DECODE_BYTES);
    let closer = Arc::clone(&shared);
    let graceful = {
        let shutdown = shutdown.clone();
        async move {
            shutdown.cancelled().await;
            shared.drain.finish(drain_timeout).await;
        }
    };
    let serve = Server::builder()
        .tls_config(tls)
        .map_err(|e| MiddlewareError::Tls(e.to_string()))?
        .max_concurrent_streams(max_streams)
        .add_service(service)
        .serve_with_incoming_shutdown(Ticked::new(incoming(listener), accept, IDLE_TICK), graceful);
    // Graceful shutdown waits for open connections without a limit; this bounds it. Dropping the
    // server stops accepting, but connection tasks run on, so the cutoff also closes the drain.
    let cutoff = async move {
        shutdown.cancelled().await;
        tokio::time::sleep(drain_timeout).await;
        closer.drain.closed.store(true, Ordering::SeqCst);
    };
    Ok(async move {
        tokio::select! {
            served = serve => served.map_err(|e| MiddlewareError::Serve(e.to_string())),
            () = cutoff => Ok(()),
        }
    })
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
