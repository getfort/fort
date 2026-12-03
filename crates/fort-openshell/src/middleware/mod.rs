//! The supervisor-middleware shell: `openshell.middleware.v1.SupervisorMiddleware` on
//! `127.0.0.1:7444` (TLS). It verifies the extension JWT, maps `EvaluateHttpRequest` to the
//! neutral `EgressRequest` and answers with the injected [`ToolCallGate`]'s decision
//! (design/02 §2.1–§2.4, §3, §6, §14; extension-points §2).
//!
//! Every error on the request path is a denial with a reason code (ENF-011); only an
//! unauthenticated caller (ENF-014) and a wrong phase are gRPC errors.

mod describe;
mod entry_config;
mod evaluate;
mod jwks;
mod jwks_fetch;
mod jwt;
pub(crate) mod keys;
mod server;
mod service;
#[cfg(feature = "testing")]
pub mod testing;
mod validate;

use std::sync::Arc;

use fort_config::gate::GateConfig;
use fort_core::Heartbeat;
use fort_core::clock::Clock;
use fort_core::gate::{GateRegistry, ToolCallGate};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

pub use jwks::{JwksCheck, JwksError, JwksMonitor, JwksOutcome, JwksSignals};
#[cfg(feature = "testing")]
pub use jwks_fetch::{Dial, Dialing, Duplex};
pub use keys::KeyError;

/// The `[gate]` settings the shell uses (design/02 §9), validated by fort-config: a loopback
/// listener, TLS files, the registration, payload and stream limits, the deadline, the drain
/// timeout and the JWT settings. No `Default`: a listener never starts unchecked by omission.
#[derive(Clone, Debug)]
pub struct MiddlewareConfig {
    /// `[gate]`.
    pub gate: GateConfig,
}

/// What fortd injects.
#[derive(Clone)]
pub struct MiddlewareDeps {
    /// Decides every evaluation.
    pub gate: Arc<dyn ToolCallGate>,
    /// Answers `ValidateConfig`'s deployment check (`GateRegistry::deployment`).
    pub registry: Arc<dyn GateRegistry>,
    /// Token times, key overlaps and request timestamps.
    pub clock: Arc<dyn Clock>,
}

/// The shell failed to start or stopped with an error.
#[derive(Debug, thiserror::Error)]
pub enum MiddlewareError {
    /// The TLS files could not be read or used.
    #[error("gate TLS: {0}")]
    Tls(String),
    /// The JWT key files could not be read or used.
    #[error("gate JWT keys: {0}")]
    Keys(#[from] KeyError),
    /// The listener could not be bound.
    #[error("gate listener {addr}: {source}")]
    Bind {
        /// The address.
        addr: std::net::SocketAddr,
        /// The cause.
        source: std::io::Error,
    },
    /// The server stopped with an error.
    #[error("gate server: {0}")]
    Serve(String),
}

/// The middleware service, built by fortd with the gate it answers for.
pub struct MiddlewareShell {
    cfg: MiddlewareConfig,
    deps: MiddlewareDeps,
    keys: Arc<keys::Keys>,
    /// The accept loop's beat (OPS-012); the gate's decisions are watched in `fort-warden-gate`.
    accept: Heartbeat,
}

/// Re-reads the JWT key files (fortd calls it on SIGHUP); a new key keeps the old one for
/// `gate.jwt.rotation_overlap`.
#[derive(Clone)]
pub struct KeyReload {
    cfg: Arc<GateConfig>,
    clock: Arc<dyn Clock>,
    keys: Arc<keys::Keys>,
}

impl KeyReload {
    /// Reloads; on error the keys in force stay.
    pub fn reload(&self) -> Result<(), KeyError> {
        let jwt = &self.cfg.jwt;
        let key = keys::load(&jwt.public_key_path, &jwt.kid_path)?;
        self.keys
            .reload(key, self.clock.now(), jwt.rotation_overlap.get());
        Ok(())
    }
}

impl MiddlewareShell {
    /// A shell answering with `deps.gate`'s decisions; reads the JWT key files now, so a
    /// missing key stops fortd from starting (design/02 §2.2).
    pub fn new(cfg: MiddlewareConfig, deps: MiddlewareDeps) -> Result<Self, MiddlewareError> {
        let jwt = &cfg.gate.jwt;
        let key = keys::load(&jwt.public_key_path, &jwt.kid_path)?;
        Ok(Self {
            cfg,
            deps,
            keys: Arc::new(keys::Keys::new(key)),
            accept: Heartbeat::ticking(),
        })
    }

    /// The accept loop's progress for the watchdog (OPS-012): ticked from inside the server's
    /// own accept poll, so a stalled loop stops ticking. Take it before `bind` or `start`.
    pub fn accept_beat(&self) -> Heartbeat {
        self.accept.clone()
    }

    /// The handle fortd's SIGHUP calls.
    pub fn key_reload(&self) -> KeyReload {
        KeyReload {
            cfg: Arc::new(self.cfg.gate.clone()),
            clock: Arc::clone(&self.deps.clock),
            keys: Arc::clone(&self.keys),
        }
    }

    /// The gateway JWKS cross-check over this shell's live key set (design/02 §2.4), checking
    /// every `gate.jwt.jwks_check_interval`. Build it before [`Self::start`]; fortd runs it after
    /// `Runtime.info()` first succeeds. It never changes a key or a decision.
    pub fn jwks_monitor(&self, check: JwksCheck) -> JwksMonitor {
        JwksMonitor {
            check,
            keys: Arc::clone(&self.keys),
            clock: Arc::clone(&self.deps.clock),
            interval: self.cfg.gate.jwt.jwks_check_interval.get(),
            signals: Arc::new(JwksSignals::default()),
        }
    }

    /// Binds `gate.listen` and loads the TLS identity now, so a busy port or bad TLS files stop
    /// fortd from starting (design/06 §3.2). The future serves until `shutdown`, then drains
    /// (`gate.drain_timeout`).
    pub fn bind(
        self,
        shutdown: CancellationToken,
    ) -> Result<impl Future<Output = Result<(), MiddlewareError>> + Send, MiddlewareError> {
        let addr = self.cfg.gate.listen;
        let listener = std::net::TcpListener::bind(addr)
            .and_then(|l| {
                l.set_nonblocking(true)?;
                TcpListener::from_std(l)
            })
            .map_err(|source| MiddlewareError::Bind { addr, source })?;
        self.start(listener, shutdown)
    }

    /// As [`Self::bind`], on an already bound listener (tests bind `127.0.0.1:0`).
    pub fn start(
        self,
        listener: TcpListener,
        shutdown: CancellationToken,
    ) -> Result<impl Future<Output = Result<(), MiddlewareError>> + Send, MiddlewareError> {
        let tls = server::tls(&self.cfg.gate)?;
        let shared = Arc::new(server::Shared {
            cfg: self.cfg.gate,
            deps: self.deps,
            keys: self.keys,
            drain: server::Drain::default(),
        });
        server::run(listener, tls, shared, self.accept, shutdown)
    }
}
