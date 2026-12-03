//! The gateway-interceptor shell: `openshell.gateway_interceptor.v1.GatewayInterceptor` on two
//! Unix sockets, `fort` (validate, fail closed) and `fort-audit` (post-commit), translating calls
//! for the injected [`ControlPlaneGuard`] (design/07 §2.5, §3; extension-points §6).
//!
//! Only the gateway user may connect, and every call carries the gateway's extension JWT for
//! that socket (ICP-005). On the validate socket every error denies (ICP-006).

mod audit;
mod auth;
mod dir;
mod json;
mod listener;
mod manifest;
mod profiles;
pub mod routes;
mod service;
#[cfg(feature = "testing")]
pub mod testing;
mod translate;

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use fort_core::control_plane::ControlPlaneGuard;
use fort_core::provider::ProfileCatalogSource;
use fort_core::{Clock, Heartbeat};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::beats::ServerBeats;
use crate::middleware::keys;

/// The `[interceptor]` settings (design/07 §5), validated by fort-config. No `Default`: every
/// value is set explicitly.
#[derive(Clone, Debug)]
pub struct InterceptorConfig {
    /// `[interceptor]`.
    pub interceptor: fort_config::interceptor::InterceptorConfig,
}

/// What fortd injects.
#[derive(Clone)]
pub struct InterceptorDeps {
    /// Decides validate calls and records post-commit ones.
    pub guard: Arc<dyn ControlPlaneGuard>,
    /// Token times.
    pub clock: Arc<dyn Clock>,
    /// The provider-profile catalogue `SnapshotProviderProfiles` serves (design/08 §2.5; E5).
    pub profiles: Arc<dyn ProfileCatalogSource>,
}

/// Which registration a listener serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceRole {
    /// `fort`: `validate`, `fail_closed`.
    Validate,
    /// `fort-audit`: `post_commit`, `fail_open` by OpenShell's rule (extension-points §6).
    Audit,
}

impl InstanceRole {
    /// The registration name the gateway passes.
    pub fn instance_name(self, cfg: &InterceptorConfig) -> &str {
        match self {
            Self::Validate => &cfg.interceptor.instance_name,
            Self::Audit => &cfg.interceptor.audit_instance_name,
        }
    }

    /// The `aud` its tokens carry.
    pub fn audience(self, cfg: &InterceptorConfig) -> String {
        match self {
            Self::Validate => cfg.interceptor.effective_audience(),
            Self::Audit => cfg.interceptor.effective_audit_audience(),
        }
    }

    /// Its socket.
    pub fn socket(self, cfg: &InterceptorConfig) -> &Path {
        match self {
            Self::Validate => &cfg.interceptor.socket,
            Self::Audit => &cfg.interceptor.audit_socket,
        }
    }

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Validate => "validate",
            Self::Audit => "audit",
        }
    }
}

/// The shell's counters.
#[derive(Default)]
pub(crate) struct Stats {
    pub(crate) peer_rejected: AtomicU64,
    pub(crate) auth_refused: AtomicU64,
    pub(crate) validate_errors: AtomicU64,
    pub(crate) guard_timeouts: AtomicU64,
    pub(crate) guard_panics: AtomicU64,
    pub(crate) audit_queued: AtomicU64,
    pub(crate) audit_dropped: AtomicU64,
    pub(crate) audit_malformed: AtomicU64,
    pub(crate) audit_timeouts: AtomicU64,
}

/// The counters at one moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InterceptorStats {
    /// Connections refused for their peer uid (ICP-005).
    pub peer_rejected: u64,
    /// Calls refused for their token (ICP-005).
    pub auth_refused: u64,
    /// Validate calls with an envelope or body that could not be read (denied).
    pub validate_errors: u64,
    /// Validate calls past the handler budget (denied).
    pub guard_timeouts: u64,
    /// Guard tasks that panicked.
    pub guard_panics: u64,
    /// Post-commit events queued.
    pub audit_queued: u64,
    /// Post-commit events dropped (queue full, or left at shutdown).
    pub audit_dropped: u64,
    /// Post-commit calls whose envelope or response could not be read.
    pub audit_malformed: u64,
    /// Post-commit guard calls past the handler budget.
    pub audit_timeouts: u64,
}

/// The two running listeners.
#[derive(Clone)]
pub struct InterceptorHandles {
    stats: Arc<Stats>,
    /// The beats of the validate and the audit socket, for the watchdog (OPS-012).
    beats: [ServerBeats; 2],
    /// The post-commit audit worker's beat, for the watchdog (OPS-012).
    audit_beat: Heartbeat,
    /// The key both verifiers share, and the files it is read from.
    key: auth::SharedKey,
    public_key: PathBuf,
    kid: PathBuf,
}

impl std::fmt::Debug for InterceptorHandles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InterceptorHandles")
            .field("stats", &self.stats())
            .finish()
    }
}

impl InterceptorHandles {
    /// The beats of the validate and the audit socket, for the watchdog (OPS-012).
    pub fn beats(&self) -> [ServerBeats; 2] {
        self.beats.clone()
    }

    /// The post-commit audit worker's beat: it ticks every turn and while idle, and goes stale
    /// when a recording never returns, whatever the socket handlers (which only queue) do.
    pub fn audit_beat(&self) -> Heartbeat {
        self.audit_beat.clone()
    }

    /// Reads `gateway_jwt_public_key` and `gateway_jwt_kid_path` again (fortd's SIGHUP, after
    /// its own SEC-005 check). Only a key that loads replaces the one both instances verify
    /// with; on error the last good key stays in force.
    pub fn reload_keys(&self) -> Result<(), crate::middleware::KeyError> {
        auth::reload(&self.key, &self.public_key, &self.kid)
    }

    /// The counters now.
    pub fn stats(&self) -> InterceptorStats {
        let s = &self.stats;
        let n = |a: &AtomicU64| a.load(Ordering::Relaxed);
        InterceptorStats {
            peer_rejected: n(&s.peer_rejected),
            auth_refused: n(&s.auth_refused),
            validate_errors: n(&s.validate_errors),
            guard_timeouts: n(&s.guard_timeouts),
            guard_panics: n(&s.guard_panics),
            audit_queued: n(&s.audit_queued),
            audit_dropped: n(&s.audit_dropped),
            audit_malformed: n(&s.audit_malformed),
            audit_timeouts: n(&s.audit_timeouts),
        }
    }
}

/// The shell could not start.
#[derive(Debug, thiserror::Error)]
pub enum InterceptorStartError {
    /// A socket could not be bound.
    #[error("bind {path}: {source}")]
    Bind {
        /// The socket path.
        path: PathBuf,
        /// The error.
        source: std::io::Error,
    },
    /// The socket group does not exist.
    #[error("socket group {0} not found")]
    Group(String),
    /// The gateway user does not exist.
    #[error("gateway user {0} not found")]
    GatewayUser(String),
    /// The gateway JWT public key is unusable (why, never the key material).
    #[error("gateway JWT public key: {0}")]
    JwtKey(String),
    /// `require_bundle_signature = true` (ICP-010).
    #[error("require_bundle_signature is not supported in v0")]
    SignatureNotSupported,
    /// A socket's directory is not as design/11 §3.3 says (owner, group, mode) or cannot be
    /// made so. `reason` is a fixed word, never anything read from the path.
    #[error("socket directory {path}: {reason}")]
    SocketDir {
        /// The directory.
        path: PathBuf,
        /// Which rule failed: `owner`, `group`, `mode`, `not_a_directory`, `parent_missing`,
        /// `cannot_create`, `unreadable`, or `no_parent`.
        reason: &'static str,
    },
}

/// Binds both sockets with their final group and mode, then spawns both servers and the
/// post-commit worker on `tracker`. Synchronous, inside the runtime: it returns only when both
/// sockets are bound, so any failure stops fortd from starting. The servers accept nothing until
/// `serve` reads `true` (fortd's serve barrier, released once every listener is bound); if its
/// sender is dropped first, they return without ever serving (M08i2).
pub fn spawn(
    cfg: InterceptorConfig,
    deps: InterceptorDeps,
    shutdown: CancellationToken,
    serve: watch::Receiver<bool>,
    tracker: &TaskTracker,
) -> Result<InterceptorHandles, InterceptorStartError> {
    let c = &cfg.interceptor;
    if c.require_bundle_signature {
        return Err(InterceptorStartError::SignatureNotSupported);
    }
    let key = keys::load(&c.gateway_jwt_public_key, &c.gateway_jwt_kid_path)
        .map_err(|e| InterceptorStartError::JwtKey(e.to_string()))?;
    let key: auth::SharedKey = auth::shared(key);
    let (public_key, kid) = (
        c.gateway_jwt_public_key.clone(),
        c.gateway_jwt_kid_path.clone(),
    );
    let (uid, gid) = listener::resolve(&cfg)?;
    let validate_path = InstanceRole::Validate.socket(&cfg);
    let mode = listener::mode(&c.socket_mode, validate_path)?;
    prepare_dirs(&cfg, gid)?;
    let validate = listener::bind(validate_path, gid, mode)?;
    let audit = listener::bind(InstanceRole::Audit.socket(&cfg), gid, mode)?;
    let stats = Arc::new(Stats::default());
    let (queue, rx) = audit::channel(Arc::clone(&stats));
    let verifier = |role: InstanceRole| verifier(&cfg, &key, role);
    let budget = c.handler_budget.get();
    let shared = Arc::new(service::Shared {
        validate: verifier(InstanceRole::Validate),
        audit: verifier(InstanceRole::Audit),
        guard: Arc::clone(&deps.guard),
        clock: deps.clock,
        profiles: profiles::ProfileCache::new(deps.profiles),
        queue,
        stats: Arc::clone(&stats),
        cfg,
    });
    let beats = [ServerBeats::fresh(), ServerBeats::fresh()];
    let listeners = [
        (InstanceRole::Validate, validate),
        (InstanceRole::Audit, audit),
    ];
    serve_both(
        listeners,
        (&shared, uid, &beats),
        (serve, &shutdown),
        tracker,
    );
    let audit_beat = audit::start(
        rx,
        deps.guard,
        budget,
        Arc::clone(&stats),
        shutdown,
        tracker,
    );
    Ok(InterceptorHandles {
        stats,
        beats,
        audit_beat,
        key,
        public_key,
        kid,
    })
}

/// The directories of both sockets, before anything binds (design/07 §3.10): every existing one
/// is checked first, so a bad one stops start-up before any other is created, then the missing
/// ones are made.
fn prepare_dirs(cfg: &InterceptorConfig, gid: u32) -> Result<(), InterceptorStartError> {
    let mut dirs: Vec<&Path> = Vec::new();
    for role in [InstanceRole::Validate, InstanceRole::Audit] {
        let path = role.socket(cfg);
        let dir = path
            .parent()
            .ok_or_else(|| InterceptorStartError::SocketDir {
                path: path.to_owned(),
                reason: "no_parent",
            })?;
        if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    dirs.iter().try_for_each(|d| dir::validate(d, gid))?;
    dirs.iter().try_for_each(|d| dir::prepare(d, gid))
}

/// Serves each listener once the barrier is released, each with its beats.
fn serve_both(
    listeners: [(InstanceRole, tokio::net::UnixListener); 2],
    (shared, uid, beats): (&Arc<service::Shared>, u32, &[ServerBeats; 2]),
    (serve, shutdown): (watch::Receiver<bool>, &CancellationToken),
    tracker: &TaskTracker,
) {
    for ((role, l), b) in listeners.into_iter().zip(beats.clone()) {
        let (shared, shutdown, mut serve) = (Arc::clone(shared), shutdown.clone(), serve.clone());
        tracker.spawn(async move {
            if released(&mut serve).await {
                listener::serve(role, shared, l, uid, b, shutdown).await;
            }
        });
    }
}

/// The JWT verifier of one role, over the key both roles share.
fn verifier(cfg: &InterceptorConfig, key: &auth::SharedKey, role: InstanceRole) -> auth::Verifier {
    let c = &cfg.interceptor;
    auth::Verifier {
        key: Arc::clone(key),
        issuer: format!("openshell-gateway:{}", c.gateway_id),
        audience: role.audience(cfg),
        leeway: c.jwt_leeway.get(),
        max_lifetime: c.jwt_max_lifetime.get(),
        required: c.require_jwt,
        cache: Mutex::new(VecDeque::new()),
    }
}

/// Waits for the serve barrier: `true` once released, `false` if it can never be.
async fn released(serve: &mut watch::Receiver<bool>) -> bool {
    serve.wait_for(|open| *open).await.is_ok()
}
