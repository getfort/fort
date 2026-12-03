//! Start-up, design/06 §3.2 (M08i2): each step logs one line and either succeeds or ends
//! start-up with the exit status its failure maps to. Steps 1–5 are here, 6–10 in `build.rs`,
//! and 11–14 in `serve.rs`.

mod build;
pub(crate) mod bundle;
mod control;
mod keepalive;
pub(crate) mod lock;
mod serve;
#[cfg(test)]
pub(crate) mod tests;

use std::fs::File;
use std::sync::Arc;
use std::sync::Mutex;
use std::time::Instant;

use fort_api::{ApprovalApi, Readiness, ServicesHandle};
use fort_config::DaemonConfig;
use fort_core::Clock;
use fort_core::clock::SystemClock;
use fort_ledger::writer::LedgerWriter;
use fort_openshell::middleware::KeyReload;
use fort_toolhost::container::Docker;
use fort_warden_gate::Gate;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::keys::{self, Owners};
use crate::notify::Notifier;
use crate::tasks::Groups;
use crate::wiring::WiringError;
use crate::wiring::store::{StoreFailure, Stores};

/// `EX_CONFIG`: the configuration, a key or a migration is unusable (OPS-018).
pub(crate) const EX_CONFIG: u8 = 78;
/// `EX_TEMPFAIL`: another `fortd` holds the instance lock.
pub(crate) const EX_TEMPFAIL: u8 = 75;
/// The readiness reason shutdown publishes; once set it is never replaced.
pub(crate) const SHUTTING_DOWN: &str = "shutting_down";

/// The step that stopped start-up, and the exit status it maps to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StartFailure {
    /// The step, for the one error line.
    pub(crate) step: &'static str,
    /// 78 for config, keys or migrations, 75 for a held lock, 1 otherwise.
    pub(crate) exit: u8,
}

impl From<StoreFailure> for StartFailure {
    fn from(f: StoreFailure) -> Self {
        Self {
            step: f.step,
            exit: f.exit,
        }
    }
}

/// One error line for `step`, and exit 1.
pub(crate) fn failed(step: &'static str, error: &dyn std::fmt::Display) -> StartFailure {
    tracing::error!(step, error = %error, "fortd cannot start");
    StartFailure { step, exit: 1 }
}

/// A wiring error: 78 for unusable key material or a wrong host setup (OPS-018), 1 otherwise.
pub(crate) fn wiring_failed(step: &'static str, e: &WiringError) -> StartFailure {
    tracing::error!(step, error = %e, "fortd cannot start");
    let exit = if matches!(e, WiringError::Key { .. } | WiringError::Setup { .. }) {
        EX_CONFIG
    } else {
        1
    };
    StartFailure { step, exit }
}

fn ok(step: &'static str) {
    tracing::info!(step, "start-up step done");
}

/// How the process starts. The binary uses only [`StartOptions::production`]; the in-process
/// tests set their own owners, notify socket and fake Docker.
pub(crate) struct StartOptions {
    /// The owners key and trust files must have (SEC-005).
    pub(crate) owners: Owners,
    /// systemd's notify socket.
    pub(crate) notify: Notifier,
    /// A Docker for the tool host; `None` connects to the real one.
    pub(crate) docker: Option<Arc<dyn Docker>>,
    /// The clock.
    pub(crate) clock: Arc<dyn Clock>,
    /// The watchdog's keep-alive period (`WatchdogSec/2`); `None` runs no watchdog task, as
    /// when systemd set none for this process (OPS-012).
    pub(crate) watchdog: Option<std::time::Duration>,
    /// How long READY waits for the start-up task (the probe cleanup, the reconciler's start and
    /// the tool-container adoption) before it is sent anyway: start-up never fails because of
    /// a runtime or Docker that is down (R97).
    pub(crate) settle: std::time::Duration,
    /// The tool host's health probe; `None` (the binary) is the real network probe. A test
    /// probe replaces it and is never skipped.
    pub(crate) health: Option<Arc<dyn fort_toolhost::HealthProbe>>,
    /// Test only, compiled out of release builds: wraps the policy engine the gate evaluates
    /// with. A wrapper may hold a call or fail an authorisation load (SPA-492); it never
    /// changes a verdict.
    #[cfg(test)]
    pub(crate) engine_wrap: Option<EngineWrap>,
    /// Test only, compiled out of release builds: the ledger writer's timings
    /// (`LedgerWriter::start_with`); `None` is plain `start`.
    #[cfg(test)]
    pub(crate) writer_tuning: Option<fort_ledger::writer::WriterTuning>,
    /// The test-only wrappers of the ledger and checkpoint-head repositories; empty in a
    /// release build (SPA-466).
    pub(crate) seams: crate::wiring::heads::Seams,
    /// Tests dial the gate's JWKS check through this instead of TCP (SPA-467); production has no
    /// such field.
    #[cfg(test)]
    pub(crate) jwks_dial: Option<Arc<dyn fort_openshell::middleware::Dial>>,
}

/// The longest READY waits for the start-up task: well inside `TimeoutStartSec=300`.
pub(crate) const SETTLE: std::time::Duration = std::time::Duration::from_mins(1);

/// Wraps the policy engine (test only).
#[cfg(test)]
pub(crate) type EngineWrap = Arc<
    dyn Fn(Arc<dyn fort_warden_policy::PolicyEngine>) -> Arc<dyn fort_warden_policy::PolicyEngine>
        + Send
        + Sync,
>;

impl StartOptions {
    /// Root-owned trust anchors, fort-owned keys, `$NOTIFY_SOCKET` and the real Docker.
    pub(crate) fn production() -> Option<Self> {
        Some(Self {
            owners: Owners::production()?,
            notify: Notifier::from_env(),
            docker: None,
            clock: Arc::new(SystemClock),
            watchdog: crate::watchdog::interval_from_env(),
            settle: SETTLE,
            health: None,
            #[cfg(test)]
            engine_wrap: None,
            #[cfg(test)]
            writer_tuning: None,
            seams: crate::wiring::heads::Seams::default(),
            #[cfg(test)]
            jwks_dial: None,
        })
    }
}

/// Why `/readyz` is not `Ready` once start-up has finished; the first one set wins.
pub(crate) struct Failures {
    state: Mutex<(bool, bool)>,
    readiness: Arc<watch::Sender<Readiness>>,
}

impl Failures {
    fn new(readiness: Arc<watch::Sender<Readiness>>, reapply: bool, toolhost: bool) -> Self {
        Self {
            state: Mutex::new((reapply, toolhost)),
            readiness,
        }
    }

    fn current(&self) -> Readiness {
        let Ok(s) = self.state.lock() else {
            return Readiness::NotReady("internal");
        };
        match *s {
            (true, _) => Readiness::NotReady("reapply_needed"),
            (false, true) => Readiness::NotReady("toolhost_unavailable"),
            (false, false) => Readiness::Ready,
        }
    }

    /// Step 13: the readiness the failures give. Shutdown's `NotReady("shutting_down")` is
    /// terminal: a repair finishing while ingress drains never makes `/readyz` serving again.
    fn publish(&self) {
        let next = self.current();
        self.readiness.send_if_modified(|r| {
            if *r == Readiness::NotReady(SHUTTING_DOWN) || *r == next {
                return false;
            }
            *r = next;
            true
        });
    }

    /// A repair loaded a bundle and the sandboxes are bound again.
    pub(crate) fn clear_reapply_needed(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.0 = false;
        }
        self.publish();
    }
}

/// A started daemon, handed to `shutdown::run`.
pub(crate) struct Running {
    pub(crate) cfg: Arc<DaemonConfig>,
    pub(crate) owners: Owners,
    pub(crate) groups: Groups,
    pub(crate) gate: Arc<Gate>,
    /// The gate's serve task, awaited at shutdown step 4.
    pub(crate) gate_drained: JoinHandle<()>,
    pub(crate) reload: KeyReload,
    /// The interceptor's handles: its JWT key reload (SIGHUP) and counters.
    pub(crate) interceptor: fort_openshell::interceptor::InterceptorHandles,
    /// The interceptor's guard, flushed once more after its servers drain (ICP-008).
    pub(crate) interceptor_guard: Arc<fort_warden_gate::ControlPlaneGuardImpl>,
    /// The stop switch, for the stops still being persisted at shutdown.
    pub(crate) stops: Arc<fort_warden_approvals::Stops>,
    pub(crate) handle: ServicesHandle,
    pub(crate) approvals: Option<ApprovalApi>,
    pub(crate) writer: Arc<LedgerWriter>,
    /// The checkpoint heads, saved once more at shutdown (SEC-007).
    pub(crate) heads: Arc<crate::wiring::heads::Heads>,
    pub(crate) stores: Stores,
    pub(crate) readiness: Arc<watch::Sender<Readiness>>,
    pub(crate) notify: Notifier,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) started: Instant,
    /// The OIDC key refreshers, aborted with the background group.
    pub(crate) refresh: Vec<JoinHandle<()>>,
    /// Held until exit.
    pub(crate) _lock: File,
    /// Released at READY; kept so nothing stops serving before shutdown.
    pub(crate) _barrier: watch::Sender<bool>,
}

/// Start-up, design/06 §3.2's order. On any failure the serve barrier is dropped unreleased,
/// so nothing bound so far ever serves.
pub(crate) async fn start(
    cfg: Arc<DaemonConfig>,
    opts: StartOptions,
) -> Result<Running, StartFailure> {
    let started = Instant::now();
    // 1. The config hash, logged with the version.
    let config_sha256 = config_hash(&cfg)?;
    log_starting(&config_sha256);
    // 2. The instance lock.
    let lock = lock::acquire(&cfg.daemon.run_dir)?;
    ok("lock");
    // 3. Key owners and modes (SEC-005), then the keys fortd parses itself.
    keys::check(&cfg, opts.owners).map_err(|f| f.into_start("keys"))?;
    let keys = keys::load(&cfg).map_err(|f| f.into_start("keys"))?;
    ok("keys");
    // 4. The stores, migrated behind verified backups (M08i1).
    same_ledger(&cfg)?;
    let migrating = crate::wiring::store::Start {
        notify: opts.notify.clone(),
        clock: opts.clock.clone(),
    };
    let stores = crate::wiring::store::open(&cfg, opts.clock.now(), migrating).await?;
    log_migrated(&stores.migrated);
    ok("stores");
    // 5. The ledger: the start-up check, the clock check, the writer, the key fact.
    let ledger = crate::wiring::ledger::open(
        &cfg,
        &stores,
        &keys.ledger,
        opts.clock.clone(),
        &opts.seams,
        #[cfg(test)]
        opts.writer_tuning,
    )
    .await?;
    ok("ledger");
    // 6–10.
    let built = build::build(build::Inputs {
        cfg: cfg.clone(),
        opts: &opts,
        stores: &stores,
        keys: &keys,
        ledger: &ledger,
    })
    .await?;
    // 11–14.
    serve::serve(serve::Inputs {
        cfg,
        opts,
        stores,
        keys,
        ledger,
        built,
        config_sha256,
        lock,
        started,
    })
    .await
}

fn log_starting(config_sha256: &fort_core::ledger::Hash32) {
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        config_sha256 = %config_sha256,
        "fortd starting"
    );
}

/// `store.ledger_db` must be the ledger `[ledger]` names (M08i1 card note); exit 78 if not.
fn same_ledger(cfg: &DaemonConfig) -> Result<(), StartFailure> {
    if cfg.store.ledger_db == cfg.ledger.path {
        return Ok(());
    }
    tracing::error!(
        store = %cfg.store.ledger_db.display(),
        ledger = %cfg.ledger.path.display(),
        "store.ledger_db and ledger.path name different files"
    );
    Err(StartFailure {
        step: "stores",
        exit: EX_CONFIG,
    })
}

fn config_hash(cfg: &DaemonConfig) -> Result<fort_core::ledger::Hash32, StartFailure> {
    let bytes = fort_ledger::jcs::to_vec(cfg).map_err(|e| failed("config", &e))?;
    Ok(fort_core::ledger::Hash32::from_bytes(
        Sha256::digest(&bytes).into(),
    ))
}

fn log_migrated(outcomes: &[fort_store::sqlite::MigrationOutcome]) {
    for o in outcomes {
        let backup = o.backup.as_deref().map(|p| p.display().to_string());
        tracing::info!(
            db = o.db.name(),
            from = o.from,
            to = o.to,
            backup,
            "database ready"
        );
    }
}
