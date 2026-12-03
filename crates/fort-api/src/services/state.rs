//! The state the M08h services share (design/06 §3.13, §3.15): one [`Services`] per
//! [`crate::ApiDeps`], so the TCP listener and the admin socket share one apply mutex, one set of
//! flags, one agent hub and one stats cursor.

use crate::drain::Drain;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_core::approval::StopSwitch;
use fort_core::gate::GateRegistry;
use fort_core::identity::PermissionCheck;
use fort_core::ledger::WriterHealthSource;
use fort_core::provider::ProviderProfiles;
use fort_core::runtime::Runtime;
use fort_core::{Clock, OrgId, TimestampMs};
use fort_store::repos::{
    AgentRepo, ApplyStepUpRepo, ApprovalRepo, BundleRepo, IdentityRepo, LedgerRepo, ProjectRepo,
    ProviderRepo, SandboxMapRepo, StopRepo, ToolSecretRepo, ToolServerRepo,
};
use fort_toolhost::forbidden::ForbiddenCache;
use fort_warden_policy::{DnsCheck, PolicyEngine};
use tokio::sync::{Mutex, Notify, watch};
use tokio_util::sync::CancellationToken;
use ulid::Ulid;

use super::agent_feed::AgentEvent;
use super::request_backlog::RequestBacklog;
use super::system_stats::StatsCursor;
use crate::authz::ScopeLookup;
use crate::services::http::{ApiMetrics, Readiness};
use crate::watch::WatchHub;

/// Reports the reconciler's view of the runtime for `GetRuntimeInfo`; `fortd` (M08i)
/// implements it over the reconciler, which `fort-api` may not depend on for this.
pub trait RuntimeStatusSource: Send + Sync {
    /// The current status.
    fn status(&self) -> RuntimeStatus;
}

/// [`RuntimeStatusSource::status`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeStatus {
    /// The gateway answers.
    pub connected: bool,
    /// The last successful contact.
    pub last_contact: Option<TimestampMs>,
    /// The last error, as a fixed text.
    pub last_error: Option<String>,
    /// A global policy (stop all) is in force on the gateway.
    pub global_policy_active: bool,
}

/// The reconciler trigger an apply calls after the gate load (design/06 §3.13 step 13).
/// fort-core's `ReconcileTrigger` can only enqueue one agent.
pub trait ApplyTrigger: Send + Sync {
    /// Every key: projects, tool servers and agents.
    fn enqueue_all(&self);
}

impl ApplyTrigger for fort_reconciler::Handle {
    fn enqueue_all(&self) {
        Self::enqueue_all(self);
    }
}

/// Told after the store commits a change to the set of live projects, before the change
/// answers, so the authorisation set gains or drops the project (design/05 §2.13). fortd passes
/// its `IdentityService`. It never fails: a failed rebuild keeps the previous set, logs an
/// error and refuses handouts (RBAC-012), which denies the new project (fail closed).
#[async_trait::async_trait]
pub trait ProjectSetListener: Send + Sync {
    /// The project set changed.
    async fn project_set_changed(&self);
}

#[async_trait::async_trait]
impl ProjectSetListener for fort_authz::IdentityService {
    async fn project_set_changed(&self) {
        self.rebuild().await;
    }
}

/// What the policy, project, agent and system services run against; fortd's `wiring::api`
/// (M08i) builds it and passes it to [`crate::ApiDeps::with_services`].
#[derive(Clone)]
pub struct ServiceDeps {
    /// The org (single in v0).
    pub org: OrgId,
    /// Bundles, applies and the active bundle.
    pub bundles: Arc<dyn BundleRepo>,
    /// Tool-server rows (the copy in [`crate::ToolApi`] is `None` until M08i).
    pub tool_servers: Arc<dyn ToolServerRepo>,
    /// Projects.
    pub projects: Arc<dyn ProjectRepo>,
    /// Agents.
    pub agents: Arc<dyn AgentRepo>,
    /// Live sandboxes: id, name and policy record, which `AgentRecord` lacks.
    pub sandboxes: Arc<dyn SandboxMapRepo>,
    /// Tool-secret metadata (never values).
    pub tool_secrets: Arc<dyn ToolSecretRepo>,
    /// Registered providers (`NotImplemented` until M10c: an empty catalog).
    pub providers: Arc<dyn ProviderRepo>,
    /// The shipped provider templates; fortd injects `fort-openshell::profiles::Templates`.
    pub profiles: Arc<dyn ProviderProfiles>,
    /// Pending approvals, for `GetStats`.
    pub approvals: Arc<dyn ApprovalRepo>,
    /// The ledger, for `GetStats`.
    pub ledger: Arc<dyn LedgerRepo>,
    /// The ledger writer's health, for `GetStats` (fortd passes its `LedgerWriter`). Required:
    /// every builder chooses its source.
    pub ledger_health: Arc<dyn WriterHealthSource>,
    /// The stop switch (decision A).
    pub stops: Arc<dyn StopSwitch>,
    /// The gate's bundle and agent views.
    pub gate: Arc<dyn GateRegistry>,
    /// The reconciler trigger.
    pub reconcile: Arc<dyn ApplyTrigger>,
    /// Told after a create or an apply commit, so the authorisation set sees the project.
    pub project_set: Arc<dyn ProjectSetListener>,
    /// The forbidden destinations (design/10 §3.10).
    pub forbidden: Arc<ForbiddenCache>,
    /// The policy engine.
    pub engine: Arc<dyn PolicyEngine>,
    /// OpenShell, for `GetRuntimeInfo`.
    pub runtime: Arc<dyn Runtime>,
    /// The reconciler's runtime status.
    pub runtime_status: Arc<dyn RuntimeStatusSource>,
    /// The apply-time hostname check (W0603).
    pub dns: Arc<dyn DnsCheck>,
    /// When fortd started.
    pub boot_time: TimestampMs,
    /// The request records of stop, release and restart, with the outage backlog (owner
    /// decision 7 on #166); fortd passes the same backlog to `ToolSecretApi::new`.
    pub api_requests: Arc<RequestBacklog>,
    /// The stop rows, read by a retried stop to tell a released stop from one lost to a restart
    /// before it was written (M08h2, gate 3 round 3).
    pub stop_records: Arc<dyn StopRepo>,
    /// Principals: the pre-approver of a widening apply is read again just before it is staged
    /// (O1, RBAC-005).
    pub identity: Arc<dyn IdentityRepo>,
}

impl std::fmt::Debug for ServiceDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServiceDeps")
            .field("org", &self.org)
            .finish_non_exhaustive()
    }
}

/// The shared state: the deps, the apply mutex, the flags, the agent hub and the stats cursor.
pub(crate) struct Services {
    pub(crate) deps: ServiceDeps,
    pub(crate) config: Arc<DaemonConfig>,
    pub(crate) scopes: Arc<dyn ScopeLookup>,
    /// Re-reads a watcher's projects on a rescope.
    pub(crate) authz: Arc<dyn PermissionCheck>,
    pub(crate) clock: Arc<dyn Clock>,
    /// The apply step-up proofs `ApplyBundle` spends (O1); `None` refuses every widening apply.
    pub(crate) apply_step_ups: Option<Arc<dyn ApplyStepUpRepo>>,
    /// The local accounts a local approver is read from (M08h5); `None`: none is valid.
    pub(crate) local_accounts: Option<Arc<dyn fort_store::repos::LocalAccountRepo>>,
    /// One apply at a time; locked with `lock_owned`, so a guard can move into a spawned task.
    pub(crate) apply: Arc<Mutex<()>>,
    /// The gate holds the active bundle: set by a successful load, cleared by a failed one.
    policy_loaded: AtomicBool,
    /// Decision F1's spec-hash freshness as two generations: each invalidation (a refresh that
    /// failed, a secret written) bumps `tools_dirty`; a refresh marks fresh the generation it
    /// started from (`tools_clean`). So a refresh that read the old secret version can never mark
    /// a later invalidation fresh (gate 3 round 8).
    tools_dirty: AtomicU64,
    tools_clean: AtomicU64,
    pub(crate) hub: WatchHub<AgentEvent>,
    /// Wakes the agent feed for an immediate scan.
    pub(crate) feed: Notify,
    /// Open `WatchAgents` streams; the feed scans every 1 s while any is open, else every 5 s.
    pub(crate) watchers: AtomicUsize,
    pub(crate) stats: Mutex<StatsCursor>,
    /// fortd's readiness, for `Health`.
    pub(crate) readiness: watch::Receiver<Readiness>,
    /// The router's drain: every detached mutation runs on it (M08i2).
    pub(crate) drain: Drain,
    /// `doctor --probe`'s runner: installed once, after the reconciler exists (M16b).
    pub(crate) probe: std::sync::OnceLock<Arc<crate::probe::ProbeRunner>>,
}

impl std::fmt::Debug for Services {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Services")
            .field("org", &self.deps.org)
            .finish_non_exhaustive()
    }
}

impl Services {
    #[allow(
        clippy::too_many_arguments,
        reason = "one argument per shared ApiDeps field"
    )]
    pub(crate) fn new(
        deps: ServiceDeps,
        config: Arc<DaemonConfig>,
        scopes: Arc<dyn ScopeLookup>,
        authz: Arc<dyn PermissionCheck>,
        clock: Arc<dyn Clock>,
        metrics: Arc<ApiMetrics>,
        readiness: watch::Receiver<Readiness>,
        drain: Drain,
        apply_step_ups: Option<Arc<dyn ApplyStepUpRepo>>,
        local_accounts: Option<Arc<dyn fort_store::repos::LocalAccountRepo>>,
    ) -> Self {
        let api = &config.api;
        let buffer = usize::try_from(api.watch_buffer).unwrap_or(usize::MAX);
        let heartbeat = Duration::from(api.watch_heartbeat);
        let hub = WatchHub::new(buffer, heartbeat, "WatchAgents", metrics);
        Self {
            deps,
            config,
            scopes,
            authz,
            clock,
            apply_step_ups,
            local_accounts,
            apply: Arc::new(Mutex::new(())),
            policy_loaded: AtomicBool::new(false),
            tools_dirty: AtomicU64::new(1),
            tools_clean: AtomicU64::new(0),
            hub,
            feed: Notify::new(),
            watchers: AtomicUsize::new(0),
            stats: Mutex::new(StatsCursor::default()),
            readiness,
            drain,
            probe: std::sync::OnceLock::new(),
        }
    }

    pub(crate) fn policy_loaded(&self) -> bool {
        self.policy_loaded.load(Ordering::SeqCst)
    }

    pub(crate) fn set_policy_loaded(&self, loaded: bool) {
        self.policy_loaded.store(loaded, Ordering::SeqCst);
    }

    pub(crate) fn tools_fresh(&self) -> bool {
        self.tools_clean.load(Ordering::SeqCst) >= self.tools_dirty.load(Ordering::SeqCst)
    }

    /// The generation a refresh starting now covers.
    pub(crate) fn tools_generation(&self) -> u64 {
        self.tools_dirty.load(Ordering::SeqCst)
    }

    /// The stored spec hashes may be stale (a secret written, a refresh failed).
    pub(crate) fn invalidate_tools(&self) {
        self.tools_dirty.fetch_add(1, Ordering::SeqCst);
    }

    /// A refresh that started at generation `g` succeeded.
    pub(crate) fn mark_tools_fresh_at(&self, g: u64) {
        self.tools_clean.fetch_max(g, Ordering::SeqCst);
    }

    /// The boot id shared by `Health` and the resume tokens.
    pub(crate) fn boot(&self) -> Ulid {
        self.hub.boot()
    }
}

/// A cheap handle on the shared services for code outside them: identity writes (M07e) and
/// fortd's start-up (M08i).
#[derive(Clone)]
pub struct ServicesHandle(pub(crate) Arc<Services>);

impl std::fmt::Debug for ServicesHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServicesHandle").finish_non_exhaustive()
    }
}

impl ServicesHandle {
    /// Roles or bindings changed: every open `WatchAgents` re-checks its scope.
    pub fn rescope_watches(&self) {
        self.0.hub.rescope();
    }

    /// fortd's start-up `gate.load_bundle` succeeded. Until then a replay and a no-change
    /// apply answer `PolicyNotLoaded`.
    pub fn mark_policy_loaded(&self) {
        self.0.set_policy_loaded(true);
    }

    /// Installs `doctor --probe`'s runner, built from what only a composed fortd has. The first
    /// call wins; a second returns `false` and changes nothing (a refused replacement is a
    /// bug to log, never a swap). Until then `RunProbe` answers `UNAVAILABLE probe_unavailable`.
    pub fn install_probe_runner(&self, parts: crate::probe::ProbeParts) -> bool {
        let runner = Arc::new(crate::probe::ProbeRunner::new(self.0.clone(), parts));
        self.0.probe.set(runner).is_ok()
    }

    /// Whether the active bundle is loaded: set only after a fully successful `load_bundle`
    /// (the approval rebase included), and cleared after a failed one. fortd's readiness task
    /// waits on it before it clears `reapply_needed` (M08i2).
    pub fn policy_loaded(&self) -> bool {
        self.0.policy_loaded()
    }

    /// fortd's start-up `rehash_tool_servers` succeeded.
    pub fn mark_tools_fresh(&self) {
        self.0.mark_tools_fresh_at(self.0.tools_generation());
    }

    /// Shutdown's first step (design/06 §3.3 step 2): refuse new mutations (`ShuttingDown`), end
    /// every open `WatchAgents` and `GetToolLogs` stream, and wait up to `timeout` for the
    /// mutations already running. Returns how many were still running at the timeout.
    pub async fn drain_mutations(&self, timeout: std::time::Duration) -> usize {
        self.0.drain.drain(timeout).await
    }
}

/// The services' background work.
#[derive(Debug)]
pub struct ServiceTasks;

impl ServiceTasks {
    /// Seeds the agent feed's map from one scan, then runs the feed and the stats baseline
    /// until `cancel`. fortd calls it before serving.
    pub async fn spawn(handle: &ServicesHandle, cancel: CancellationToken) {
        let services = handle.0.clone();
        super::system_stats::baseline(&services).await;
        let feed = super::agent_feed::Feed::seeded(&services).await;
        tokio::spawn(feed.run(services, cancel));
    }
}
