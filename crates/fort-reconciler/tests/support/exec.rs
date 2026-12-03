//! `ExecWorld`: the real reconciler (`Reconciler::spawn`) on wrapped fakes, for the executor's
//! tests: [`GatedRuntime`] over `FakeRuntime`, a `RecordingGate` that answers `active()` and
//! `deployment()` from what it was told and logs every registry call into the runtime's event
//! log, as does `RecordingGenerations`, so tests can check the order across the three; a
//! `FakeLedger` the test can fail, and a `TestClock`.

#[path = "create_replay.rs"]
mod create_replay;

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::{GenerationListener, StopChange, StopScope, StopTarget};
use fort_core::gate::{AgentIds, DeploymentState, GateError, GateRegistry, ProbeTap};
use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody};
use fort_core::policy_ir::{CompilerVersion, IrHash, PolicyIr};
use fort_core::provider::{ProviderName, ProviderRegistration};
use fort_core::runtime::{ApplyId, IntentHashes, OpId, ProjectRuntimeSpec, Runtime};
use fort_core::{AgentId, AgentRef, BundleHash, Generation, ProjectId, SandboxId, StopId};
use fort_reconciler::{Handle, QueueKey, Reconciler};
use fort_store::repos::{AgentRepo, RuntimeOpRepo, SandboxMapRepo};
use fort_store::types::{
    AgentRecord, AgentStatus, AgentTransition, RestartRequest, RuntimeOp, SandboxRecord,
};
use fort_testkit::{FakeLedger, RuntimeMethod, TestClock};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

pub use super::faults::FlakyStore;
pub use super::gated::{Event, GatedRuntime, Log};
pub use super::harness::ApplyAgent;
use super::harness::{World, desired_agent};
use super::{at, hashes};

/// The gate's registry, answering from what it was told; every call is logged.
pub struct RecordingGate {
    log: Log,
    active: Mutex<Option<BundleHash>>,
    deployments: Mutex<HashMap<(AgentId, Generation, BundleHash), DeploymentState>>,
    /// The next binds that fail, and with what.
    binds_fail: Mutex<Option<(GateError, u32)>>,
    /// Bound sandboxes: staging on any other fails, as the registry's does.
    bound: Mutex<std::collections::HashSet<SandboxId>>,
}

impl RecordingGate {
    /// The bundle the gate has loaded (`None`: none, or a load still failing).
    pub fn set_active(&self, h: Option<BundleHash>) {
        *self.active.lock().unwrap() = h;
    }

    /// The next `n` binds fail with `e` (`u32::MAX`: every one); each is logged first.
    pub fn fail_binds(&self, e: GateError, n: u32) {
        *self.binds_fail.lock().unwrap() = Some((e, n));
    }

    /// A restart: the staged deployments, which live in memory, are gone.
    pub fn forget_staged(&self) {
        let mut deployments = self.deployments.lock().unwrap();
        deployments.retain(|_, s| *s != DeploymentState::Staged);
        self.bound.lock().unwrap().clear();
    }
}

fn ir(h: BundleHash) -> Arc<PolicyIr> {
    Arc::new(PolicyIr {
        ir_version: 1,
        source_schema_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        bundle_hash: h,
        ir_hash: IrHash::from_bytes([1; 32]),
        projects: BTreeMap::new(),
    })
}

#[async_trait]
impl GateRegistry for RecordingGate {
    async fn load_bundle(
        &self,
        h: BundleHash,
        _: ApplyId,
        _: Arc<PolicyIr>,
        _: Arc<AgentIds>,
    ) -> Result<(), GateError> {
        self.set_active(Some(h));
        Ok(())
    }
    async fn load_probe_bundle(
        &self,
        _: ProjectId,
        _: BundleHash,
        _: Arc<PolicyIr>,
        _: Arc<AgentIds>,
        _: Arc<dyn ProbeTap>,
    ) -> Result<(), GateError> {
        Ok(())
    }
    async fn unload_probe_bundle(&self) {}
    fn active(&self) -> Option<(BundleHash, Arc<PolicyIr>)> {
        self.active.lock().unwrap().map(|h| (h, ir(h)))
    }
    async fn stage_deployment(
        &self,
        a: &AgentRef,
        g: Generation,
        b: BundleHash,
        s: Option<SandboxId>,
    ) -> Result<(), GateError> {
        if s.as_ref()
            .is_some_and(|s| !self.bound.lock().unwrap().contains(s))
        {
            return Err(GateError::UnknownAgent);
        }
        let mut deployments = self.deployments.lock().unwrap();
        deployments
            .entry((a.id, g, b))
            .or_insert(DeploymentState::Staged);
        self.log.push(Event::Stage {
            generation: g,
            bundle: b,
            sandbox: s,
        });
        Ok(())
    }
    async fn bind_sandbox(
        &self,
        s: SandboxId,
        _: AgentId,
        g: Generation,
        b: BundleHash,
    ) -> Result<(), GateError> {
        self.log.push(Event::Bind {
            sandbox: s.clone(),
            generation: g,
            bundle: b,
        });
        match &mut *self.binds_fail.lock().unwrap() {
            Some((e, n)) if *n > 0 => {
                *n = n.saturating_sub(1);
                Err(e.clone())
            }
            _ => {
                self.bound.lock().unwrap().insert(s);
                Ok(())
            }
        }
    }
    async fn commit_deployment(&self, a: AgentId, g: Generation, b: BundleHash) {
        let mut deployments = self.deployments.lock().unwrap();
        deployments.insert((a, g, b), DeploymentState::Live);
        self.log.push(Event::Commit {
            generation: g,
            bundle: b,
        });
    }
    async fn end_sandbox(&self, s: SandboxId) {
        self.log.push(Event::End(s));
    }
    async fn remove_agent(&self, a: AgentId) {
        self.log.push(Event::Remove(a));
    }
    fn deployment(&self, a: AgentId, g: Generation, b: BundleHash) -> DeploymentState {
        let deployments = self.deployments.lock().unwrap();
        let state = deployments.get(&(a, g, b)).copied();
        state.unwrap_or(DeploymentState::NotStaged)
    }
}

/// The approvals book's generation listener, logged.
pub struct RecordingGenerations(Log);

impl GenerationListener for RecordingGenerations {
    fn superseded(&self, a: AgentId, old: Generation) {
        self.0.push(Event::Superseded(a, old));
    }
}

/// The world: [`World`]'s fakes with the wrapped runtime, the recording gate and book, a
/// `FakeLedger` the test can fail, and a `TestClock`.
pub struct ExecWorld {
    pub w: World,
    pub runtime: Arc<GatedRuntime>,
    pub gate: Arc<RecordingGate>,
    pub ledger: FakeLedger,
    pub log: Log,
    /// The reconciler's clock (op ages, windows, backoffs).
    pub clock: Arc<TestClock>,
    /// Installed by [`ExecWorld::flaky`].
    pub flaky: Option<Arc<FlakyStore>>,
}

/// The first apply's bundle.
pub const B1: BundleHash = BundleHash::from_bytes([1; 32]);
/// How long a test waits for anything.
pub const FIVE_S: Duration = Duration::from_secs(5);

impl ExecWorld {
    pub fn new() -> Self {
        let mut w = World::new();
        let log = Log::default();
        let runtime = Arc::new(GatedRuntime::new(w.runtime.as_ref().clone(), log.clone()));
        let gate = Arc::new(RecordingGate {
            log: log.clone(),
            active: Mutex::new(None),
            deployments: Mutex::new(HashMap::new()),
            binds_fail: Mutex::new(None),
            bound: Mutex::default(),
        });
        let ledger = FakeLedger::new();
        let clock = Arc::new(TestClock::new(at(0)));
        w.deps.runtime = w.deps.control.wrap_runtime(runtime.clone());
        w.deps.gate = gate.clone();
        w.deps.generations = Arc::new(RecordingGenerations(log.clone()));
        w.deps.ledger = Arc::new(ledger.clone());
        w.deps.ledger_read = Arc::new(fort_testkit::LedgerReader::new(ledger.clone()));
        w.deps.outbox = Arc::new(fort_testkit::repos::DrainingOutbox {
            store: w.store.clone(),
            ledger: Arc::new(ledger.clone()),
        });
        w.deps.clock = clock.clone();
        Self {
            w,
            runtime,
            gate,
            ledger,
            log,
            clock,
            flaky: None,
        }
    }

    /// The world with a [`FlakyStore`] in front of the agent, sandbox and op repos.
    pub fn flaky() -> Self {
        let mut x = Self::new();
        let flaky = Arc::new(FlakyStore::new(x.w.store.clone()));
        x.w.deps.agents = flaky.clone();
        x.w.deps.sandboxes = flaky.clone();
        x.w.deps.ops = flaky.clone();
        x.flaky = Some(flaky);
        x
    }

    /// The installed [`FlakyStore`].
    pub fn faults(&self) -> &FlakyStore {
        self.flaky.as_deref().expect("ExecWorld::flaky")
    }

    /// A crash and a restart: the running reconciler is cancelled and every task it started
    /// ends; then a new one starts on the same store, runtime and ledger, with nothing in
    /// memory (post-link set, Stop calls, op calls) and the gate's staged set emptied.
    pub async fn restart(&mut self, h: Handle) -> Handle {
        self.prepare_restart(h).await;
        self.spawn()
    }

    /// Initialize real control before workers can choose replay versus verified lookup.
    /// These are observations, never a substitute for the production admission guards.
    pub async fn restart_after_control_observed(&mut self, h: Handle) -> Handle {
        self.prepare_restart(h).await;
        self.w.deps.control.bootstrap(&self.w.deps).unwrap();
        tokio::time::timeout(FIVE_S, self.w.deps.control.ready())
            .await
            .unwrap()
            .unwrap();
        let observed = self.w.deps.control.snapshot();
        assert!(observed.inventory_ready && observed.connected && observed.governed);
        assert_eq!(observed.global_policy_active, Some(false));
        self.spawn()
    }

    /// Exact original deployment metadata, not merely agreement between two empty maps.
    pub async fn assert_original_create(&self, agent: AgentId, op: OpId) {
        let mapped = self.live(agent).await;
        assert_eq!(mapped.last_op_id, op);
        assert_eq!(mapped.generation, Generation::FIRST);
        assert_eq!(mapped.bundle_hash, B1);
        assert_eq!(mapped.hashes, hashes(1, 1));
        let target = super::faults::sref(&mapped);
        let observed = self
            .runtime
            .inner
            .get_agent(&target)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(observed.sandbox, target);
        for (key, expected) in [
            ("fort.io/op-id", op.to_string()),
            (
                "fort.io/bundle-hash",
                super::sha256_annotation(B1.as_bytes()),
            ),
            (
                "fort.io/intent-hash",
                super::sha256_annotation(&hashes(1, 1).intent_hash),
            ),
        ] {
            assert_eq!(observed.annotations.get(key), Some(&expected), "{key}");
        }
    }

    /// Drain the old lifetime before inspecting its journal, without starting new recovery yet.
    pub async fn prepare_restart(&mut self, h: Handle) {
        drop(h);
        self.w.deps.cancel.cancel();
        self.w.deps.tasks.close();
        tokio::time::timeout(FIVE_S, self.w.deps.tasks.wait())
            .await
            .expect("the reconciler's tasks end at shutdown");
        self.w.deps.cancel = CancellationToken::new();
        self.w.deps.control =
            fort_reconciler::control::RestrictionControl::new(self.w.deps.cancel.clone());
        self.w.deps.runtime = self.w.deps.control.wrap_runtime(self.runtime.clone());
        self.w.deps.status = fort_reconciler::RuntimeStatus::new(
            self.w.deps.clock.clone(),
            self.w.deps.control.clone(),
        );
        self.w.deps.tasks = TaskTracker::new();
        self.gate.forget_staged();
    }

    /// Moves the reconciler's clock on.
    pub fn advance(&self, d: Duration) {
        self.clock.advance(d);
    }

    /// Applies `proj/worker` (bundle [`B1`]), with its workspace and provider on the runtime
    /// and the gate loaded with the bundle.
    pub async fn agent(&self) -> AgentRef {
        self.agents(&["worker"]).await.remove(0)
    }

    /// Applies `proj/<name>` for each of `names` (bundle [`B1`]), as [`ExecWorld::agent`].
    pub async fn agents(&self, names: &[&str]) -> Vec<AgentRef> {
        let agents = self.w.agents(names).await;
        let a = &agents[0];
        let spec = ProjectRuntimeSpec {
            id: a.project_id,
            name: a.project_name.clone(),
        };
        let rt = &self.runtime.inner;
        let ws = rt
            .ensure_project(&spec, OpId::from_random([3; 16]))
            .await
            .unwrap();
        let reg = ProviderRegistration {
            name: ProviderName::new("anthropic").unwrap(),
            profile_id: "anthropic".to_owned(),
            labels: BTreeMap::new(),
            credentials: BTreeMap::new(),
            refresh: None,
            request_id: OpId::from_random([4; 16]),
        };
        rt.register_provider(&ws, reg, OpId::from_random([4; 16]))
            .await
            .unwrap();
        self.gate.set_active(Some(B1));
        agents
    }

    /// Apply number `n` (bundle `[n; 32]`): `worker` with `hashes` and `change`; the gate loads
    /// it too.
    pub async fn apply(
        &self,
        n: u8,
        hashes: IntentHashes,
        change: AgentChange,
        sections: Vec<AgentSection>,
    ) {
        self.apply_many(n, vec![("worker", hashes, Some(change), sections)])
            .await;
    }

    /// Apply number `n` (bundle `[n; 32]`) of exactly these agents, each with its hashes,
    /// change and sections; the gate loads it too.
    pub async fn apply_many(&self, n: u8, agents: Vec<ApplyAgent<'_>>) {
        let agents = agents.into_iter().map(desired_agent).collect();
        self.w.apply(n, agents).await;
        self.gate.set_active(Some(BundleHash::from_bytes([n; 32])));
    }

    /// Starts the reconciler.
    pub fn spawn(&self) -> Handle {
        Reconciler::spawn(self.w.deps.clone())
    }

    /// `a`'s row.
    pub async fn row(&self, a: AgentId) -> AgentRecord {
        AgentRepo::get(&*self.w.store, a).await.unwrap().unwrap()
    }

    pub async fn status(&self, a: AgentId) -> AgentStatus {
        self.row(a).await.status
    }

    /// `a`'s live sandbox row.
    pub async fn live(&self, a: AgentId) -> SandboxRecord {
        self.w.store.live_for_agent(a).await.unwrap().unwrap()
    }

    /// Applies `names`, waits until every one runs, and lets the queue go quiet.
    pub async fn running(&self, names: &[&str]) -> (Vec<AgentRef>, Handle) {
        let agents = self.agents(names).await;
        let h = self.spawn();
        for a in &agents {
            self.status_is(&h, a.id, AgentStatus::Running).await;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        (agents, h)
    }

    /// Enqueues `a` until its row is in `s`.
    pub async fn status_is(&self, h: &Handle, a: AgentId, s: AgentStatus) {
        let what = format!("{s:?}");
        self.until(h, QueueKey::Agent(a), &what, async || {
            self.status(a).await == s
        })
        .await;
    }

    /// Waits (never enqueuing) until `a`'s row is in `s` (5 s at most).
    pub async fn settles(&self, a: AgentId, s: AgentStatus) {
        let what = format!("{s:?}");
        within(FIVE_S, &what, async || self.status(a).await == s).await;
    }

    /// Waits until exactly `n` calls of `m` are held at a gate (5 s at most).
    pub async fn held(&self, m: RuntimeMethod, n: usize) {
        let what = format!("{n} {m:?} calls held");
        within(FIVE_S, &what, async || self.runtime.waiting(m) == n).await;
    }

    /// Enqueues `a` until generation `g` runs.
    pub async fn running_at(&self, h: &Handle, a: AgentId, g: u64) {
        let what = format!("generation {g} running");
        self.until(h, QueueKey::Agent(a), &what, async || {
            let r = self.row(a).await;
            r.status == AgentStatus::Running && r.generation == Generation::new(g).ok()
        })
        .await;
    }

    /// Enqueues `key` until `done` holds (5 s at most).
    pub async fn until(&self, h: &Handle, key: QueueKey, what: &str, done: impl AsyncFn() -> bool) {
        let deadline = tokio::time::Instant::now() + FIVE_S;
        loop {
            if done().await {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {what}: {:#?}",
                self.log.all()
            );
            h.enqueue(key);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Lets queued passes run (for checking that something does not happen).
    pub async fn passes(&self, h: &Handle, key: QueueKey, n: u32) {
        for _ in 0..n {
            h.enqueue(key);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The kinds on the agent's stream, in order.
    pub fn kinds(&self, a: AgentId) -> Vec<String> {
        let bodies = self.bodies(StreamRef::Agent(a)).into_iter();
        bodies.map(|b| b.kind().as_str().to_owned()).collect()
    }

    /// The bodies on a stream, in order.
    pub fn bodies(&self, s: StreamRef) -> Vec<EntryBody> {
        self.ledger
            .stream(&s.id())
            .iter()
            .map(|r| r.body().clone())
            .collect()
    }

    pub async fn open_ops(&self) -> Vec<RuntimeOp> {
        self.w.store.open_ops().await.unwrap()
    }

    /// Engages stop number `n` on `scope` and tells subscribers, as the stop switch does; the
    /// caller enqueues the key, as its trigger would.
    pub fn stop(&self, scope: StopScope, n: u128) -> StopId {
        let id = StopId::from_ulid(ulid::Ulid::from_parts(7, n));
        *self.w.stops.0.lock().unwrap() = Some(scope);
        let target = stop_target(scope);
        let _ = self.w.stops.1.send(StopChange::Stopped {
            target,
            stop_id: id,
        });
        id
    }

    /// Releases the stop on `scope`.
    pub fn release(&self, scope: StopScope) {
        *self.w.stops.0.lock().unwrap() = None;
        let target = stop_target(scope);
        let _ = self.w.stops.1.send(StopChange::Released { target });
    }

    /// The runtime key (`workspace/name`) of `a`'s live sandbox.
    pub async fn sandbox_key(&self, a: AgentId) -> String {
        let s = self.live(a).await;
        format!("{}/{}", s.workspace.as_str(), s.name.as_str())
    }

    /// Moves `a`'s row to `status` with `reason` and `restart` (a test's stand-in for an
    /// earlier history), keeping everything else.
    pub async fn force(
        &self,
        a: AgentId,
        status: AgentStatus,
        reason: &str,
        restart: Option<RestartRequest>,
    ) {
        loop {
            let r = self.row(a).await;
            let t = AgentTransition {
                id: a,
                expected_status: r.status,
                expected_generation: r.generation,
                status,
                status_reason: reason.to_owned(),
                failure_count: r.failure_count,
                failure_window_start: r.failure_window_start,
                next_attempt_at: r.next_attempt_at,
                restart_request: restart.clone(),
                read_restart: r.restart_request.as_ref().map(|q| q.request_id),
                read_deployment: None,
                last_restart_count: r.last_restart_count,
                stable_restart_count: None,
                stable_since: None,
                now: at(0),
            };
            if AgentRepo::transition(&*self.w.store, t).await.is_ok() {
                return;
            }
        }
    }
}

/// Project `proj`'s row.
pub async fn project(x: &ExecWorld) -> fort_store::types::Project {
    use fort_store::repos::ProjectRepo;
    let org = fort_core::OrgId::default();
    ProjectRepo::resolve(&*x.w.store, &org, "proj")
        .await
        .unwrap()
        .unwrap()
}

fn stop_target(scope: StopScope) -> StopTarget {
    match scope {
        StopScope::Agent(a) => StopTarget::Agent(a),
        StopScope::All => StopTarget::All,
    }
}

/// A network change for `name` (intent `hashes(1, 2)`), for [`ExecWorld::apply_many`].
pub fn network_change(name: &str) -> ApplyAgent<'_> {
    let change = Some(AgentChange::Changed);
    (name, hashes(1, 2), change, vec![AgentSection::Network])
}

/// Polls `done` (real time) until it holds; panics after `limit`. Never enqueues anything.
pub async fn within(limit: Duration, what: &str, done: impl AsyncFn() -> bool) {
    let deadline = tokio::time::Instant::now() + limit;
    while !done().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what}: not within {limit:?}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
