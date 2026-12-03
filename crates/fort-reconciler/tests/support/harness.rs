//! A reconciler world on the testkit fakes: `FakeStore`, `FakeRuntime`, a scriptable stop
//! switch and tool host, and inert gate and approvals stubs. `World::agent` applies one agent
//! and readies its project; `World::deploy` creates its sandbox on the runtime and links it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::approval::{
    GenerationListener, StopChange, StopError, StopOutcome, StopReason, StopScope, StopSwitch,
    StopTarget, StopVia,
};
use fort_core::gate::{AgentIds, GateError, GateRegistry, ProbeTap};
use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::policy_ir::{AgentKey, AgentName, CompilerVersion, IrHash, PolicyIr, ProjectName};
use fort_core::runtime::{
    AgentDeployment, ApplyId, IntentHashes, OpId, ProjectRuntimeSpec, ProjectState, Runtime,
    SandboxIndex, SandboxRef,
};
use fort_core::toolhost::{ToolServerId, ToolServerName, ToolServerStatus};
use fort_core::{
    ActorRef, AgentId, AgentRef, BundleHash, EngineId, Generation, OrgId, ProjectId, SandboxId,
};
use fort_reconciler::{ReconcilerConfig, ReconcilerDeps};
use fort_store::repos::{AgentRepo, BundleRepo, ProjectRepo, SandboxMapRepo};
use fort_store::types::{
    AgentStatus, BeginGeneration, CommitApply, Desired, DesiredAgent, DesiredProject,
    DesiredToolServer, LinkSandbox, RecordPolicy, StageApply, StoredBundle,
};
use fort_testkit::{FakeLedger, FakeRuntime, FakeStore, TestClock};
use fort_toolhost::{EndpointLookup, ToolHost, ToolHostError, ToolServerSpec};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{at, hashes, intent, spec_json};

/// A gate registry that accepts everything (the planner never calls it).
pub struct NoGate;
#[async_trait]
impl GateRegistry for NoGate {
    async fn load_bundle(
        &self,
        _: BundleHash,
        _: ApplyId,
        _: Arc<PolicyIr>,
        _: Arc<AgentIds>,
    ) -> Result<(), GateError> {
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
        None
    }
    async fn stage_deployment(
        &self,
        _: &AgentRef,
        _: Generation,
        _: BundleHash,
        _: Option<SandboxId>,
    ) -> Result<(), GateError> {
        Ok(())
    }
    async fn bind_sandbox(
        &self,
        _: SandboxId,
        _: AgentId,
        _: Generation,
        _: BundleHash,
    ) -> Result<(), GateError> {
        Ok(())
    }
    async fn commit_deployment(&self, _: AgentId, _: Generation, _: BundleHash) {}
    async fn end_sandbox(&self, _: SandboxId) {}
    async fn remove_agent(&self, _: AgentId) {}
}

/// Ignores superseded generations.
pub struct NoGenerations;
impl GenerationListener for NoGenerations {
    fn superseded(&self, _: AgentId, _: Generation) {}
}

/// A tool host whose statuses the test sets; it never starts or removes anything.
#[derive(Default)]
pub struct Host(pub Mutex<HashMap<ToolServerId, ToolServerStatus>>);
#[async_trait]
impl ToolHost for Host {
    async fn ensure(&self, _: &ToolServerSpec) -> Result<ToolServerStatus, ToolHostError> {
        Err(ToolHostError::DockerUnavailable)
    }
    async fn remove(&self, _: &ToolServerId) -> Result<(), ToolHostError> {
        Ok(())
    }
    async fn status(&self, id: &ToolServerId) -> Option<ToolServerStatus> {
        self.0.lock().unwrap().get(id).cloned()
    }
    async fn adopt(&self, _: &[ToolServerSpec]) -> Result<Vec<ToolServerStatus>, ToolHostError> {
        Ok(Vec::new())
    }
    fn endpoint(&self, _: &ProjectId, _: &ToolServerName) -> EndpointLookup {
        EndpointLookup::Unknown
    }
    fn subscribe(&self) -> broadcast::Receiver<ToolServerStatus> {
        broadcast::channel(1).1
    }
}

/// A stop switch whose covering stop the test sets (`All`, or one agent's), and whose events
/// the test broadcasts on `.1`.
pub struct Stops(
    pub Mutex<Option<StopScope>>,
    pub broadcast::Sender<StopChange>,
);

impl Default for Stops {
    fn default() -> Self {
        Self(Mutex::new(None), broadcast::channel(64).0)
    }
}
#[async_trait]
impl StopSwitch for Stops {
    async fn stop(
        &self,
        _: StopTarget,
        _: &ActorRef,
        _: StopVia,
        _: Option<&StopReason>,
    ) -> Result<StopOutcome, StopError> {
        Err(StopError::Internal)
    }
    async fn release(
        &self,
        _: StopTarget,
        _: &ActorRef,
        _: Option<&StopReason>,
    ) -> Result<u32, StopError> {
        Err(StopError::Internal)
    }
    fn is_stopped(&self, a: AgentId) -> Option<StopScope> {
        match *self.0.lock().unwrap() {
            Some(StopScope::Agent(x)) if x != a => None,
            scope => scope,
        }
    }
    fn subscribe(&self) -> broadcast::Receiver<StopChange> {
        self.1.subscribe()
    }
}

/// The deps and handles to every fake.
pub struct World {
    pub deps: ReconcilerDeps,
    pub store: Arc<FakeStore>,
    pub runtime: Arc<FakeRuntime>,
    pub host: Arc<Host>,
    pub stops: Arc<Stops>,
}

impl World {
    pub fn new() -> Self {
        let clock = Arc::new(TestClock::new(at(0)));
        let store = Arc::new(FakeStore::new());
        let runtime = Arc::new(FakeRuntime::new(clock.clone()));
        let (host, stops) = (Arc::new(Host::default()), Arc::new(Stops::default()));
        let cancel = CancellationToken::new();
        let control = fort_reconciler::control::RestrictionControl::new(cancel.clone());
        let ledger = FakeLedger::new();
        let deps = ReconcilerDeps {
            config: ReconcilerConfig::default(),
            runtime: control.wrap_runtime(runtime.clone()),
            status: fort_reconciler::RuntimeStatus::new(clock.clone(), control.clone()),
            control,
            probes: store.clone(),
            toolhost: host.clone(),
            gate: Arc::new(NoGate),
            generations: Arc::new(NoGenerations),
            ledger: Arc::new(ledger.clone()),
            ledger_read: Arc::new(fort_testkit::LedgerReader::new(ledger.clone())),
            projects: store.clone(),
            agents: store.clone(),
            sandboxes: store.clone(),
            ops: store.clone(),
            tool_servers: store.clone(),
            stops: stops.clone(),
            providers: store.clone(),
            bundles: store.clone(),
            sandbox_index: Arc::new(SandboxIndex::new()),
            stop_records: store.clone(),
            outbox: Arc::new(fort_testkit::repos::DrainingOutbox {
                store: store.clone(),
                ledger: Arc::new(ledger.clone()),
            }),
            // The fake runtime's own version, which it labels every sandbox with.
            expected_runtime_version: "0.1.9".to_owned(),
            clock,
            tasks: TaskTracker::new(),
            cancel,
        };
        Self {
            deps,
            store,
            runtime,
            host,
            stops,
        }
    }

    /// Applies agent `proj/worker` with a real spec and marks its project's workspace ready.
    pub async fn agent(&self) -> AgentRef {
        self.agents(&["worker"]).await.remove(0)
    }

    /// Applies agents `proj/<name>` (bundle `[1; 32]`) with real specs and marks their
    /// project's workspace ready; in `names` order.
    pub async fn agents(&self, names: &[&str]) -> Vec<AgentRef> {
        let added = names.iter().map(|name| {
            let change = Some(AgentChange::Added);
            desired_agent((name, hashes(1, 1), change, vec![AgentSection::Static]))
        });
        let ids = self.apply(1, added.collect()).await;
        let refs: Vec<AgentRef> = names.iter().map(|n| ids[&agent_key(n)].clone()).collect();
        self.store
            .set_state(refs[0].project_id, ProjectState::Ready, "", at(0))
            .await
            .unwrap();
        refs
    }

    /// Commits apply number `n` (bundle `[n; 32]`, over the active one) of exactly `agents`,
    /// in project `proj`.
    pub async fn apply(&self, n: u8, agents: Vec<DesiredAgent>) -> AgentIds {
        self.apply_with(n, Desired::Present, agents).await
    }

    /// [`World::apply`], with project `proj` desired as `project`.
    pub async fn apply_with(&self, n: u8, project: Desired, agents: Vec<DesiredAgent>) -> AgentIds {
        self.commit(n, project, agents, Vec::new()).await
    }

    /// [`World::apply_with`], also declaring `tool_servers`.
    pub async fn commit(
        &self,
        n: u8,
        project: Desired,
        agents: Vec<DesiredAgent>,
        tool_servers: Vec<DesiredToolServer>,
    ) -> AgentIds {
        let s = &*self.store;
        let apply_id = ApplyId::from_ulid(ulid::Ulid::from_parts(9, u128::from(n)));
        let active = s.active(&OrgId::default()).await.unwrap();
        let bundle = StoredBundle {
            hash: BundleHash::from_bytes([n; 32]),
            ir_hash: IrHash::from_bytes([n; 32]),
            schema_version: 1,
            ir_version: 1,
            compiler_version: CompilerVersion::new("0.1.0").unwrap(),
            engine_id: EngineId::new("cedar@4.14.0").unwrap(),
            source_tar: vec![n],
            ir_json: "{}".to_owned(),
            cedar_schema: String::new(),
            cedar_policies: String::new(),
            created_at: at(0),
            created_by: ActorRef::system(),
        };
        let stage = StageApply {
            apply_id,
            org_id: OrgId::default(),
            bundle,
            expected_active: active.map(|a| a.bundle_hash),
            applied_by: ActorRef::system(),
            request_id: None,
            diff_json: "{}".to_owned(),
            diff_version: 1,
            now: at(0),
            step_up_use: None,
        };
        s.stage_apply(stage).await.unwrap();
        let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
        let record = LedgerDraft::new(
            StreamId::new("system").unwrap(),
            at(0),
            Actor::System {},
            None,
            body,
        )
        .unwrap();
        let commit = CommitApply {
            apply_id,
            org_id: OrgId::default(),
            projects: vec![DesiredProject {
                name: ProjectName::new("proj").unwrap(),
                desired: project,
            }],
            agents,
            tool_servers,
            labels: vec![],
            record,
            now: at(0),
        };
        s.commit_apply(commit).await.unwrap().1
    }

    /// Creates `a`'s generation-1 sandbox on the runtime, links it and records its policy.
    pub async fn deploy(&self, a: &AgentRef) -> SandboxRef {
        let s = &*self.store;
        let spec = ProjectRuntimeSpec {
            id: a.project_id,
            name: a.project_name.clone(),
        };
        let ws = self
            .runtime
            .ensure_project(&spec, OpId::from_random([1; 16]))
            .await
            .unwrap();
        let dep = AgentDeployment {
            agent: a.clone(),
            generation: Generation::FIRST,
            bundle_hash: BundleHash::from_bytes([1; 32]),
            intent: intent("proj", "worker"),
            hashes: hashes(1, 1),
            applied_by: ActorRef::system(),
            apply_id: ApplyId::from_ulid(ulid::Ulid::from_parts(9, 1)),
        };
        let op = OpId::from_random([2; 16]);
        let obs = self.runtime.create_agent(&dep, &ws, op).await.unwrap();
        self.runtime.tick();
        let rev = self
            .runtime
            .policy_status(&obs.sandbox)
            .await
            .unwrap()
            .latest;
        let name = obs.sandbox.name.clone();
        let begin = BeginGeneration {
            id: a.id,
            expected_status: AgentStatus::Pending,
            expected_generation: None,
            op,
            target: name.clone(),
            payload_digest: [0; 32],
            now: at(0),
        };
        let (rec, _) = s.begin_generation(begin).await.unwrap();
        let sandbox_id = obs.sandbox.id.clone().unwrap();
        let link = LinkSandbox {
            sandbox_id: sandbox_id.clone(),
            agent_id: a.id,
            generation: Generation::FIRST,
            name,
            workspace: ws,
            bundle_hash: rec.bundle_hash,
            hashes: rec.hashes,
            op,
            adopted: false,
            agent_status: AgentStatus::Running,
            now: at(0),
        };
        s.link(link).await.unwrap();
        let policy = RecordPolicy {
            sandbox_id,
            policy_version: u64::from(rev.version),
            policy_hash: rev.policy_hash,
            bundle_hash: rec.bundle_hash,
            hashes: rec.hashes,
            op,
            now: at(0),
        };
        s.record_policy(policy).await.unwrap();
        obs.sandbox
    }
}

/// `proj/<name>`.
pub fn agent_key(name: &str) -> AgentKey {
    AgentKey {
        project: ProjectName::new("proj").unwrap(),
        agent: AgentName::new(name).unwrap(),
    }
}

/// One agent of an apply: name, intent hashes, change and changed sections.
pub type ApplyAgent<'a> = (
    &'a str,
    IntentHashes,
    Option<AgentChange>,
    Vec<AgentSection>,
);

/// Agent `proj/<name>` with a real spec, for an apply.
pub fn desired_agent((name, hashes, change, sections): ApplyAgent<'_>) -> DesiredAgent {
    DesiredAgent {
        key: agent_key(name),
        image: super::image().parse().unwrap(),
        spec_json: spec_json("proj", name),
        spec_version: 1,
        hashes,
        change,
        sections,
    }
}
