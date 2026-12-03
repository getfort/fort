//! A probe world (M08e2c): the rows of one probe run in `fort-probe` (written through
//! `ProbeRepo`, as `ProbeRunner` does), the deployments `Handle::deploy_probe` takes, a tool host
//! the test controls, and the label and hook controls of `probe_label` (the fake runtime labels
//! a created probe sandbox; the adapter does, and the fake is #191's).

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use fort_core::policy_ir::{AgentKey, AgentName, CompilerVersion, IrHash, ProjectName, ServerName};
use fort_core::runtime::{AgentDeployment, ApplyId, ProjectRuntimeSpec, Runtime};
use fort_core::toolhost::{
    SpecHash, ToolServerId, ToolServerName, ToolServerState, ToolServerStatus,
};
use fort_core::{ActorRef, AgentRef, BundleHash, EngineId, Generation, ProjectId};
use fort_reconciler::{Handle, ProbeDeployed, ProbeDeployment, ReconcileError};
use fort_store::repos::ProbeRepo;
use fort_store::types::{
    Desired, DesiredAgent, DesiredToolServer, ProbeIds, ProbeRows, StoredBundle,
};
use fort_toolhost::{EndpointLookup, ToolHost, ToolHostError, ToolServerSpec};
use tokio::sync::broadcast;

use super::exec::{ExecWorld, FIVE_S};
use super::probe_label::{AnswerHold, Hook, Labeled};
use super::{at, hashes, image, intent, spec_json};

const PROBE: &str = "fort-probe";

/// A tool host that accepts the run's server and records what the probe flows ask of it.
#[derive(Default)]
pub struct ProbeHost {
    /// Every spec `ensure` was given.
    pub ensured: Mutex<Vec<ToolServerSpec>>,
    /// Every run `remove_probe` was asked to remove.
    pub removed: Mutex<Vec<ApplyId>>,
    /// `remove_probe` refuses while set.
    pub refuse_removal: AtomicBool,
    /// The probe rows, to record whether they still exist when a container goes (rows last).
    pub rows: Mutex<Option<Arc<dyn ProbeRepo>>>,
    /// For each `remove_probe`, whether the run's rows were still there.
    pub rows_at_removal: Mutex<Vec<bool>>,
    /// `ensure` takes this long (a slow tool-server setup).
    pub ensure_delay: Mutex<Duration>,
    /// While set, the server is still Starting: no Healthy status, the relay's endpoint not ready.
    pub starting: AtomicBool,
    /// While set, the server failed (a state past starting that is not Healthy).
    pub failed: AtomicBool,
}

impl ProbeHost {
    fn state(&self) -> ToolServerState {
        if self.failed.load(Ordering::SeqCst) {
            ToolServerState::Failed
        } else if self.starting.load(Ordering::SeqCst) {
            ToolServerState::Starting
        } else {
            ToolServerState::Healthy
        }
    }

    fn status_of(&self, id: ToolServerId) -> ToolServerStatus {
        ToolServerStatus {
            id,
            state: self.state(),
            container_id: Some("probe-container".to_owned()),
            endpoint: None,
            spec_hash: SpecHash::from_bytes([8; 32]),
            restarts: 0,
            last_error: None,
        }
    }
}

#[async_trait]
impl ToolHost for ProbeHost {
    async fn ensure(&self, spec: &ToolServerSpec) -> Result<ToolServerStatus, ToolHostError> {
        self.ensured.lock().unwrap().push(spec.clone());
        let delay = *self.ensure_delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        Ok(self.status_of(spec.id))
    }
    async fn remove(&self, _: &ToolServerId) -> Result<(), ToolHostError> {
        Ok(())
    }
    async fn status(&self, id: &ToolServerId) -> Option<ToolServerStatus> {
        let ensured = self.ensured.lock().unwrap().iter().any(|s| s.id == *id);
        ensured.then(|| self.status_of(*id))
    }
    async fn adopt(&self, _: &[ToolServerSpec]) -> Result<Vec<ToolServerStatus>, ToolHostError> {
        Ok(Vec::new())
    }
    fn endpoint(&self, project: &ProjectId, name: &ToolServerName) -> EndpointLookup {
        let ensured = self
            .ensured
            .lock()
            .unwrap()
            .iter()
            .any(|s| s.project == *project && s.name == *name);
        match (ensured, self.state()) {
            (false, _) => EndpointLookup::Unknown,
            (true, ToolServerState::Healthy) => {
                EndpointLookup::Healthy(std::net::SocketAddr::from(([10, 89, 0, 2], 8080)))
            }
            (true, _) => EndpointLookup::NotReady,
        }
    }
    fn subscribe(&self) -> broadcast::Receiver<ToolServerStatus> {
        broadcast::channel(1).1
    }
    async fn remove_probe(&self, probe_id: &ApplyId) -> Result<u32, ToolHostError> {
        if self.refuse_removal.load(Ordering::SeqCst) {
            return Err(ToolHostError::DockerUnavailable);
        }
        let rows = self.rows.lock().unwrap().clone();
        let present = match rows {
            Some(r) => r
                .leftovers()
                .await
                .unwrap()
                .iter()
                .any(|p| p.probe_id == *probe_id),
            None => false,
        };
        self.rows_at_removal.lock().unwrap().push(present);
        self.removed.lock().unwrap().push(*probe_id);
        Ok(1)
    }
}

/// One probe run's rows and deployments over an [`ExecWorld`].
pub struct ProbeWorld {
    pub x: ExecWorld,
    pub ids: ProbeIds,
    pub host: Arc<ProbeHost>,
    pub probe_id: ApplyId,
    pub bundle: BundleHash,
    /// What the label control reports as every probe sandbox's label, when set.
    pub label: Arc<Mutex<Option<String>>>,
    /// A one-shot closure run after a later `get_agent` returns (a replacement landing then).
    pub hook: Arc<Mutex<Option<Hook>>>,
    /// The create-answer hold ([`ProbeWorld::hold_next_create_answer`]).
    pub hold: AnswerHold,
    names: Vec<String>,
}

/// One more run's rows and what `Handle::deploy_probe` takes for it.
pub struct ProbeRun {
    pub ids: ProbeIds,
    pub probe_id: ApplyId,
    pub bundle: BundleHash,
    names: Vec<String>,
}

impl ProbeRun {
    /// The agent `name` of the run.
    pub fn agent(&self, name: &str) -> AgentRef {
        self.ids.agents[&probe_key(name)].clone()
    }

    /// What `ProbeRunner` hands `Handle::deploy_probe` for this run.
    pub fn deployment(&self) -> ProbeDeployment {
        deployment_of(&self.ids, self.probe_id, self.bundle, &self.names)
    }
}

fn deployment_of(
    ids: &ProbeIds,
    probe_id: ApplyId,
    bundle: BundleHash,
    names: &[String],
) -> ProbeDeployment {
    ProbeDeployment {
        ids: ids.clone(),
        project: ProjectRuntimeSpec {
            id: ids.project,
            name: ProjectName::new(ProjectName::PROBE).unwrap(),
        },
        tool_server: tool_server_spec(ids),
        agents: names
            .iter()
            .map(|n| AgentDeployment {
                agent: ids.agents[&probe_key(n)].clone(),
                generation: Generation::FIRST,
                bundle_hash: bundle,
                intent: intent(PROBE, n),
                hashes: hashes(1, 1),
                applied_by: ActorRef::system(),
                apply_id: probe_id,
            })
            .collect(),
    }
}

pub fn probe_key(name: &str) -> AgentKey {
    AgentKey {
        project: ProjectName::new(ProjectName::PROBE).unwrap(),
        agent: AgentName::new(name).unwrap(),
    }
}

impl ProbeWorld {
    /// Rows for agents `names` of run number `n` (bundle `[0x70 + n; 32]`), on `x`.
    pub async fn new(mut x: ExecWorld, n: u8, names: &[&str]) -> Self {
        let host = Arc::new(ProbeHost::default());
        x.w.deps.toolhost = host.clone();
        let label = Arc::new(Mutex::new(None));
        let hook = Arc::new(Mutex::new(None));
        let hold = AnswerHold::default();
        let labeled = Labeled::new(x.runtime.clone(), label.clone(), hook.clone());
        let runtime: Arc<dyn Runtime> = Arc::new(labeled.holding(hold.clone()));
        x.w.deps.runtime = x.w.deps.control.wrap_runtime(runtime);
        let probe_id = ApplyId::from_ulid(ulid::Ulid::from_parts(8, u128::from(n)));
        let bundle = BundleHash::from_bytes([0x70 + n; 32]);
        let store = x.w.store.clone();
        *host.rows.lock().unwrap() = Some(store.clone());
        store.put_bundle(&stored_bundle(bundle)).await.unwrap();
        let rows = probe_rows(n, names, probe_id, bundle);
        let ids = store.create_rows(&rows, at(0)).await.unwrap();
        Self {
            x,
            ids,
            host,
            probe_id,
            bundle,
            label,
            hook,
            hold,
            names: names.iter().map(|n| (*n).to_owned()).collect(),
        }
    }

    /// The next create makes its sandbox but answers only once the returned sender is used (or
    /// dropped).
    pub fn hold_next_create_answer(&self) -> tokio::sync::oneshot::Sender<()> {
        let (release, held) = tokio::sync::oneshot::channel();
        *self.hold.lock().unwrap() = Some(held);
        release
    }

    /// Another run's rows (number `n`, bundle `[0x70 + n; 32]`) in the same world.
    pub async fn add_run(&self, n: u8, names: &[&str]) -> ProbeRun {
        let probe_id = ApplyId::from_ulid(ulid::Ulid::from_parts(8, u128::from(n)));
        let bundle = BundleHash::from_bytes([0x70 + n; 32]);
        let store = self.x.w.store.clone();
        store.put_bundle(&stored_bundle(bundle)).await.unwrap();
        let rows = probe_rows(n, names, probe_id, bundle);
        let ids = store.create_rows(&rows, at(0)).await.unwrap();
        ProbeRun {
            ids,
            probe_id,
            bundle,
            names: names.iter().map(|n| (*n).to_owned()).collect(),
        }
    }

    /// A crash and a restart of the reconciler: tasks end, nothing is in memory, and the runtime
    /// is wrapped again with the label and hook controls. The control is not yet bootstrapped.
    pub async fn crash(&mut self, h: Handle) {
        self.x.prepare_restart(h).await;
        let (label, hook) = (self.label.clone(), self.hook.clone());
        let labeled = Labeled::new(self.x.runtime.clone(), label, hook).holding(self.hold.clone());
        let runtime: Arc<dyn Runtime> = Arc::new(labeled);
        self.x.w.deps.runtime = self.x.w.deps.control.wrap_runtime(runtime);
    }

    /// The restriction control attached and ready, as fortd has it before the probe cleanup.
    pub async fn control_ready(&self) {
        self.x.w.deps.control.bootstrap(&self.x.w.deps).unwrap();
        tokio::time::timeout(FIVE_S, self.x.w.deps.control.ready())
            .await
            .unwrap()
            .unwrap();
    }

    /// The agent `name` of the run.
    pub fn agent(&self, name: &str) -> AgentRef {
        self.ids.agents[&probe_key(name)].clone()
    }

    /// What `ProbeRunner` hands `Handle::deploy_probe`.
    pub fn deployment(&self) -> ProbeDeployment {
        deployment_of(&self.ids, self.probe_id, self.bundle, &self.names)
    }

    /// Starts the reconciler and waits until its restriction control is ready: a probe create
    /// is refused (fail closed) while the control does not yet know the runtime.
    pub async fn start(&self) -> Handle {
        let h = self.x.spawn();
        tokio::time::timeout(FIVE_S, self.x.w.deps.control.ready())
            .await
            .unwrap()
            .unwrap();
        h
    }

    /// `deploy_probe` with a five second deadline.
    pub async fn deploy(&self, h: &Handle) -> Result<ProbeDeployed, ReconcileError> {
        h.deploy_probe(self.deployment(), Instant::now() + FIVE_S)
            .await
    }

    /// `deploy_probe` with `d` as its deadline.
    pub async fn deploy_within(
        &self,
        h: &Handle,
        d: Duration,
    ) -> Result<ProbeDeployed, ReconcileError> {
        h.deploy_probe(self.deployment(), Instant::now() + d).await
    }

    /// The live sandbox row of `name`, if any.
    pub async fn live(&self, name: &str) -> Option<fort_store::types::SandboxRecord> {
        use fort_store::repos::SandboxMapRepo;
        self.x
            .w
            .store
            .live_for_agent(self.agent(name).id)
            .await
            .unwrap()
    }

    /// The agents of the run, as a set.
    pub fn agent_ids(&self) -> BTreeSet<fort_core::AgentId> {
        self.ids.agents.values().map(|a| a.id).collect()
    }
}

fn probe_rows(n: u8, names: &[&str], probe_id: ApplyId, bundle: BundleHash) -> ProbeRows {
    ProbeRows {
        probe_id,
        bundle_hash: bundle,
        tool_server: DesiredToolServer {
            project: ProjectName::new(ProjectName::PROBE).unwrap(),
            name: ServerName::new(format!("probe{n}")).unwrap(),
            image: image().parse().unwrap(),
            spec_json: "{}".to_owned(),
            spec_version: 1,
            spec_hash: SpecHash::from_bytes([8; 32]),
            desired: Desired::Present,
        },
        agents: names.iter().map(|n| desired(n)).collect(),
    }
}

fn stored_bundle(hash: BundleHash) -> StoredBundle {
    StoredBundle {
        hash,
        ir_hash: IrHash::from_bytes([9; 32]),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![9],
        ir_json: "{}".to_owned(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: at(0),
        created_by: ActorRef::system(),
    }
}

fn desired(name: &str) -> DesiredAgent {
    DesiredAgent {
        key: probe_key(name),
        image: image().parse().unwrap(),
        spec_json: spec_json(PROBE, name),
        spec_version: 1,
        hashes: hashes(1, 1),
        change: None,
        sections: Vec::new(),
    }
}

fn tool_server_spec(ids: &ProbeIds) -> ToolServerSpec {
    use fort_core::policy_ir::{HealthCheck, McpOptions, ToolResources};
    ToolServerSpec {
        id: ids.tool_server,
        project: ids.project,
        name: ToolServerName::new("probe").unwrap(),
        image: image().parse().unwrap(),
        registry_auth: None,
        port: 8080,
        path: "/mcp".into(),
        command: Vec::new(),
        args: Vec::new(),
        run_as: None,
        allow_root: false,
        env: std::collections::BTreeMap::new(),
        credentials: Vec::new(),
        backends: Vec::new(),
        resources: ToolResources {
            cpus_milli: 100,
            memory_mb: 64,
            pids: 32,
        },
        health: HealthCheck::Tcp,
        mcp: McpOptions {
            versions: BTreeSet::new(),
            max_body_bytes: 1024,
        },
        response_headers_timeout: Duration::from_secs(5),
        probe: None,
    }
}
