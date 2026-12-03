//! A small in-memory store for the provider host lookup's tests: the active bundle, the stored
//! IR, the live agents and the provider rows, set directly, with a read counter, a fault switch
//! and a hook that runs during the agent read. Only the four reads the lookup makes are real.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::gate::AgentIds;
use fort_core::ledger::SystemRecord;
use fort_core::policy_ir::{AgentKey, AgentName, EnvName, HostPattern, PolicyIr, ProjectName};
use fort_core::provider::{
    CredentialMode, ProfileError, ProviderEnv, ProviderId, ProviderKind, ProviderName,
    ProviderParams, ProviderProfiles, ProviderRecord, ProviderStatus, RenderedProfile,
};
use fort_core::runtime::{ApplyId, IntentHashes, OpId};
use fort_core::toolhost::HostOrNet;
use fort_core::{ActorRef, AgentId, AgentRef, BundleHash, EngineId, Generation, OrgId, ProjectId};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, BundleRepo, ProviderRepo};
use fort_store::types::{
    ActiveBundle, AgentQuery, AgentRecord, AgentStatus, AgentTransition, ApplyRecord,
    BeginGeneration, BeginRotation, BundleSummary, CommitApply, Desired, Page, PageOf,
    ProviderMeta, ProviderQuery, ProviderRow, RestartWrite, RuntimeOp, Settle, StageApply,
    StoredBundle, TimestampMs,
};
use ulid::Ulid;

/// The shared IR fixture (as `tool_secrets_tests.rs` reads it).
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../fort-warden-policy/tests/vectors/decisions/example-a.ir.json"
);
/// Endpoints spelled in `profile_id`: `a/b` is a network, an address an `Ip`, else a host.
pub struct Endpoints;

impl ProviderProfiles for Endpoints {
    fn render(&self, _: &ProviderRecord) -> Result<RenderedProfile, ProfileError> {
        Err(ProfileError::TemplateMissing)
    }

    fn endpoints(&self, p: &ProviderRecord) -> Vec<HostOrNet> {
        let one = |e: &str| match (e.contains('/'), e.parse::<IpAddr>()) {
            (true, _) => HostOrNet::Net(e.parse().unwrap()),
            (false, Ok(ip)) => HostOrNet::Ip(ip),
            (false, Err(_)) => HostOrNet::Host(HostPattern::new(e).unwrap()),
        };
        p.profile_id.split_whitespace().map(one).collect()
    }

    fn shipped_hosts(&self) -> Vec<(ProviderKind, HostPattern)> {
        Vec::new()
    }

    fn shipped_env_names(&self) -> BTreeSet<EnvName> {
        BTreeSet::new()
    }
}

/// A hook run inside `desired_all`, before it reads.
pub type Hook = Box<dyn FnOnce(&mut State) + Send>;

/// The tables.
#[derive(Default)]
pub struct State {
    pub active: Option<ActiveBundle>,
    pub bundles: BTreeMap<BundleHash, PolicyIr>,
    pub agents: Vec<AgentRecord>,
    pub providers: Vec<ProviderRecord>,
    /// Every read fails with `Io` while set.
    pub fail: bool,
    /// Calls of any of the four reads.
    pub calls: usize,
    /// Calls of `BundleRepo::get`: one per IR parse.
    pub gets: usize,
    pub on_agents: Option<Hook>,
}

#[derive(Default)]
pub struct Fake(pub Mutex<State>);

impl Fake {
    pub fn with<T>(&self, f: impl FnOnce(&mut State) -> T) -> T {
        f(&mut self.0.lock().unwrap())
    }

    fn read<T>(&self, f: impl FnOnce(&mut State) -> T) -> Result<T, StoreError> {
        let mut s = self.0.lock().unwrap();
        s.calls += 1;
        if s.fail {
            return Err(StoreError::Io);
        }
        Ok(f(&mut s))
    }
}

/// Activates `ir` under a fresh apply id.
pub fn activate(s: &mut State, ir: PolicyIr) {
    s.active = Some(ActiveBundle {
        org_id: OrgId::default(),
        bundle_hash: ir.bundle_hash,
        apply_id: ApplyId::from_ulid(ulid::Ulid::generate()),
        activated_at: TimestampMs::from_millis(1),
    });
    s.bundles.insert(ir.bundle_hash, ir);
}

/// A live agent row.
pub fn agent(id: AgentId, project: ProjectId, project_name: &str, name: &str) -> AgentRecord {
    let image = format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32));
    AgentRecord {
        agent: AgentRef {
            id,
            project_id: project,
            project_name: ProjectName::new(project_name).unwrap(),
            name: AgentName::new(name).unwrap(),
        },
        org_id: OrgId::default(),
        image: image.parse().unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: IntentHashes {
            static_hash: [1; 32],
            network_hash: [2; 32],
            intent_hash: [3; 32],
        },
        bundle_hash: BundleHash::from_bytes([1; 32]),
        policy_apply_id: None,
        widening_apply_id: None,
        generation: Generation::new(1).ok(),
        desired: Desired::Present,
        status: AgentStatus::Running,
        status_reason: String::new(),
        stopped: false,
        restart_request: None,
        last_restart_count: 0,
        stable_restart_count: None,
        stable_since: None,
        failure_count: 0,
        failure_window_start: None,
        next_attempt_at: None,
        created_at: TimestampMs::from_millis(1),
        updated_at: TimestampMs::from_millis(1),
        deleted_at: None,
    }
}

fn stored(ir: &PolicyIr) -> StoredBundle {
    StoredBundle {
        hash: ir.bundle_hash,
        ir_hash: ir.ir_hash,
        schema_version: 1,
        ir_version: ir.ir_version,
        compiler_version: ir.compiler_version.clone(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: Vec::new(),
        ir_json: serde_json::to_string(ir).unwrap(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: TimestampMs::from_millis(1),
        created_by: ActorRef::system(),
    }
}

fn unused() -> StoreError {
    StoreError::NotImplemented
}

#[async_trait]
impl BundleRepo for Fake {
    async fn get(&self, h: &BundleHash) -> Result<Option<StoredBundle>, StoreError> {
        self.read(|s| {
            s.gets += 1;
            s.bundles.get(h).map(stored)
        })
    }
    async fn active(&self, org: &OrgId) -> Result<Option<ActiveBundle>, StoreError> {
        self.read(|s| s.active.clone().filter(|a| &a.org_id == org))
    }
    async fn list(&self, _: Page) -> Result<PageOf<BundleSummary>, StoreError> {
        Err(unused())
    }
    async fn get_apply(&self, _: ApplyId) -> Result<Option<ApplyRecord>, StoreError> {
        Err(unused())
    }
    async fn legacy_wideners(&self, _: fort_core::AgentId) -> Result<Vec<ApplyId>, StoreError> {
        Err(unused())
    }
    async fn find_apply_by_request(
        &self,
        _: &OrgId,
        _: &OpId,
    ) -> Result<Option<ApplyRecord>, StoreError> {
        Err(unused())
    }
    async fn stage_apply(&self, _: StageApply) -> Result<ApplyRecord, StoreError> {
        Err(unused())
    }
    async fn commit_apply(&self, _: CommitApply) -> Result<(ApplyRecord, AgentIds), StoreError> {
        Err(unused())
    }
    async fn abort_apply(&self, _: ApplyId, _: &str, _: TimestampMs) -> Result<(), StoreError> {
        Err(unused())
    }
    async fn staged_applies(&self) -> Result<Vec<ApplyRecord>, StoreError> {
        Err(unused())
    }
}

#[async_trait]
impl AgentRepo for Fake {
    async fn list(&self, _: AgentQuery) -> Result<PageOf<AgentRecord>, StoreError> {
        Err(unused())
    }
    async fn get(&self, _: AgentId) -> Result<Option<AgentRecord>, StoreError> {
        Err(unused())
    }
    async fn desired_all(&self) -> Result<Vec<AgentRecord>, StoreError> {
        self.read(|s| {
            if let Some(hook) = s.on_agents.take() {
                hook(s);
            }
            s.agents.clone()
        })
    }
    async fn transition(&self, _: AgentTransition) -> Result<AgentRecord, StoreError> {
        Err(unused())
    }
    async fn begin_generation(
        &self,
        _: BeginGeneration,
    ) -> Result<(AgentRecord, RuntimeOp), StoreError> {
        Err(unused())
    }
    async fn refresh_intent_hashes(
        &self,
        _: &[(AgentId, IntentHashes)],
    ) -> Result<u32, StoreError> {
        Err(unused())
    }
    async fn request_restart(&self, _: RestartWrite) -> Result<(), StoreError> {
        Err(unused())
    }
}

#[async_trait]
impl ProviderRepo for Fake {
    async fn insert(&self, _: &ProviderRecord, _: SystemRecord) -> Result<(), StoreError> {
        Err(unused())
    }
    async fn set_status(
        &self,
        _: &ProviderId,
        _: ProviderStatus,
        _: Option<SystemRecord>,
    ) -> Result<(), StoreError> {
        Err(unused())
    }
    async fn mark_rotated(
        &self,
        _: &ProviderId,
        _: &ActorRef,
        _: SystemRecord,
    ) -> Result<(), StoreError> {
        Err(unused())
    }
    async fn delete(&self, _: &ProviderId, _: SystemRecord) -> Result<(), StoreError> {
        Err(unused())
    }
    async fn list(&self, q: ProviderQuery) -> Result<Vec<ProviderRecord>, StoreError> {
        assert_eq!(
            (q.project, q.status),
            (None, None),
            "the lookup reads every row"
        );
        self.read(|s| s.providers.clone())
    }
    async fn get_by_name(
        &self,
        _: &ProjectId,
        _: &ProviderName,
    ) -> Result<Option<ProviderRow>, StoreError> {
        Err(unused())
    }
    async fn rows(&self, _: ProviderQuery) -> Result<Vec<ProviderRow>, StoreError> {
        Err(unused())
    }
    async fn register(
        &self,
        _: &ProviderRecord,
        _: &ProviderMeta,
        _: Option<SystemRecord>,
    ) -> Result<(), StoreError> {
        Err(unused())
    }
    async fn set_op(&self, _: &ProviderId, _: OpId, _: TimestampMs) -> Result<(), StoreError> {
        Err(unused())
    }
    async fn begin_rotation(&self, _: BeginRotation) -> Result<(), StoreError> {
        Err(unused())
    }
    async fn settle(&self, _: Settle) -> Result<(), StoreError> {
        Err(unused())
    }
}

/// The fixture IR under bundle hash `[hash; 32]`, holding exactly the agents of `decls`
/// (project, agent, declared providers).
pub fn ir(hash: u8, decls: &[(&str, &str, &[&str])]) -> PolicyIr {
    let mut base: PolicyIr =
        serde_json::from_str(&std::fs::read_to_string(FIXTURE).unwrap()).unwrap();
    let mut template = base
        .projects
        .remove(&ProjectName::new("sre").unwrap())
        .unwrap();
    let template_agent = template.agents.values().next().unwrap().clone();
    template.agents.clear();
    base.projects.clear();
    base.bundle_hash = BundleHash::from_bytes([hash; 32]);
    for (p, a, declared) in decls {
        let pn = ProjectName::new(*p).unwrap();
        let project = base.projects.entry(pn.clone()).or_insert_with(|| {
            let mut t = template.clone();
            t.name = pn.clone();
            t
        });
        let an = AgentName::new(*a).unwrap();
        let mut agent = template_agent.clone();
        agent.key = AgentKey {
            project: pn.clone(),
            agent: an.clone(),
        };
        agent.runtime.providers = declared
            .iter()
            .map(|n| ProviderName::new(*n).unwrap())
            .collect();
        project.agents.insert(an, agent);
    }
    base
}

pub fn provider(n: u128, project: ProjectId, name: &str, endpoints: &str) -> ProviderRecord {
    ProviderRecord {
        id: ProviderId::from_ulid(Ulid::from_parts(3, n)),
        project_id: project,
        name: ProviderName::new(name).unwrap(),
        kind: ProviderKind::OpenaiCompatible,
        mode: CredentialMode::None,
        params: ProviderParams::Openai {},
        template_version: 1,
        profile_id: endpoints.to_owned(),
        profile_sha256: [0; 32],
        env: ProviderEnv::default(),
        status: ProviderStatus::Ready {},
    }
}

#[derive(Clone, Default)]
pub struct Logs(Arc<Mutex<Vec<u8>>>);

impl Write for Logs {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logs {
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    pub fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let sink = self.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::set_default(subscriber)
    }
}
