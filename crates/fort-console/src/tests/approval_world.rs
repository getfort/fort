//! A real approval book behind the console world (M25c): two agents seeded by one apply, a real
//! `ApprovalBook` and `Stops` over the world's fake store, the real `ApprovalApi` and the real
//! `LocalConfirmService`, so a confirmation served through the console's routes reaches a
//! grant only through the book's own checks. Seeding mirrors `fort-api`'s approval tests.

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use async_trait::async_trait;
use fort_api::{ApiDeps, ApprovalApi, ApprovalParts, LocalConfirmService};
use fort_authn::local::{
    LocalAuth, LocalChallengeProvider, LocalConfirmation, LocalSessionVerifier,
};
use fort_core::approval::{ApprovalOrigin, StopSwitch};
use fort_core::ledger::payload::AgentSection::{self, Network, Rules, Static};
use fort_core::ledger::payload::{AgentChange, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, Hash32, LedgerDraft, StreamId};
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::policy_ir::{
    AgentKey, AgentName, CompilerVersion, ImageRef, IrHash, ProjectName, StepUpRequirement,
};
use fort_core::runtime::{
    ApplyId, IntentHashes, OpId, ReconcileTrigger, SandboxName, WorkspaceRef,
};
use fort_core::stepup::{DeviceStart, OidcStepUp, PrincipalOidc, StepUpError, StepUpProof};
use fort_core::{
    ActorRef, AgentId, AgentRef, ApprovalId, BundleHash, ChallengeId, DecisionId, EngineId,
    Generation, OrgId, SandboxId, TimestampMs,
};
use fort_store::repos::{AgentRepo, BundleRepo, SandboxMapRepo};
use fort_store::types::{
    AgentStatus, BeginGeneration, CommitApply, Desired, DesiredAgent, DesiredProject, LinkSandbox,
    StageApply, StoredBundle,
};
use fort_testkit::{FakeLedger, FakeStore, TestClock};
use fort_warden_approvals::stop::RepoAgents;
use fort_warden_approvals::{ApprovalBook, BookDeps, OpenApproval, OpenOutcome, Stops, StopsDeps};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use ulid::Ulid;

use super::harness::{Parts, Prep};

/// What the tests keep of the approval side.
pub(crate) struct Real {
    pub(crate) book: Arc<ApprovalBook>,
    pub(crate) stops: Arc<Stops>,
    pub(crate) agents: Vec<AgentRef>,
    pub(crate) opening_apply: ApplyId,
    pub(crate) store: Arc<FakeStore>,
    pub(crate) local: Arc<LocalAuth>,
    pub(crate) clock: Arc<TestClock>,
    asks: Mutex<u32>,
}

/// An IdP that is never reached: local people do not use the device flow.
struct NoIdp;

#[async_trait]
impl OidcStepUp for NoIdp {
    async fn begin(
        &self,
        _: &fort_core::approval::StepUpChallenge,
        _: &PrincipalOidc,
    ) -> Result<DeviceStart, StepUpError> {
        Err(StepUpError::MethodUnavailable)
    }
    async fn await_proof(
        &self,
        _: &fort_core::approval::StepUpChallenge,
        _: &PrincipalOidc,
    ) -> Result<StepUpProof, StepUpError> {
        Err(StepUpError::MethodUnavailable)
    }
    fn forget(&self, _: ChallengeId) {}
}

struct Quiet;

impl ApprovalNotifier for Quiet {
    fn notify(&self, _: ApprovalEvent) {}
}

struct NoKick;

impl ReconcileTrigger for NoKick {
    fn enqueue(&self, _: AgentId) {}
}

fn draft(now: TimestampMs) -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    LedgerDraft::new(
        StreamId::new("system").unwrap(),
        now,
        Actor::System {},
        None,
        body,
    )
    .unwrap()
}

fn worker(project: &str) -> DesiredAgent {
    let all: Vec<AgentSection> = vec![Network, Rules, Static];
    DesiredAgent {
        key: AgentKey {
            project: ProjectName::new(project).unwrap(),
            agent: AgentName::new("worker").unwrap(),
        },
        image: format!("registry.example/fort/agent@sha256:{}", "ab".repeat(32))
            .parse::<ImageRef>()
            .unwrap(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: IntentHashes {
            static_hash: [1; 32],
            network_hash: [1; 32],
            intent_hash: [1; 32],
        },
        change: Some(AgentChange::Added),
        sections: all,
    }
}

/// Apply 1 by `system` declaring `alpha/worker` and `beta/worker`, each running generation 1.
async fn seed(store: &FakeStore, now: TimestampMs) -> (ApplyId, Vec<AgentRef>) {
    let apply_id = ApplyId::from_ulid(Ulid::from_parts(6, 1));
    let by = ActorRef::system();
    store
        .stage_apply(StageApply {
            apply_id,
            org_id: OrgId::default(),
            bundle: StoredBundle {
                hash: BundleHash::from_bytes([1; 32]),
                ir_hash: IrHash::from_bytes([1; 32]),
                schema_version: 1,
                ir_version: 1,
                compiler_version: CompilerVersion::new("0.1.0").unwrap(),
                engine_id: EngineId::new("cedar@4.14.0").unwrap(),
                source_tar: vec![1],
                ir_json: "{}".to_owned(),
                cedar_schema: String::new(),
                cedar_policies: String::new(),
                created_at: now,
                created_by: by.clone(),
            },
            expected_active: None,
            applied_by: by,
            request_id: None,
            diff_json: "{}".to_owned(),
            diff_version: 1,
            now,
            step_up_use: None,
        })
        .await
        .unwrap();
    let (_, ids) = store
        .commit_apply(CommitApply {
            apply_id,
            org_id: OrgId::default(),
            projects: ["alpha", "beta"]
                .iter()
                .map(|p| DesiredProject {
                    name: ProjectName::new(*p).unwrap(),
                    desired: Desired::Present,
                })
                .collect(),
            agents: vec![worker("alpha"), worker("beta")],
            tool_servers: Vec::new(),
            labels: Vec::new(),
            record: draft(now),
            now,
        })
        .await
        .unwrap();
    let mut refs: Vec<AgentRef> = ids.into_values().collect();
    refs.sort_by(|a, b| a.project_name.as_str().cmp(b.project_name.as_str()));
    for (i, agent) in refs.iter().enumerate() {
        live(store, agent, u64::try_from(i).unwrap() + 1, now).await;
    }
    (apply_id, refs)
}

async fn live(store: &FakeStore, agent: &AgentRef, n: u64, now: TimestampMs) {
    let rec = AgentRepo::get(store, agent.id).await.unwrap().unwrap();
    let op: OpId = format!("00000000-0000-4000-8000-{n:012x}").parse().unwrap();
    let target = SandboxName::new(format!("a{n:018}")).unwrap();
    let (rec, _) = store
        .begin_generation(BeginGeneration {
            id: agent.id,
            expected_status: rec.status,
            expected_generation: rec.generation,
            op,
            target: target.clone(),
            payload_digest: [0; 32],
            now,
        })
        .await
        .unwrap();
    store
        .link(LinkSandbox {
            sandbox_id: SandboxId::new(format!("sbx-{n}")).unwrap(),
            agent_id: agent.id,
            generation: rec.generation.unwrap(),
            name: target,
            workspace: WorkspaceRef::new(agent.project_name.as_str()).unwrap(),
            bundle_hash: rec.bundle_hash,
            hashes: rec.hashes,
            op,
            adopted: false,
            agent_status: AgentStatus::Running,
            now,
        })
        .await
        .unwrap();
}

/// The [`Prep`] that builds the approval side and keeps it in `.0` for the test.
pub(crate) struct RealPrep(pub(crate) Arc<Mutex<Option<Arc<Real>>>>);

#[async_trait]
impl Prep for RealPrep {
    async fn prepare(
        &self,
        parts: &Parts<'_>,
        deps: &mut ApiDeps,
    ) -> Option<Arc<dyn LocalConfirmation>> {
        build(parts, deps, &self.0).await
    }
}

/// Builds the approval side over the world's store and wires it into `deps`; returns the
/// confirmation backend for the console and what the tests keep.
async fn build(
    p: &Parts<'_>,
    deps: &mut ApiDeps,
    keep: &Mutex<Option<Arc<Real>>>,
) -> Option<Arc<dyn LocalConfirmation>> {
    let local = p.local?.clone();
    let (store, clock) = (p.store.clone(), p.clock.clone());
    let now = fort_core::Clock::now(&*clock);
    let (opening_apply, agents) = seed(&store, now).await;
    let dyn_clock: Arc<dyn fort_core::Clock> = clock.clone();
    let permissions: Arc<dyn fort_core::identity::PermissionCheck> = p.grants.clone();
    let book = Arc::new(ApprovalBook::new(BookDeps {
        permissions,
        notifier: Arc::new(Quiet),
        clock: dyn_clock.clone(),
        approval_repo: store.clone(),
        grant_repo: store.clone(),
        step_up_repo: store.clone(),
        agent_repo: store.clone(),
        bundle_repo: store.clone(),
        identity_repo: store.clone(),
        local_accounts: Some(store.clone() as _),
        ledger: Arc::new(FakeLedger::new()),
        config: fort_config::approvals::ApprovalsConfig {
            open_rate_per_agent_per_min: 1_000,
            max_pending_per_agent: 100,
            ..fort_config::approvals::ApprovalsConfig::default()
        },
        group_max_age: Duration::from_hours(168),
    }));
    let stops = Arc::new(Stops::new(StopsDeps {
        book: book.clone(),
        stop_repo: store.clone(),
        reconcile: Arc::new(NoKick),
        agents: Arc::new(RepoAgents(store.clone())),
        clock: dyn_clock.clone(),
    }));
    stops.load().await.unwrap();
    let weak: Weak<dyn StopSwitch> = Arc::downgrade(&(stops.clone() as Arc<dyn StopSwitch>));
    assert!(book.bind_stops(weak));
    book.rebuild(now).await.unwrap();
    deps.scopes = Arc::new(fort_api::authz::RepoScopeLookup::new(
        OrgId::default(),
        fort_api::authz::ScopeRepos {
            projects: store.clone(),
            agents: store.clone(),
            tool_servers: store.clone(),
            approvals: store.clone(),
            step_ups: store.clone(),
            identity: store.clone(),
        },
    ));
    let parts = ApprovalParts {
        org: OrgId::default(),
        book: book.clone(),
        approvals: store.clone(),
        step_ups: store.clone(),
        agents: store.clone(),
        identity: store.clone(),
        oidc: Arc::new(NoIdp),
        notifier: Arc::new(Quiet),
        tasks: TaskTracker::new(),
        shutdown: CancellationToken::new(),
    };
    let api = ApprovalApi::new(parts, deps);
    deps.approvals = Some(api.clone());
    let provider = Arc::new(LocalChallengeProvider::new(local.clone(), dyn_clock));
    let sessions: Arc<dyn LocalSessionVerifier> = local.clone();
    let confirm = LocalConfirmService::new(&api, provider, sessions);
    *keep.lock().unwrap() = Some(Arc::new(Real {
        book,
        stops,
        agents,
        opening_apply,
        store,
        local,
        clock,
        asks: Mutex::new(0),
    }));
    Some(Arc::new(confirm))
}

impl Real {
    /// Opens a pending approval on agent `a` whose rule asks for `step_up`.
    pub(crate) async fn open(&self, a: usize, step_up: StepUpRequirement) -> ApprovalId {
        let k = {
            let mut n = self.asks.lock().unwrap();
            *n += 1;
            *n
        };
        let agent = &self.agents[a];
        let args = format!(r#"{{"arguments":{{"n":{k}}},"server":"ops","tool":"restart"}}"#);
        let req = OpenApproval {
            project_id: agent.project_id,
            agent_id: agent.id,
            generation: Generation::FIRST,
            bundle_hash: BundleHash::from_bytes([1; 32]),
            opening_apply: Some(self.opening_apply),
            server: ServerRef {
                scheme: "http".to_owned(),
                host: "host.openshell.internal".to_owned(),
                port: 7450,
                path: "/tools/ops/mcp".to_owned(),
            },
            tool: "restart".to_owned(),
            canonical_call: CanonicalCall::from_jcs(args.into_bytes()).unwrap(),
            grant_hash: GrantHash::from_bytes([u8::try_from(k).unwrap(); 32]),
            rule_ids: Vec::new(),
            ttl: None,
            widen_allowed: false,
            step_up,
            required_approvals: 1,
            origin: ApprovalOrigin {
                sandbox_id: SandboxId::new(format!("sbx-{}", a + 1)).unwrap(),
                decision_id: DecisionId::from_ulid(Ulid::from_parts(2, u128::from(k))),
                request_id: format!("req-{k}"),
            },
            engine_id: EngineId::new("cedar@4.14.0").unwrap(),
            call_hash: Hash32::from_bytes([7; 32]),
        };
        let now = fort_core::Clock::now(&*self.clock);
        match self.book.open_or_reuse(req, now).await.unwrap() {
            OpenOutcome::Opened(id) => id,
            other => panic!("not opened: {other:?}"),
        }
    }
}
