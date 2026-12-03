//! Test support for M05b's decision, rebase and sweeper tests: a book over `fort-testkit`'s
//! `FakeStore` (every store table, the decision unit's checks, refusals with their outbox
//! rows), a real apply history for the anti-self-approval rules, principals, a permission
//! table, step-up proofs, a `TestClock` and a `FakeLedger`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak};

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{Approval, ApprovalOrigin, StopSwitch};
use fort_core::identity::{IssuerName, IssuerUrl, PermissionCheck, ProjectSet, ServiceAccountName};
use fort_core::ledger::payload::{AgentChange, AgentSection, EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, Hash32, LedgerDraft, StreamId};
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::notify::ApprovalNotifier;
use fort_core::policy_ir::{
    AgentKey, AgentName, CompilerVersion, ImageRef, IrHash, ProjectName, ServerName,
    StepUpRequirement,
};
use fort_core::runtime::{ApplyId, IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::toolhost::SpecHash;
use fort_core::{
    ActorRef, AgentId, AgentRef, ApprovalId, BundleHash, Clock, DecisionId, EngineId, Generation,
    OrgId, PrincipalId, ProjectId, SandboxId, TimestampMs,
};
use fort_store::repos::{
    AgentRepo, ApprovalRepo, BundleRepo, IdentityRepo, ProbeRepo, SandboxMapRepo,
};
use fort_store::types::{
    AgentStatus, BeginGeneration, CommitApply, Desired, DesiredAgent, DesiredProject,
    DesiredToolServer, LinkSandbox, NewServiceAccount, NewUser, ProbeRows, StageApply,
    StoredBundle,
};
use fort_testkit::clock::TestClock;
use fort_testkit::ledger::FakeLedger;
use fort_testkit::repos::FakeStore;
use ulid::Ulid;

use crate::book::test_fixtures::{Recorder, TestStops};
use crate::book::{ApprovalBook, BookDeps, OpenApproval, OpenOutcome};
use crate::test_perms::Perms;
use crate::test_stall::{Stall, StallingLedger, StallingRepo};

pub(crate) const T0: i64 = 1_700_000_000_000;

/// A ULID no other call returns.
pub(crate) fn fresh_ulid() -> Ulid {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    Ulid::from_parts(8, u128::from(NEXT.fetch_add(1, Ordering::Relaxed)))
}

/// A ready book over one agent `proj/worker`, added by apply 1 (by `system`, bundle 1).
pub(crate) struct World {
    pub book: Arc<ApprovalBook>,
    pub store: Arc<FakeStore>,
    pub stops: Arc<TestStops>,
    /// Holds the book's next `open` or `decide_and_grant` write (`Stall::arm`), or its next
    /// durable ledger write (`Stall::arm_ledger`).
    pub stall: Arc<Stall>,
    pub ledger: Arc<FakeLedger>,
    pub perms: Arc<Perms>,
    pub clock: Arc<TestClock>,
    pub notes: Arc<Recorder>,
    pub agent: AgentId,
    pub project: ProjectId,
    /// The active bundle.
    pub bundle: Mutex<BundleHash>,
    /// The apply that made it active.
    pub active_apply: Mutex<Option<ApplyId>>,
}

pub(crate) fn principal(n: u128) -> PrincipalId {
    PrincipalId::from_ulid(Ulid::from_parts(5, n))
}

pub(crate) fn issuer() -> IssuerName {
    "corp".parse().unwrap()
}

fn draft() -> LedgerDraft {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let stream = StreamId::new("system").unwrap();
    LedgerDraft::new(stream, at(T0), Actor::System {}, None, body).unwrap()
}

pub(crate) const fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

fn bundle(n: u8, by: &ActorRef) -> StoredBundle {
    StoredBundle {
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
        created_at: at(T0),
        created_by: by.clone(),
    }
}

fn image() -> ImageRef {
    let digest = "ab".repeat(32);
    format!("registry.example/fort/agent@sha256:{digest}")
        .parse()
        .unwrap()
}

fn worker(change: Option<AgentChange>, sections: &[AgentSection]) -> DesiredAgent {
    agent_in("proj", "worker", change, sections)
}

fn agent_in(
    project: &str,
    name: &str,
    change: Option<AgentChange>,
    sections: &[AgentSection],
) -> DesiredAgent {
    DesiredAgent {
        key: AgentKey {
            project: ProjectName::new(project).unwrap(),
            agent: AgentName::new(name).unwrap(),
        },
        image: image(),
        spec_json: "{}".to_owned(),
        spec_version: 1,
        hashes: IntentHashes {
            static_hash: [1; 32],
            network_hash: [1; 32],
            intent_hash: [1; 32],
        },
        change,
        sections: sections.to_vec(),
    }
}

impl World {
    pub(crate) async fn new() -> Self {
        Self::with(ApprovalsConfig::default()).await
    }

    pub(crate) async fn with(config: ApprovalsConfig) -> Self {
        Self::build(config, std::time::Duration::from_hours(168)).await
    }

    /// A world whose book counts stored groups for `group_max_age`.
    pub(crate) async fn build(config: ApprovalsConfig, group_max_age: std::time::Duration) -> Self {
        Self::assemble(config, group_max_age, true).await
    }

    /// A world whose book has no local-account repository (`BookDeps.local_accounts` `None`).
    pub(crate) async fn without_local_accounts() -> Self {
        let week = std::time::Duration::from_hours(168);
        Self::assemble(ApprovalsConfig::default(), week, false).await
    }

    async fn assemble(config: ApprovalsConfig, age: std::time::Duration, local: bool) -> Self {
        let store = Arc::new(FakeStore::new());
        let ledger = Arc::new(FakeLedger::new());
        let perms = Arc::new(Perms::default());
        let clock = Arc::new(TestClock::new(at(T0)));
        let notes = Arc::new(Recorder::default());
        let stall = Arc::new(Stall::default());
        let book = Arc::new(ApprovalBook::new(BookDeps {
            permissions: Arc::clone(&perms) as Arc<dyn PermissionCheck>,
            notifier: Arc::clone(&notes) as Arc<dyn ApprovalNotifier>,
            clock: Arc::clone(&clock) as Arc<dyn fort_core::Clock>,
            approval_repo: Arc::new(StallingRepo {
                inner: Arc::clone(&store),
                stall: Arc::clone(&stall),
            }) as _,
            grant_repo: Arc::clone(&store) as _,
            step_up_repo: Arc::clone(&store) as _,
            agent_repo: Arc::clone(&store) as _,
            bundle_repo: Arc::clone(&store) as _,
            identity_repo: Arc::clone(&store) as _,
            local_accounts: local.then(|| Arc::clone(&store) as _),
            ledger: Arc::new(StallingLedger {
                inner: Arc::clone(&ledger),
                stall: Arc::clone(&stall),
            }) as _,
            config,
            group_max_age: age,
        }));
        let stops = Arc::new(TestStops::default());
        let weak: Weak<dyn StopSwitch> =
            Arc::downgrade(&(Arc::clone(&stops) as Arc<dyn StopSwitch>));
        assert!(book.bind_stops(weak));
        let mut w = Self {
            book,
            store,
            stops,
            stall,
            ledger,
            perms,
            clock,
            notes,
            agent: AgentId::from_ulid(Ulid::nil()),
            project: ProjectId::from_ulid(Ulid::nil()),
            bundle: Mutex::new(BundleHash::from_bytes([0; 32])),
            active_apply: Mutex::new(None),
        };
        let all = [
            AgentSection::Network,
            AgentSection::Rules,
            AgentSection::Static,
        ];
        let added = worker(Some(AgentChange::Added), &all);
        let agent = w.commit(1, 1, &ActorRef::system(), added, draft()).await.1;
        w.live_sandbox(&agent, 1).await;
        w.agent = agent.id;
        w.project = agent.project_id;
        w.book.rebuild(at(T0)).await.unwrap();
        w
    }

    /// Starts the agent's first generation with sandbox `sbx-<n>`.
    async fn live_sandbox(&self, agent: &AgentRef, n: u64) {
        let rec = AgentRepo::get(&*self.store, agent.id)
            .await
            .unwrap()
            .unwrap();
        let op: OpId = format!("00000000-0000-4000-8000-{n:012x}").parse().unwrap();
        let target = SandboxName::new(format!("a{n:018}")).unwrap();
        let begin = BeginGeneration {
            id: agent.id,
            expected_status: rec.status,
            expected_generation: rec.generation,
            op,
            target: target.clone(),
            payload_digest: [0; 32],
            now: at(T0),
        };
        let (rec, _) = self.store.begin_generation(begin).await.unwrap();
        let link = LinkSandbox {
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
            now: at(T0),
        };
        self.store.link(link).await.unwrap();
    }

    /// A probe run's agent `fort-probe/probe` (rows as `ProbeRepo::create_rows` writes them),
    /// with sandbox `sbx-2`, and the probe bundle's hash.
    pub(crate) async fn probe_agent(&self) -> (AgentRef, BundleHash) {
        let b = bundle(200, &ActorRef::system());
        ProbeRepo::put_bundle(&*self.store, &b).await.unwrap();
        let rows = ProbeRows {
            probe_id: ApplyId::from_ulid(Ulid::from_parts(6, 300)),
            bundle_hash: b.hash,
            tool_server: DesiredToolServer {
                project: ProjectName::new("fort-probe").unwrap(),
                name: ServerName::new("probe").unwrap(),
                image: image(),
                spec_json: "{}".to_owned(),
                spec_version: 1,
                spec_hash: SpecHash::from_bytes([7; 32]),
                desired: Desired::Present,
            },
            agents: vec![agent_in(
                "fort-probe",
                "probe-a",
                Some(AgentChange::Added),
                &[
                    AgentSection::Network,
                    AgentSection::Rules,
                    AgentSection::Static,
                ],
            )],
        };
        let ids = ProbeRepo::create_rows(&*self.store, &rows, at(T0))
            .await
            .unwrap();
        let agent = ids.agents.into_values().next().unwrap();
        self.live_sandbox(&agent, 2).await;
        (agent, b.hash)
    }

    /// Stages and commits apply `n` of bundle `b` by `by`, declaring the worker as `agent`.
    pub(crate) async fn apply(
        &self,
        n: u128,
        b: u8,
        by: &ActorRef,
        agent: DesiredAgent,
    ) -> ApplyId {
        self.commit(n, b, by, agent, draft()).await.0
    }

    /// An apply by `by` that changes only the worker's rules, committed with `record` as its
    /// ledger entry (a pre-approved one in `preapprover_tests`, SPA-626).
    pub(crate) async fn apply_recorded(
        &self,
        n: u128,
        b: u8,
        by: &ActorRef,
        record: LedgerDraft,
    ) -> ApplyId {
        let agent = worker(Some(AgentChange::Changed), &[AgentSection::Rules]);
        self.commit(n, b, by, agent, record).await.0
    }

    async fn commit(
        &self,
        n: u128,
        b: u8,
        by: &ActorRef,
        agent: DesiredAgent,
        record: LedgerDraft,
    ) -> (ApplyId, AgentRef) {
        let apply_id = ApplyId::from_ulid(Ulid::from_parts(6, n));
        let expected = BundleRepo::active(&*self.store, &OrgId::default())
            .await
            .unwrap()
            .map(|a| a.bundle_hash);
        let stage = StageApply {
            apply_id,
            org_id: OrgId::default(),
            bundle: bundle(b, by),
            expected_active: expected,
            applied_by: by.clone(),
            request_id: None,
            diff_json: "{}".to_owned(),
            diff_version: 1,
            now: at(T0),
            step_up_use: None,
        };
        self.store.stage_apply(stage).await.unwrap();
        let commit = CommitApply {
            apply_id,
            org_id: OrgId::default(),
            projects: vec![DesiredProject {
                name: ProjectName::new("proj").unwrap(),
                desired: Desired::Present,
            }],
            agents: vec![agent],
            tool_servers: Vec::new(),
            labels: Vec::new(),
            record,
            now: at(T0),
        };
        let (_, ids) = self.store.commit_apply(commit).await.unwrap();
        *self.bundle.lock().unwrap() = BundleHash::from_bytes([b; 32]);
        *self.active_apply.lock().unwrap() = Some(apply_id);
        (apply_id, ids.into_values().next().unwrap())
    }

    /// An apply by `by` that changes only the worker's rules (R58, R73).
    pub(crate) async fn apply_rules(&self, n: u128, b: u8, by: &ActorRef) -> ApplyId {
        self.apply(
            n,
            b,
            by,
            worker(Some(AgentChange::Changed), &[AgentSection::Rules]),
        )
        .await
    }

    /// An apply by `by` that leaves the worker unchanged.
    pub(crate) async fn apply_unrelated(&self, n: u128, b: u8, by: &ActorRef) -> ApplyId {
        self.apply(n, b, by, worker(None, &[])).await
    }

    /// A signed-in user `n`, optionally holding `approvals:decide` on `projects`.
    pub(crate) async fn user(&self, n: u128, decide_on: Option<ProjectSet>) -> PrincipalId {
        let id = principal(n);
        let u = NewUser {
            id,
            org_id: OrgId::default(),
            iss: IssuerUrl::new("https://idp.example.com").unwrap(),
            sub: format!("user-{n}"),
            display: format!("User {n}"),
            placeholder: false,
            created_by: ActorRef::system(),
            now: at(T0),
        };
        self.store.create_user(&u, draft()).await.unwrap();
        if let Some(set) = decide_on {
            self.perms.0.lock().unwrap().insert(id, set);
        }
        id
    }

    /// Disables user `p` (as an admin would).
    pub(crate) async fn disable(&self, p: PrincipalId) {
        IdentityRepo::set_disabled(&*self.store, &p, true, self.now(), draft())
            .await
            .unwrap();
    }

    /// A service account `n` that (wrongly) holds `approvals:decide` everywhere.
    pub(crate) async fn service_account(&self, n: u128) -> PrincipalId {
        let id = principal(n);
        let a = NewServiceAccount {
            id,
            org_id: OrgId::default(),
            name: ServiceAccountName::new(format!("ci-{n}")).unwrap(),
            display: format!("CI {n}"),
            created_by: ActorRef::system(),
            now: at(T0),
        };
        self.store
            .create_service_account(&a, draft())
            .await
            .unwrap();
        self.perms.0.lock().unwrap().insert(id, ProjectSet::All);
        id
    }

    /// Grants `approvals:decide` on the worker's project.
    pub(crate) fn in_project(&self) -> ProjectSet {
        ProjectSet::Some([self.project].into_iter().collect())
    }

    /// Opens an approval for call `call` (grant hash `[call; 32]`) under the active bundle.
    pub(crate) async fn open(&self, call: u8, widen: bool, step_up: StepUpRequirement) -> Approval {
        let req = self.ask(call, widen, step_up);
        let now = self.clock.now();
        let OpenOutcome::Opened(id) = self.book.open_or_reuse(req, now).await.unwrap() else {
            panic!("not opened");
        };
        self.book.pending.get(id).map(|a| (*a).clone()).unwrap()
    }

    pub(crate) fn ask(&self, call: u8, widen: bool, step_up: StepUpRequirement) -> OpenApproval {
        let args = format!(r#"{{"arguments":{{"n":{call}}},"server":"ops","tool":"restart"}}"#);
        OpenApproval {
            project_id: self.project,
            agent_id: self.agent,
            generation: Generation::FIRST,
            bundle_hash: *self.bundle.lock().unwrap(),
            opening_apply: *self.active_apply.lock().unwrap(),
            server: ServerRef {
                scheme: "http".to_owned(),
                host: "host.openshell.internal".to_owned(),
                port: 7450,
                path: "/tools/ops/mcp".to_owned(),
            },
            tool: "restart".to_owned(),
            canonical_call: CanonicalCall::from_jcs(args.into_bytes()).unwrap(),
            grant_hash: GrantHash::from_bytes([call; 32]),
            rule_ids: Vec::new(),
            ttl: None,
            widen_allowed: widen,
            step_up,
            required_approvals: 1,
            origin: ApprovalOrigin {
                sandbox_id: SandboxId::new("sbx-1").unwrap(),
                decision_id: DecisionId::from_ulid(Ulid::from_parts(2, u128::from(call))),
                request_id: "req-1".to_owned(),
            },
            engine_id: EngineId::new("cedar@4.14.0").unwrap(),
            call_hash: Hash32::from_bytes([call; 32]),
        }
    }

    /// The stored approval and its decisions.
    pub(crate) async fn stored(
        &self,
        id: ApprovalId,
    ) -> (Approval, Vec<fort_core::approval::ApprovalDecisionRecord>) {
        ApprovalRepo::get(&*self.store, id).await.unwrap().unwrap()
    }

    pub(crate) fn now(&self) -> TimestampMs {
        self.clock.now()
    }
}
