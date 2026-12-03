//! Fixtures for the book's tests: a stop switch and notifier the tests steer, a book over a
//! [`MemStore`], and approval, ask and grant values.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{
    Approval, ApprovalOrigin, Grant, GrantScope, GrantState, StopChange, StopError, StopOutcome,
    StopReason, StopScope, StopSwitch, StopTarget, StopVia,
};
use fort_core::identity::{AuthzTarget, Caller, Permission, PermissionCheck, ProjectSet};
use fort_core::ledger::Hash32;
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{
    ActorRef, AgentId, BundleHash, DecisionId, EngineId, Generation, GrantId, ProjectId, SandboxId,
    SystemClock,
};
use fort_store::repos::{AgentRepo, ApprovalRepo, BundleRepo, GrantRepo, IdentityRepo, StepUpRepo};
use fort_testkit::ledger::FakeLedger;
use fort_testkit::repos::FakeStore;
use tokio::sync::broadcast;
use ulid::Ulid;

use super::test_store::MemStore;
use super::{ApprovalBook, BookDeps, OpenApproval};

/// A stop switch the test sets directly.
#[derive(Default)]
pub(crate) struct TestStops {
    pub agents: Mutex<HashSet<AgentId>>,
    pub all: AtomicBool,
}

#[async_trait]
impl StopSwitch for TestStops {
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
        if self.all.load(Ordering::SeqCst) {
            return Some(StopScope::All);
        }
        let agents = self.agents.lock().unwrap_or_else(PoisonError::into_inner);
        agents.contains(&a).then_some(StopScope::Agent(a))
    }
    fn subscribe(&self) -> broadcast::Receiver<StopChange> {
        broadcast::channel(1).1
    }
}

/// Records every event the notifier receives.
#[derive(Default)]
pub(crate) struct Recorder(pub Mutex<Vec<ApprovalEvent>>);

impl ApprovalNotifier for Recorder {
    fn notify(&self, ev: ApprovalEvent) {
        self.0.lock().unwrap().push(ev);
    }
}

struct AllowAll;
impl PermissionCheck for AllowAll {
    fn check(&self, _: &Caller, _: Permission, _: AuthzTarget) -> bool {
        true
    }
    fn allowed_projects(&self, _: &Caller, _: Permission) -> ProjectSet {
        ProjectSet::All
    }
}

/// A book over a [`MemStore`] with a bound [`TestStops`].
pub(crate) struct Rig {
    pub book: Arc<ApprovalBook>,
    pub store: Arc<MemStore>,
    pub stops: Arc<TestStops>,
    pub notes: Arc<Recorder>,
}

impl Rig {
    /// A ready book over an empty store (as after a rebuild of nothing).
    pub(crate) fn new(config: ApprovalsConfig) -> Self {
        let store = Arc::new(MemStore::default());
        let rig = Self::over(store, config);
        rig.book.set_ready(true);
        rig
    }

    /// A fresh book over an existing store (a restart); not ready until `rebuild`.
    pub(crate) fn over(store: Arc<MemStore>, config: ApprovalsConfig) -> Self {
        let notes = Arc::new(Recorder::default());
        // The M05a tests never decide, so the decision facts come from an empty fake.
        let facts = Arc::new(FakeStore::new());
        let book = Arc::new(ApprovalBook::new(BookDeps {
            permissions: Arc::new(AllowAll),
            notifier: Arc::clone(&notes) as Arc<dyn ApprovalNotifier>,
            clock: Arc::new(SystemClock),
            approval_repo: Arc::clone(&store) as Arc<dyn ApprovalRepo>,
            grant_repo: Arc::clone(&store) as Arc<dyn GrantRepo>,
            step_up_repo: Arc::clone(&store) as Arc<dyn StepUpRepo>,
            agent_repo: Arc::clone(&facts) as Arc<dyn AgentRepo>,
            bundle_repo: Arc::clone(&facts) as Arc<dyn BundleRepo>,
            identity_repo: facts as Arc<dyn IdentityRepo>,
            local_accounts: None,
            ledger: Arc::new(FakeLedger::new()),
            config,
            group_max_age: Duration::from_hours(168),
        }));
        let stops = Arc::new(TestStops::default());
        let weak: Weak<dyn StopSwitch> =
            Arc::downgrade(&(Arc::clone(&stops) as Arc<dyn StopSwitch>));
        assert!(book.bind_stops(weak));
        Self {
            book,
            store,
            stops,
            notes,
        }
    }
}

pub(crate) fn agent(n: u128) -> AgentId {
    AgentId::from_ulid(Ulid::from_parts(1, n))
}

pub(crate) fn project() -> ProjectId {
    ProjectId::from_ulid(Ulid::from_parts(1, 9_000))
}

pub(crate) fn decision(n: u128) -> DecisionId {
    DecisionId::from_ulid(Ulid::from_parts(2, n))
}

/// An ask of `agent` (generation `generation`) on call `call` (its grant hash is `[call; 32]`).
pub(crate) fn ask(agent: AgentId, generation: u64, call: u8) -> OpenApproval {
    OpenApproval {
        project_id: project(),
        agent_id: agent,
        generation: Generation::new(generation).unwrap(),
        bundle_hash: BundleHash::from_bytes([7; 32]),
        opening_apply: Some(fort_core::runtime::ApplyId::from_ulid(Ulid::from_parts(
            6, 1,
        ))),
        server: ServerRef {
            scheme: "http".to_owned(),
            host: "host.openshell.internal".to_owned(),
            port: 7450,
            path: "/tools/ops/mcp".to_owned(),
        },
        tool: "restart_deployment".to_owned(),
        canonical_call: CanonicalCall::from_jcs(br#"{"arguments":{}}"#.to_vec()).unwrap(),
        grant_hash: GrantHash::from_bytes([call; 32]),
        rule_ids: Vec::new(),
        ttl: None,
        widen_allowed: true,
        step_up: StepUpRequirement::Any,
        required_approvals: 1,
        origin: ApprovalOrigin {
            sandbox_id: SandboxId::new("sbx-1").unwrap(),
            decision_id: decision(u128::from(call)),
            request_id: "req-1".to_owned(),
        },
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        call_hash: Hash32::from_bytes([call; 32]),
    }
}

/// The grant an approve of `a` creates.
pub(crate) fn grant_for(
    a: &Approval,
    n: u128,
    scope: GrantScope,
    uses: u32,
    ttl: Duration,
) -> Grant {
    Grant {
        id: GrantId::from_ulid(Ulid::from_parts(3, n)),
        approval_id: a.id,
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
        scope,
        max_uses: uses,
        remaining_uses: uses,
        state: GrantState::Active,
        created_at: a.requested_at,
        expires_at: a.requested_at.saturating_add(ttl),
        last_used_at: None,
        revoked_reason: None,
    }
}
