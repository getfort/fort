//! Fixtures shared by the gate's unit tests: a gate on fakes and the example-a IR (design/01
//! §7.3 worked example A: project `sre`, agent `sre-agent`, tool server `ops`).

use std::collections::BTreeSet;
use std::sync::{Arc, Weak};
use std::time::Duration;

use fort_core::attest::{AttestKey, AttestKeys};
use fort_core::gate::{AgentIds, EntryConfig, EntryKind};
use fort_core::identity::{AuthzTarget, Caller, Permission, PermissionCheck, ProjectSet};
use fort_core::ledger::{DecisionSink, LedgerRecord, LedgerUnavailable, RecordSlot, RecordTicket};
use fort_core::limiter::NoopLimiter;
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::policy_ir::PolicyIr;
use fort_core::runtime::{ApplyId, ReconcileTrigger};
use fort_core::{AgentId, AgentRef, BundleHash, Clock, Generation, SandboxId, SystemClock};
use fort_store::repos::{ApprovalRepo, GrantRepo};
use fort_testkit::repos::FakeStore;
use fort_warden_approvals::{ApprovalBook, BookDeps, Stops, StopsDeps};
use fort_warden_inspect::ParseLimits;
use fort_warden_policy::ReferenceEngine;

use crate::state::{Gate, GateConfig, GateDeps};

/// The example-a agent's id. The ids are those the pipeline tests' `FakeStore` gives the rows
/// it is seeded with (`pipeline/tests/book.rs`), in order.
pub(crate) const AGENT: &str = "00000000020000000000000002";
/// A probe agent's id.
pub(crate) const PROBE_AGENT: &str = "00000000020000000000000007";
/// Project ids.
pub(crate) const SRE_PROJECT: &str = "00000000020000000000000001";
pub(crate) const PROBE_PROJECT_ID: &str = "00000000020000000000000005";

pub(crate) struct Fakes;
impl DecisionSink for Fakes {
    fn try_reserve(&self) -> Result<RecordSlot, LedgerUnavailable> {
        Err(LedgerUnavailable::Stopped)
    }
    fn try_record(&self, _: LedgerRecord) -> Result<RecordTicket, LedgerUnavailable> {
        Err(LedgerUnavailable::Stopped)
    }
}
impl PermissionCheck for Fakes {
    fn check(&self, _: &Caller, _: Permission, _: AuthzTarget) -> bool {
        false
    }
    fn allowed_projects(&self, _: &Caller, _: Permission) -> ProjectSet {
        ProjectSet::Some(BTreeSet::new())
    }
}
impl ApprovalNotifier for Fakes {
    fn notify(&self, _: ApprovalEvent) {}
}
impl ReconcileTrigger for Fakes {
    fn enqueue(&self, _: AgentId) {}
}

pub(crate) fn gate() -> Gate {
    Gate::new(deps().0)
}

/// The dependencies [`gate`] is built from, and its (not yet loaded) stop switch.
pub(crate) fn deps() -> (GateDeps, Arc<Stops>) {
    let store = Arc::new(FakeStore::new());
    deps_on(store.clone(), store, Arc::new(SystemClock))
}

/// [`deps`] over `store`, with `grants` for the book's grant writes and `clock` for the book
/// and the stop switch. The stop switch is bound to the book.
pub(crate) fn deps_on(
    store: Arc<FakeStore>,
    grants: Arc<dyn GrantRepo>,
    clock: Arc<dyn Clock>,
) -> (GateDeps, Arc<Stops>) {
    deps_with(store.clone(), grants, store, clock, Arc::new(Fakes))
}

/// A `PermissionCheck` that lets every caller decide approvals (and nothing else): the book's
/// RBAC check 8 passes, so a test reaches the anti-self-approval rules (APR-003).
pub(crate) struct AllowDecide;
impl PermissionCheck for AllowDecide {
    fn check(&self, _: &Caller, p: Permission, _: AuthzTarget) -> bool {
        p == Permission::ApprovalsDecide
    }
    fn allowed_projects(&self, _: &Caller, _: Permission) -> ProjectSet {
        ProjectSet::Some(BTreeSet::new())
    }
}

/// [`deps_on`] with the book's approval writes through `approvals` and its RBAC answered by
/// `permissions`.
pub(crate) fn deps_with(
    store: Arc<FakeStore>,
    grants: Arc<dyn GrantRepo>,
    approvals: Arc<dyn ApprovalRepo>,
    clock: Arc<dyn Clock>,
    permissions: Arc<dyn PermissionCheck>,
) -> (GateDeps, Arc<Stops>) {
    let book = Arc::new(ApprovalBook::new(BookDeps {
        permissions,
        notifier: Arc::new(Fakes),
        clock: Arc::clone(&clock),
        approval_repo: approvals,
        grant_repo: grants,
        step_up_repo: store.clone(),
        agent_repo: store.clone(),
        bundle_repo: store.clone(),
        identity_repo: store.clone(),
        local_accounts: Some(store.clone() as _),
        ledger: Arc::new(fort_testkit::ledger::FakeLedger::new()),
        config: fort_config::approvals::ApprovalsConfig::default(),
        group_max_age: Duration::from_hours(168),
    }));
    let stops = Arc::new(Stops::new(StopsDeps {
        book: Arc::clone(&book),
        stop_repo: store.clone(),
        agents: Arc::new(fort_warden_approvals::stop::RepoAgents(store)),
        reconcile: Arc::new(Fakes),
        clock,
    }));
    let weak: Weak<dyn fort_core::approval::StopSwitch> = Arc::downgrade(&stops) as _;
    book.bind_stops(weak);
    let deps = GateDeps {
        config: GateConfig {
            deadline: Duration::from_millis(400),
            store_timeout: Duration::from_millis(100),
            signal_budget: Duration::from_millis(50),
            max_inflight_per_sandbox: 32,
            max_inflight_total: 1024,
            limits: ParseLimits::default(),
            relay_host: "host.openshell.internal".into(),
            relay_port: 7450,
            store_tool_arguments: true,
            max_call_bytes: 16_384,
            durable_wait: None,
        },
        engine: Arc::new(ReferenceEngine),
        book,
        stops: Arc::clone(&stops) as Arc<dyn fort_core::approval::StopSwitch>,
        ledger: Arc::new(Fakes),
        signals: Vec::new(),
        limiter: Arc::new(NoopLimiter),
        attest: Arc::new(AttestKeys {
            current: AttestKey::new([7; 32].into()),
            previous: None,
        }),
        clock: Arc::new(SystemClock),
    };
    (deps, stops)
}

/// The example-a IR (`crates/fort-warden-policy/tests/vectors/decisions/example-a.ir.json`).
pub(crate) fn example_ir() -> Arc<PolicyIr> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fort-warden-policy/tests/vectors/decisions/example-a.ir.json"
    );
    Arc::new(serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap())
}

/// The example-a IR under `project`/`agent` instead of `sre`/`sre-agent`, with another hash.
pub(crate) fn renamed_ir(project: &str, agent: &str, hash: u8) -> Arc<PolicyIr> {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fort-warden-policy/tests/vectors/decisions/example-a.ir.json"
    ))
    .unwrap()
    .replace("sre-agent", agent)
    .replace("\"sre", &format!("\"{project}"))
    .replace("sre/", &format!("{project}/"));
    let mut ir: PolicyIr = serde_json::from_str(&text).unwrap();
    ir.bundle_hash = BundleHash::from_bytes([hash; 32]);
    Arc::new(ir)
}

/// The `AgentRef` of `project`/`name` with `id`, in project `project_id`.
pub(crate) fn agent_ref(id: &str, project_id: &str, project: &str, name: &str) -> AgentRef {
    AgentRef {
        id: id.parse().unwrap(),
        project_id: project_id.parse().unwrap(),
        project_name: project.parse().unwrap(),
        name: name.parse().unwrap(),
    }
}

/// `ids` for one agent.
pub(crate) fn ids_of(r: &AgentRef) -> Arc<AgentIds> {
    Arc::new(AgentIds::from([(r.key(), r.clone())]))
}

/// The example-a agent.
pub(crate) fn sre() -> AgentRef {
    agent_ref(AGENT, SRE_PROJECT, "sre", "sre-agent")
}

/// Its id.
pub(crate) fn agent() -> AgentId {
    AGENT.parse().unwrap()
}

/// The apply that made a test bundle active (APR-003 rule b).
pub(crate) fn apply_id() -> ApplyId {
    ApplyId::from_ulid(ulid::Ulid::from_parts(6, 1))
}

/// A sandbox id; `n` picks one of several.
pub(crate) fn sandbox(n: u8) -> SandboxId {
    SandboxId::new(format!("5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a9{n}")).unwrap()
}

/// Generation `g`.
pub(crate) fn generation(g: u64) -> Generation {
    Generation::new(g).unwrap()
}

/// An entry config naming the example-a agent.
pub(crate) fn entry(g: u64, bundle: BundleHash) -> EntryConfig {
    EntryConfig {
        agent_id: agent(),
        generation: generation(g),
        bundle_hash: bundle,
        kind: EntryKind::Mcp,
    }
}

/// The five default methods the compiler adds (R16).
pub(crate) fn default_methods() -> BTreeSet<&'static str> {
    BTreeSet::from([
        "initialize",
        "notifications/initialized",
        "notifications/cancelled",
        "tools/list",
        "ping",
    ])
}

#[test]
fn fixtures_parse() {
    assert_eq!(example_ir().projects.len(), 1);
}
