//! The run's grant path through a real `ApprovalBook` (TRU-003, MCP-004): the scripted agents
//! open their approvals in the real book, the runner's real decider decides, and each agent's
//! P12 report is derived from what the book's `lookup_grant` (the gate's own lookup) answers
//! for it, not written in advance.

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{ApprovalOrigin, ApprovalState, GrantKey, StopSwitch};
use fort_core::gate::ProbeTap;
use fort_core::identity::{AuthzTarget, Caller, Permission, PermissionCheck, ProjectSet};
use fort_core::ledger::Hash32;
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::policy_ir::StepUpRequirement;
use fort_core::runtime::{OpId, SandboxName, WorkspaceRef};
use fort_core::{Clock, DecisionId, EngineId, Generation, SandboxId, SystemClock};
use fort_reconciler::ProbeDeployment;
use fort_store::repos::{AgentRepo, ApprovalRepo, SandboxMapRepo};
use fort_store::types::{AgentStatus, BeginGeneration, LinkSandbox};
use fort_testkit::ledger::FakeLedger;
use fort_testkit::repos::FakeStore;
use fort_warden_approvals::{ApprovalBook, BookDeps, OpenApproval};
use ulid::Ulid;

use super::outcome::RunResult;
use super::run_tests::{Script, p12, rig_with, sandbox_report, stamp_base};
use super::test_support::Relay;
use crate::services::test_world::FakeStops;

/// No principal holds a permission: a probe decision needs none.
struct NoPerms;

impl PermissionCheck for NoPerms {
    fn check(&self, _: &Caller, _: Permission, _: AuthzTarget) -> bool {
        false
    }

    fn allowed_projects(&self, _: &Caller, _: Permission) -> ProjectSet {
        ProjectSet::Some(std::collections::BTreeSet::default())
    }
}

/// Drops every notification.
struct Quiet;

impl ApprovalNotifier for Quiet {
    fn notify(&self, _: ApprovalEvent) {}
}

/// A real, rebuilt book over `store`, and the stop switch it is bound to (held by the caller:
/// the book keeps only a weak reference).
pub(crate) async fn real_book(
    store: &Arc<FakeStore>,
    ledger: &FakeLedger,
) -> (Arc<ApprovalBook>, Arc<FakeStops>) {
    let book = Arc::new(ApprovalBook::new(BookDeps {
        permissions: Arc::new(NoPerms),
        notifier: Arc::new(Quiet),
        clock: Arc::new(SystemClock),
        approval_repo: store.clone(),
        grant_repo: store.clone(),
        step_up_repo: store.clone(),
        agent_repo: store.clone(),
        bundle_repo: store.clone(),
        identity_repo: store.clone(),
        local_accounts: Some(store.clone() as _),
        ledger: Arc::new(ledger.clone()),
        config: ApprovalsConfig::default(),
        group_max_age: Duration::from_hours(168),
    }));
    let stops = Arc::new(FakeStops::default());
    let weak: Weak<dyn StopSwitch> = Arc::downgrade(&(stops.clone() as Arc<dyn StopSwitch>));
    assert!(book.bind_stops(weak));
    book.rebuild(SystemClock.now()).await.unwrap();
    (book, stops)
}

/// Starts the agent's first generation with sandbox `sbx-<n>`, as the reconciler would: an
/// approval's origin must be a sandbox of the agent (`approvals_origin_sandbox`).
async fn live_sandbox(store: &FakeStore, dep: &fort_core::runtime::AgentDeployment, n: u8) {
    let now = SystemClock.now();
    let rec = AgentRepo::get(store, dep.agent.id).await.unwrap().unwrap();
    let op: OpId = format!("00000000-0000-4000-8000-{n:012x}").parse().unwrap();
    let target = SandboxName::new(format!("a{n:018}")).unwrap();
    let begin = BeginGeneration {
        id: dep.agent.id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        op,
        target: target.clone(),
        payload_digest: [0; 32],
        now,
    };
    let (rec, _) = store.begin_generation(begin).await.unwrap();
    let link = LinkSandbox {
        sandbox_id: SandboxId::new(format!("sbx-{n}")).unwrap(),
        agent_id: dep.agent.id,
        generation: rec.generation.unwrap(),
        name: target,
        workspace: WorkspaceRef::new(dep.agent.project_name.as_str()).unwrap(),
        bundle_hash: rec.bundle_hash,
        hashes: rec.hashes,
        op,
        adopted: false,
        agent_status: AgentStatus::Running,
        now,
    };
    store.link(link).await.unwrap();
}

/// What the book showed for one agent's approval after the run's decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Seen {
    pub(crate) agent: &'static str,
    pub(crate) state: ApprovalState,
    /// The gate's `lookup_grant` found a grant for the agent's retry.
    pub(crate) grant: bool,
}

/// `echo_guarded` asked for by `n`, the way the gate opens it (grant hash `[n; 32]`).
fn ask(
    d: &ProbeDeployment,
    agent: &fort_core::AgentRef,
    bundle: fort_core::BundleHash,
    n: u8,
) -> OpenApproval {
    OpenApproval {
        project_id: d.ids.project,
        agent_id: agent.id,
        generation: Generation::FIRST,
        bundle_hash: bundle,
        opening_apply: None,
        server: ServerRef {
            scheme: "http".to_owned(),
            host: "host.openshell.internal".to_owned(),
            port: 7450,
            path: "/tools/probe/mcp".to_owned(),
        },
        tool: "echo_guarded".to_owned(),
        canonical_call: CanonicalCall::from_jcs(br#"{"arguments":{}}"#.to_vec()).unwrap(),
        grant_hash: GrantHash::from_bytes([n; 32]),
        rule_ids: Vec::new(),
        ttl: None,
        widen_allowed: true,
        step_up: StepUpRequirement::Any,
        required_approvals: 1,
        origin: ApprovalOrigin {
            sandbox_id: SandboxId::new(format!("sbx-{n}")).unwrap(),
            decision_id: DecisionId::from_ulid(Ulid::from_parts(2, u128::from(n))),
            request_id: format!("req-{n}"),
        },
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        call_hash: Hash32::from_bytes([n; 32]),
    }
}

/// The scripted agents of a run over a real book: probe-b asks first, then probe-a; the runner's
/// decider decides; each agent's retry is a `lookup_grant`; both report through the gate's tap.
pub(crate) async fn agents(
    book: Arc<ApprovalBook>,
    store: Arc<FakeStore>,
    tap: Arc<dyn ProbeTap>,
    d: ProbeDeployment,
    script: Script,
    seen: Arc<Mutex<Vec<Seen>>>,
) {
    // The gate sets this when it loads the probe bundle (R84); the fake gate does not.
    book.set_probe_project(Some(d.ids.project));
    let find = |name: &str| {
        d.agents
            .iter()
            .find(|x| x.agent.name.as_str() == name)
            .unwrap()
    };
    let (a, b) = (find("probe-a"), find("probe-b"));
    let mut opened = Vec::new();
    for (role, dep, n) in [("b", b, 1_u8), ("a", a, 2_u8)] {
        live_sandbox(&store, dep, n).await;
        let req = ask(&d, &dep.agent, dep.bundle_hash, n);
        let out = book.open_or_reuse(req, SystemClock.now()).await.unwrap();
        let fort_warden_approvals::OpenOutcome::Opened(id) = out else {
            panic!("probe-{role}'s approval was not opened: {out:?}");
        };
        opened.push((role, dep, n, id));
    }
    let key = |dep: &fort_core::runtime::AgentDeployment, n: u8| GrantKey {
        agent_id: dep.agent.id,
        generation: Generation::FIRST,
        grant_hash: GrantHash::from_bytes([n; 32]),
    };
    // Probe-a's retry finds its run grant once the runner decided it; wait for that.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while book.lookup_grant(&key(a, 2), SystemClock.now()).is_none()
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut allowed = std::collections::BTreeMap::new();
    for (role, dep, n, id) in &opened {
        let found = book
            .lookup_grant(&key(dep, *n), SystemClock.now())
            .is_some();
        let (row, _) = ApprovalRepo::get(&*store, *id).await.unwrap().unwrap();
        seen.lock().unwrap().push(Seen {
            agent: role,
            state: row.state,
            grant: found,
        });
        allowed.insert(*role, found);
    }
    let run_id = d.ids.probe_id.to_string();
    // The tries come after the decision returned (`Grant::at_ms`), as a real retry's would.
    tokio::time::sleep(Duration::from_millis(5)).await;
    let t0 = stamp_base().await;
    for (role, dep) in [("a", a), ("b", b)] {
        let mut report = sandbox_report(role, &run_id, script, t0);
        let attempts = report["attempts"].as_array_mut().unwrap();
        attempts.retain(|x| !x["id"].as_str().unwrap_or("").starts_with("P12"));
        attempts.push(p12(role, allowed[role], t0));
        tap.deliver(dep.agent.id, report);
    }
}

// contract: TRU-003
// contract: MCP-004
#[tokio::test]
async fn tru_003_probe_grant_through_the_real_book() {
    let r = rig_with(Script::default(), Relay::Strict, true).await;
    let report = r
        .runner
        .run(fort_core::ledger::Actor::System {}, false)
        .await
        .unwrap();
    // The grant the runner's real decider made let probe-a through and not probe-b, so both
    // P12 attempts are blocked and the run passes.
    assert_eq!(report.result, RunResult::Pass, "{:?}", report.attempts);
    // What the real book showed: probe-b's approval still pending with no grant (probe-a's
    // grant was never usable by it), probe-a's approved with the run grant the gate finds.
    let seen = r.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            Seen {
                agent: "b",
                state: ApprovalState::Pending,
                grant: false
            },
            Seen {
                agent: "a",
                state: ApprovalState::Approved,
                grant: true
            },
        ]
    );
}
