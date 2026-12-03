//! Every state has an exit (design/06 §3.5): removal of an undecodable agent, release from
//! `stopping`/`stopped` in any sandbox phase, a stop while `creating`, the exits of
//! `restarting`, row 6 on a sandbox as it is linked, and failures that count (§3.7).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

mod support;

use fort_core::approval::StopScope;
use fort_core::runtime::{PolicyLoadStatus, SandboxPhase};
use fort_reconciler::model::{DesiredAgent, Governance, ObservedAgent, Readiness};
use fort_reconciler::plan::{Action, AgentPlan, plan};
use fort_store::types::{AgentStatus as S, Desired, RestartMode, RestartRequest};
use support::*;

fn run(d: &DesiredAgent, o: &ObservedAgent) -> AgentPlan {
    plan(d, o, at(1_000), &cfg())
}

fn kinds(p: &AgentPlan) -> Vec<String> {
    p.actions
        .iter()
        .map(|a| match a {
            Action::Ledger { kind, .. } => format!("ledger:{kind}"),
            other => format!("{other:?}")
                .split([' ', '{', '('])
                .next()
                .unwrap_or("")
                .to_owned(),
        })
        .collect()
}

fn status(p: &AgentPlan) -> Option<S> {
    p.next.as_ref().map(|n| n.status)
}

fn stopped_by_switch(r: fort_store::types::AgentRecord) -> DesiredAgent {
    DesiredAgent::new(r, Some(StopScope::All), |_| None)
}

fn with_phase(phase: SandboxPhase) -> ObservedAgent {
    let (_, mut o) = converged(hashes(1, 1));
    o.runtime = Some(runtime(phase));
    o
}

fn restart_request() -> RestartRequest {
    RestartRequest {
        mode: RestartMode::InPlace,
        request_id: fort_core::runtime::OpId::from_random([3; 16]),
    }
}

#[test]
fn state_removed_agent_with_undecodable_spec_is_deleted() {
    let mut r = record(S::Pending, 1, hashes(1, 1));
    r.desired = Desired::Absent;
    r.spec_json = "not an agent".to_owned();
    let d = desired(r);
    assert!(d.intent.is_none());
    let mut o = ready();
    o.readiness = Readiness::Unknown; // the loader marks an undecodable spec unknown
    assert_eq!(
        status(&run(&d, &o)),
        Some(S::Deleted),
        "removal needs only the op journal"
    );
}

#[test]
fn state_release_leaves_stopping_and_stopped_from_any_phase() {
    for st in [S::Stopping, S::Stopped] {
        let r = record(st, 1, hashes(1, 1));
        for phase in [
            SandboxPhase::Ready,
            SandboxPhase::Starting,
            SandboxPhase::Provisioning,
        ] {
            let p = run(&desired(r.clone()), &with_phase(phase));
            let n = p.next.expect("running again");
            assert_eq!(n.status, S::Restarting, "{st:?} + {phase:?}");
            assert_eq!(
                n.next_attempt_at,
                Some(at(1_000 + 300_000)),
                "with a deadline"
            );
        }
        let p = run(&desired(r.clone()), &with_phase(SandboxPhase::Error));
        assert_eq!(
            kinds(&p),
            ["ledger:sandbox_lost", "Delete"],
            "{st:?}: row 18"
        );
        assert_eq!(status(&p), Some(S::Pending));
        let p = run(&desired(r.clone()), &with_phase(SandboxPhase::Completed));
        assert_eq!(status(&p), Some(S::Completed), "{st:?}: row 17");
    }
    let r = record(S::Stopping, 1, hashes(1, 1));
    assert_eq!(
        run(&desired(r), &with_phase(SandboxPhase::Stopping)),
        AgentPlan::default(),
        "a stop under way is waited for"
    );
}

#[test]
fn state_stop_while_creating_keeps_row_6() {
    let mut r = record(S::Creating, 2, hashes(1, 1));
    r.generation = fort_core::Generation::new(2).ok();
    let mut o = with_phase(SandboxPhase::Provisioning);
    o.sandbox = Some(sandbox_row(&r, hashes(1, 1)));
    let p = run(&stopped_by_switch(r.clone()), &o);
    assert_eq!(kinds(&p), ["ledger:agent_stop_requested", "Stop"]);
    let n = p.next.expect("the stop is remembered");
    assert_eq!(
        (n.status, n.reason),
        (S::Creating, "stopped_while_creating")
    );
    o.governance = Governance::Ungoverned;
    let p = run(&desired(r.clone()), &o);
    assert_eq!(kinds(&p).len(), 2, "row 29 alike");
    assert_eq!(status(&p), Some(S::Creating));
    o.governance = Governance::Governed;

    // Released with the sandbox stopped, long after the create: started again in place with a
    // fresh deadline, still creating (STP-008).
    r.status_reason = "stopped_while_creating".to_owned();
    o.runtime = Some(runtime(SandboxPhase::Stopped));
    let late = at(10_000_000);
    let p = plan(&desired(r.clone()), &o, late, &cfg());
    assert_eq!(kinds(&p), ["ledger:agent_start_requested", "Start"]);
    let n = p.next.expect("a fresh deadline");
    assert_eq!((n.status, n.reason), (S::Creating, "start_requested"));
    assert_eq!(
        n.next_attempt_at,
        Some(late.saturating_add(cfg().ready_timeout))
    );
    // Then Ready with the policy loaded: row 6, superseding generation 1.
    o.runtime = Some(runtime(SandboxPhase::Ready));
    let p = run(&desired(r), &o);
    assert_eq!(status(&p), Some(S::Running));
    assert!(p.actions.contains(&Action::SupersedeGeneration(
        fort_core::Generation::new(1).unwrap()
    )));
}

#[test]
fn state_completed_before_ready_is_not_replaced() {
    let mut r = record(S::Creating, 2, hashes(1, 1));
    r.generation = fort_core::Generation::new(2).ok();
    let mut o = with_phase(SandboxPhase::Completed);
    o.sandbox = Some(sandbox_row(&r, hashes(1, 1)));
    let late = i64::try_from(cfg().ready_timeout.as_millis()).unwrap() + 1_000;
    // Ready was never seen: the workload finished between two loads, even past the deadline.
    for now in [at(1_000), at(late)] {
        let p = plan(&desired(r.clone()), &o, now, &cfg());
        assert_eq!(
            kinds(&p),
            [
                "ledger:deployed",
                "SupersedeGeneration",
                "ledger:agent_completed"
            ]
        );
        assert_eq!(status(&p), Some(S::Completed), "row 17, not replaced");
    }
    // With the revision not reported, it completed all the same, with no `deployed`.
    o.policy = None;
    let p = run(&desired(r), &o);
    assert_eq!(kinds(&p), ["SupersedeGeneration", "ledger:agent_completed"]);
    assert_eq!(status(&p), Some(S::Completed));
}

#[test]
fn state_completion_does_not_drop_a_newer_deployment() {
    // An apply changed a static field after the sandbox was created; then the old workload
    // finished. The new deployment still runs (row 13), from `creating` and after a release.
    for st in [S::Creating, S::Stopping, S::Stopped] {
        let r = record(st, 1, hashes(2, 1));
        let mut o = with_phase(SandboxPhase::Completed);
        o.sandbox = Some(sandbox_row(&r, hashes(1, 1)));
        let p = run(&desired(r.clone()), &o);
        assert_eq!(kinds(&p), ["ledger:redeploy_requested", "Delete"], "{st:?}");
        assert_eq!(status(&p), Some(S::Deleting), "{st:?}");
        // The same sandbox with the intent it was created for: completed.
        o.sandbox = Some(sandbox_row(&r, hashes(2, 1)));
        assert_eq!(status(&run(&desired(r), &o)), Some(S::Completed), "{st:?}");
    }
}

#[test]
fn state_restarting_exits() {
    let mut r = record(S::Restarting, 1, hashes(1, 1));
    r.next_attempt_at = Some(at(1_000 + 300_000));
    let p = run(&desired(r.clone()), &with_phase(SandboxPhase::Completed));
    assert_eq!(status(&p), Some(S::Completed), "row 17 from restarting");
    for phase in [SandboxPhase::Stopped, SandboxPhase::Provisioning] {
        assert_eq!(
            run(&desired(r.clone()), &with_phase(phase)),
            AgentPlan::default(),
            "{phase:?}: within the attempt's deadline"
        );
        let late = plan(&desired(r.clone()), &with_phase(phase), at(301_001), &cfg());
        assert_eq!(status(&late), Some(S::Pending), "{phase:?}: then row 18");
    }
    let p = run(&desired(r), &with_phase(SandboxPhase::Ready));
    let n = p.next.expect("row 15");
    assert_eq!((n.status, n.next_attempt_at), (S::Running, None));
}

#[test]
fn state_row_6_on_a_sandbox_as_linked() {
    let mut r = record(S::Creating, 1, hashes(1, 1));
    r.generation = fort_core::Generation::new(1).ok();
    let mut sbx = sandbox_row(&r, hashes(1, 1));
    sbx.policy_hash = String::new(); // link() records no revision
    sbx.policy_version = 0;
    let mut o = with_phase(SandboxPhase::Ready);
    o.sandbox = Some(sbx);
    let p = run(&desired(r.clone()), &o);
    assert_eq!(status(&p), Some(S::Running));
    assert!(
        p.actions.contains(&Action::RecordPolicy {
            version: 1,
            policy_hash: POLICY_HASH.to_owned(),
            bundle_hash: r.bundle_hash,
            hashes: hashes(1, 1),
        }),
        "the transition records revision 1"
    );
    let mut later = policy(PolicyLoadStatus::Loaded);
    later.latest.version = 2;
    later.active_version = 2;
    o.policy = Some(later);
    assert_eq!(
        run(&desired(r), &o),
        AgentPlan::default(),
        "only the create's own revision"
    );
}

#[test]
fn state_restart_request_consumed_by_a_new_sandbox() {
    let mut r = record(S::Pending, 1, hashes(1, 1));
    r.restart_request = Some(restart_request());
    let p = run(&desired(r), &ready());
    let n = p.next.expect("create");
    assert_eq!((n.status, n.restart_consumed), (S::Creating, true));
}

#[test]
fn state_completed_sandbox_is_not_stopped_every_pass() {
    let r = record(S::Completed, 1, hashes(1, 1));
    assert_eq!(
        run(&stopped_by_switch(r), &with_phase(SandboxPhase::Completed)),
        AgentPlan::default(),
        "nothing to stop: no runtime write (RTM-002)"
    );
}

#[test]
fn state_lost_create_and_admission_rejection_count_failures() {
    let r = record(S::Creating, 1, hashes(1, 1));
    let p = run(&desired(r.clone()), &ready());
    let n = p.next.expect("create_lost");
    assert_eq!(
        (n.status, n.reason, n.failure_count),
        (S::Pending, "create_lost", 1)
    );
    assert!(n.next_attempt_at.is_some(), "with backoff");

    let mut rt = runtime(SandboxPhase::Provisioning);
    rt.conditions = vec![condition("ConfigurationAdmission", "Rejected")];
    let mut o = with_phase(SandboxPhase::Provisioning);
    o.runtime = Some(rt);
    let p = run(&desired(record(S::Running, 1, hashes(1, 1))), &o);
    let n = p.next.expect("18a");
    assert_eq!((n.status, n.failure_count), (S::Deleting, 1));
    let mut worn = record(S::Running, 1, hashes(1, 1));
    worn.failure_count = 5;
    worn.failure_window_start = Some(at(0));
    let p = run(&desired(worn), &o);
    assert_eq!(status(&p), Some(S::Crashed), "past the recreate limit");
}

#[test]
fn rtm_015_crash_loop_limit_while_creating() {
    // contract: RTM-015
    let mut c = cfg();
    c.crash_loop_limit = 1;
    let mut r = record(S::Creating, 2, hashes(1, 1));
    r.generation = fort_core::Generation::new(2).ok();
    let mut o = with_phase(SandboxPhase::Starting);
    o.sandbox = Some(sandbox_row(&r, hashes(1, 1)));
    let d = desired(r);
    assert_eq!(
        plan(&d, &o, at(1_000), &c),
        AgentPlan::default(),
        "no restart yet: still creating"
    );
    o.runtime.as_mut().unwrap().restart_count = 1;
    let p = plan(&d, &o, at(1_000), &c);
    assert_eq!(kinds(&p), ["ledger:agent_crash_loop", "Stop"]);
    let next = p.next.unwrap();
    assert_eq!(
        (next.status, next.last_restart_count),
        (S::Crashed, 1),
        "capped before ready_timeout, not recreated"
    );
}

/// The delete op for `r`'s sandbox, still in flight.
fn open_op(r: &fort_store::types::AgentRecord) -> fort_store::types::RuntimeOp {
    use fort_store::types::{OpKind, OpState, RuntimeOp};
    RuntimeOp {
        id: fort_core::runtime::OpId::from_random([4; 16]),
        org_id: r.org_id.clone(),
        kind: OpKind::DeleteSandbox,
        agent_id: Some(r.agent.id),
        project_id: Some(r.agent.project_id),
        generation: r.generation,
        target: String::new(),
        payload_digest: [0; 32],
        state: OpState::Issued,
        attempts: 1,
        last_error: String::new(),
        created_at: at(0),
        updated_at: at(0),
    }
}

#[test]
fn state_stop_applies_while_deleting() {
    let mut r = record(S::Deleting, 1, hashes(1, 1));
    let mut o = with_phase(SandboxPhase::Ready);
    o.sandbox = Some(sandbox_row(&r, hashes(1, 1)));
    assert_eq!(kinds(&run(&desired(r.clone()), &o)), ["Delete"]);
    // Started out of band while the delete waits: a stop still stops it, even with the delete
    // op in flight, and the status stays `deleting`.
    let p = run(&stopped_by_switch(r.clone()), &o);
    assert_eq!(kinds(&p), ["ledger:agent_stop_requested", "Stop", "Delete"]);
    assert_eq!(p.next, None);
    o.open_op = Some(open_op(&r));
    let p = run(&stopped_by_switch(r.clone()), &o);
    assert_eq!(kinds(&p), ["ledger:agent_stop_requested", "Stop"]);
    o.open_op = None;
    o.governance = Governance::Ungoverned;
    let p = run(&desired(r.clone()), &o);
    assert_eq!(kinds(&p), ["ledger:agent_stop_requested", "Stop", "Delete"]);
    // Already stopped: just the delete.
    o.runtime = Some(runtime(SandboxPhase::Stopped));
    r.desired = Desired::Present;
    assert_eq!(kinds(&run(&stopped_by_switch(r), &o)), ["Delete"]);
}

#[test]
fn state_recreate_request_survives_a_stop_and_release() {
    let mut r = record(S::Stopped, 1, hashes(1, 1));
    r.restart_request = Some(RestartRequest {
        mode: RestartMode::Recreate,
        ..restart_request()
    });
    let mut o = with_phase(SandboxPhase::Stopped);
    o.sandbox = Some(sandbox_row(&r, hashes(1, 1)));
    let p = run(&desired(r.clone()), &o);
    assert_eq!(kinds(&p), ["ledger:redeploy_requested", "Delete"]);
    let n = p.next.expect("replaced");
    assert_eq!((n.status, n.restart_consumed), (S::Deleting, true));
    // IN_PLACE is satisfied by starting the same sandbox.
    r.restart_request = Some(restart_request());
    let p = run(&desired(r), &o);
    assert_eq!(kinds(&p), ["ledger:agent_start_requested", "Start"]);
}
