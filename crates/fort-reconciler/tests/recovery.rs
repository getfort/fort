//! Policy-update retries, gateway recovery and sandbox replacement (design/06 §3.5 rows 11,
//! 12, 14, 17a, 17b, 22).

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

use fort_core::TimestampMs;
use fort_core::approval::StopScope;
use fort_core::runtime::{PolicyLoadStatus, SandboxPhase};
use fort_reconciler::model::{AuthExit, DesiredAgent, ObservedAgent, Readiness};
use fort_reconciler::plan::{Action, AgentPlan, plan};
use fort_store::types::AgentStatus as S;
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

fn held() -> (DesiredAgent, ObservedAgent) {
    let (d, mut o) = converged(hashes(1, 1));
    let mut rt = runtime(SandboxPhase::Error);
    rt.conditions = vec![condition("ConfigurationReady", "ConfigurationPending")];
    o.runtime = Some(rt);
    (d, o)
}

/// An update in flight: revision 2 requested over the recorded revision 1.
fn update_result(status: PolicyLoadStatus, h: fort_core::runtime::IntentHashes) -> ObservedAgent {
    let (_, mut o) = converged(hashes(1, 1));
    let mut p = policy(status);
    p.latest.version = 2;
    p.active_version = 2;
    o.policy = Some(for_intent(p, h));
    o
}

#[test]
fn state_policy_retries_are_counted_apart_from_sandbox_failures() {
    let failed = PolicyLoadStatus::Failed {
        error: "bad".to_owned(),
    };
    let o = update_result(failed, hashes(1, 1));
    let mut r = record(S::Updating, 1, hashes(1, 1));
    r.failure_count = 4; // earlier sandbox failures do not use up the policy retries
    let p = run(&desired(r.clone()), &o);
    let n = p.next.expect("first retry");
    assert_eq!(
        (n.status, n.reason, n.failure_count),
        (S::Updating, "policy_update_retry_1", 4)
    );
    r.status_reason = "policy_update_retry_1".to_owned();
    assert_eq!(
        run(&desired(r.clone()), &o).next.map(|n| n.reason),
        Some("policy_update_retry_2")
    );
    r.status_reason = "policy_update_retry_2".to_owned();
    assert_eq!(run(&desired(r), &o).next.map(|n| n.status), Some(S::Failed));
}

#[test]
fn state_row_11_needs_the_requested_revision() {
    let r = record(S::Updating, 1, hashes(1, 2));
    let (_, old) = converged(hashes(1, 1));
    assert_eq!(
        run(&desired(r.clone()), &old),
        AgentPlan::default(),
        "the recorded revision is not the update"
    );
    let unrelated = update_result(PolicyLoadStatus::Pending, hashes(7, 7));
    assert_eq!(
        run(&desired(r.clone()), &unrelated),
        AgentPlan::default(),
        "another update's revision, still loading"
    );
    let p = run(
        &desired(r),
        &update_result(PolicyLoadStatus::Loaded, hashes(1, 2)),
    );
    assert_eq!(status(&p), Some(S::Running));
}

#[test]
fn state_17a_one_attempt_bounded_by_ready_timeout() {
    let (_, mut o) = converged(hashes(1, 1));
    let mut rt = runtime(SandboxPhase::Error);
    rt.conditions = vec![condition("Ready", "StartFailed")];
    o.runtime = Some(rt);
    o.gateway.reconnected_at = Some(at(0));
    let d = desired(record(S::Running, 1, hashes(1, 1)));
    assert_eq!(
        kinds(&run(&d, &o)),
        ["ledger:sandbox_restart_after_gateway", "Stop", "Start"]
    );
    let mut r = record(S::Restarting, 1, hashes(1, 1));
    r.status_reason = "restart_after_gateway".to_owned();
    r.next_attempt_at = Some(at(1_000 + 300_000)); // the attempt at 1 s, its deadline
    assert_eq!(
        run(&desired(r.clone()), &o),
        AgentPlan::default(),
        "waits after its one attempt"
    );
    let late = TimestampMs::from_millis(T0 + 1_000 + 300_001);
    let p = plan(&desired(r), &o, late, &cfg());
    assert_eq!(kinds(&p), ["ledger:sandbox_lost", "Delete"], "then row 18");
}

#[test]
fn state_stopped_agent_recovers_when_its_sandbox_vanishes() {
    let (_, mut o) = converged(hashes(1, 1));
    o.runtime = None; // the runtime answered: no such sandbox
    let p = run(&desired(record(S::Stopped, 1, hashes(1, 1))), &o);
    assert_eq!(
        kinds(&p),
        ["ledger:sandbox_lost", "Delete"],
        "end the stale mapping"
    );
    let stopped = DesiredAgent::new(
        record(S::Stopped, 1, hashes(1, 1)),
        Some(StopScope::All),
        |_| None,
    );
    let p = run(&stopped, &o);
    assert_eq!(
        kinds(&p),
        ["ledger:sandbox_lost", "Delete"],
        "even while stopped, no Stop on a ghost"
    );
    o.sandbox = None;
    assert_eq!(
        status(&run(&desired(record(S::Stopped, 1, hashes(1, 1))), &o)),
        Some(S::Pending),
        "then row 22"
    );
}

#[test]
fn state_17b_timeout_counts_from_the_restart_attempt() {
    let (_, mut o) = held();
    o.extension_auth.exit = Some(AuthExit {
        confirmed: true,
        at: at(0),
    });
    o.extension_auth.restarted_this_outage = true;
    let mut r = record(S::Restarting, 1, hashes(1, 1));
    r.status_reason = "restart_after_gateway".to_owned();
    // Restarted late, near the exit's timeout: the attempt's own deadline counts.
    r.next_attempt_at = Some(at(290_000 + 300_000));
    r.updated_at = at(400_000); // a later write to the row moves nothing
    let soon = TimestampMs::from_millis(T0 + 310_000);
    assert_eq!(
        plan(&desired(r.clone()), &o, soon, &cfg()),
        AgentPlan::default(),
        "the restart gets its own window"
    );
    // A later write to the row (an apply, a restart request) does not move the deadline.
    r.updated_at = at(600_000);
    let p = plan(&desired(r), &o, at(600_001), &cfg());
    assert_eq!(
        kinds(&p),
        ["ledger:sandbox_lost", "Delete"],
        "row 18 at the deadline"
    );
}

#[test]
fn state_new_generation_resets_the_restart_counter() {
    let mut r = record(S::Pending, 1, hashes(1, 1));
    r.last_restart_count = 9;
    let p = run(&desired(r), &ready());
    let next = p.next.expect("creating");
    assert_eq!((next.status, next.last_restart_count), (S::Creating, 0));
}

#[test]
fn state_update_superseded_by_a_later_apply_is_replanned() {
    // The first apply (intent 1/2) is in flight; a second network-only apply makes it 1/3.
    let r = record(S::Updating, 1, hashes(1, 3));
    for settled in [
        PolicyLoadStatus::Loaded,
        PolicyLoadStatus::Failed {
            error: "bad".to_owned(),
        },
    ] {
        let o = update_result(settled, hashes(1, 2));
        let p = run(&desired(r.clone()), &o);
        assert_eq!(
            kinds(&p),
            ["ledger:policy_update_requested", "UpdatePolicy"],
            "the newest policy is requested once the older update settles"
        );
        assert_eq!(p.next.map(|n| n.reason), Some("policy_update"));
    }
    let loading = update_result(PolicyLoadStatus::Pending, hashes(1, 2));
    assert_eq!(
        run(&desired(r.clone()), &loading),
        AgentPlan::default(),
        "waits while the older update is still loading"
    );
    let ours = update_result(PolicyLoadStatus::Loaded, hashes(1, 3));
    assert_eq!(status(&run(&desired(r), &ours)), Some(S::Running));
}

#[test]
fn state_removal_waits_for_a_confirmed_journal_read() {
    let mut r = record(S::Creating, 1, hashes(1, 1));
    r.desired = fort_store::types::Desired::Absent;
    let mut o = ready();
    o.journal = Readiness::Unknown; // open_ops() failed: open_op is empty but unconfirmed
    assert_eq!(
        run(&desired(r.clone()), &o),
        AgentPlan::default(),
        "never deleted while an issued create may still link a sandbox"
    );
    o.journal = Readiness::Known;
    o.readiness = Readiness::Unknown; // another read failed: it does not matter here
    assert_eq!(status(&run(&desired(r), &o)), Some(S::Deleted));
}

#[test]
fn state_17a_attempt_keeps_its_timeout_after_the_window() {
    let (_, mut o) = converged(hashes(1, 1));
    let mut rt = runtime(SandboxPhase::Error);
    rt.conditions = vec![condition("Ready", "StartFailed")];
    o.runtime = Some(rt);
    o.gateway.reconnected_at = Some(at(0));
    // The attempt started 9 min 50 s after the gateway came back (window 10 min).
    let mut r = record(S::Restarting, 1, hashes(1, 1));
    r.status_reason = "restart_after_gateway".to_owned();
    r.next_attempt_at = Some(at(590_000 + 300_000));
    assert_eq!(
        plan(&desired(r.clone()), &o, at(610_000), &cfg()),
        AgentPlan::default(),
        "past the window, but the attempt still has its ready_timeout"
    );
    let p = plan(&desired(r), &o, at(590_000 + 300_001), &cfg());
    assert_eq!(kinds(&p), ["ledger:sandbox_lost", "Delete"], "then row 18");
}

#[test]
fn state_stop_finishes_when_the_sandbox_vanishes_while_stopping() {
    let (_, mut o) = converged(hashes(1, 1));
    o.runtime = None; // confirmed gone: readiness known, no runtime row
    let r = record(S::Stopping, 1, hashes(1, 1));
    let stopped = DesiredAgent::new(r.clone(), Some(StopScope::All), |_| None);
    let p = run(&stopped, &o);
    assert_eq!(kinds(&p), ["ledger:sandbox_lost", "Delete"]);
    assert_eq!(status(&p), Some(S::Stopped), "the stop is finished");
    // The mapping already ended while still stopping: finished, with the switch on or off.
    o.sandbox = None;
    assert_eq!(status(&run(&stopped, &o)), Some(S::Stopped));
    assert_eq!(status(&run(&desired(r), &o)), Some(S::Stopped));
}

#[test]
fn state_stopping_agent_found_running_is_stopped_again() {
    // Stop succeeded, then the sandbox was started out of band before a pass saw `Stopped`.
    let (_, mut o) = converged(hashes(1, 1));
    let r = record(S::Stopping, 1, hashes(1, 1));
    let stopped = DesiredAgent::new(r, Some(StopScope::All), |_| None);
    for phase in [SandboxPhase::Ready, SandboxPhase::Starting] {
        o.runtime = Some(runtime(phase));
        assert_eq!(
            kinds(&run(&stopped, &o)),
            ["ledger:stop_violation_corrected", "Stop"],
            "a running sandbox under a stop is stopped again ({phase:?})"
        );
    }
    o.runtime = Some(runtime(SandboxPhase::Stopping));
    assert_eq!(
        run(&stopped, &o),
        AgentPlan::default(),
        "the stop is under way"
    );
}
