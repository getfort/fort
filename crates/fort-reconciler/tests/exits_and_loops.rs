//! Crash loops count consecutive restarts (RTM-015), and a non-zero exit is a failure that
//! `restart: never` leaves unreplaced (owner decisions on #106; design/06 §3.5 rows 16–18, §3.7).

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

use fort_core::policy_ir::RestartPolicy;
use fort_core::runtime::SandboxPhase;
use fort_reconciler::model::{DesiredAgent, ObservedAgent};
use fort_reconciler::plan::{Action, AgentPlan, plan};
use fort_store::types::{AgentRecord, AgentStatus as S};
use support::*;

fn status(p: &AgentPlan) -> Option<S> {
    p.next.as_ref().map(|n| n.status)
}

fn replaces(p: &AgentPlan) -> bool {
    p.actions.iter().any(|a| {
        matches!(
            a,
            Action::Delete | Action::CreateAgent { .. } | Action::Start
        )
    })
}

fn live(
    status: S,
    phase: SandboxPhase,
    restarts: u32,
    exit: Option<i32>,
) -> (AgentRecord, ObservedAgent) {
    let r = record(status, 1, hashes(1, 1));
    let (_, mut o) = converged(hashes(1, 1));
    o.sandbox = Some(sandbox_row(&r, hashes(1, 1)));
    let mut rt = runtime(phase);
    rt.restart_count = restarts;
    rt.exit_code = exit;
    o.runtime = Some(rt);
    (r, o)
}

fn never(mut r: AgentRecord) -> AgentRecord {
    r.spec_json = r.spec_json.replace("\"on_failure\"", "\"never\"");
    r
}

#[test]
fn rtm_015_crash_loop_counts_consecutive_restarts() {
    // contract: RTM-015
    let limit = cfg().crash_loop_limit;
    // A long-lived agent with many restarts in total, but a streak of only a few.
    let (mut r, o) = live(S::Restarting, SandboxPhase::Starting, 25, None);
    r.last_restart_count = 20;
    let p = plan(&desired(r.clone()), &o, at(1_000), &cfg());
    assert_ne!(status(&p), Some(S::Crashed), "25 in total, 5 in a row");
    // The streak reaches the limit: capped.
    let (_, o) = live(S::Restarting, SandboxPhase::Starting, 20 + limit, None);
    let p = plan(&desired(r.clone()), &o, at(1_000), &cfg());
    assert_eq!(status(&p), Some(S::Crashed), "{limit} in a row");
    // A restart keeps the streak's base.
    let (mut r, o) = live(S::Running, SandboxPhase::Starting, 21, None);
    r.last_restart_count = 20;
    let n = plan(&desired(r.clone()), &o, at(1_000), &cfg())
        .next
        .unwrap();
    assert_eq!((n.status, n.last_restart_count), (S::Restarting, 20));
    // Ready at 21: the wait begins, with its own time.
    let (_, o) = live(S::Running, SandboxPhase::Ready, 21, None);
    let n = plan(&desired(r.clone()), &o, at(1_000), &cfg())
        .next
        .unwrap();
    assert_eq!(
        (n.last_restart_count, n.stable_restart_count, n.stable_since),
        (20, Some(21), Some(at(1_000)))
    );
    r.stable_restart_count = Some(21);
    r.stable_since = Some(at(1_000));
    // An unrelated write to the row (an apply that leaves the agent unchanged) moves
    // `updated_at`, not the wait.
    r.updated_at = at(10_000);
    let p = plan(&desired(r.clone()), &o, at(5_000), &cfg());
    assert_eq!(p, AgentPlan::default(), "not yet stable");
    // A restart never seen in Starting: a new count, so the wait starts again.
    let (_, o22) = live(S::Running, SandboxPhase::Ready, 22, None);
    let n = plan(&desired(r.clone()), &o22, at(20_000), &cfg())
        .next
        .unwrap();
    assert_eq!(
        (n.last_restart_count, n.stable_restart_count),
        (20, Some(22))
    );
    // The same count Ready for 10 s: the streak ends.
    let n = plan(&desired(r.clone()), &o, at(11_000), &cfg())
        .next
        .unwrap();
    assert_eq!(
        (n.status, n.last_restart_count, n.stable_restart_count),
        (S::Running, 21, None)
    );
    // So does a `failed` agent's last-known-good sandbox's, its reason kept.
    let mut f = r.clone();
    f.status = S::Failed;
    "policy_update_failed".clone_into(&mut f.status_reason);
    let n = plan(&desired(f), &o, at(11_000), &cfg()).next.unwrap();
    assert_eq!(
        (n.status, n.reason, n.last_restart_count),
        (S::Failed, "policy_update_failed", 21)
    );
    // And an `updating` one's while its revision is still pending: reason and deadline kept.
    let mut u = r;
    u.status = S::Updating;
    "policy_update".clone_into(&mut u.status_reason);
    u.next_attempt_at = Some(at(300_000));
    let mut ou = o.clone();
    let mut pending = for_intent(
        policy(fort_core::runtime::PolicyLoadStatus::Pending),
        hashes(1, 1),
    );
    pending.latest.version = 2;
    ou.policy = Some(pending);
    let n = plan(&desired(u), &ou, at(11_000), &cfg()).next.unwrap();
    assert_eq!(
        (n.status, n.reason, n.next_attempt_at, n.last_restart_count),
        (S::Updating, "policy_update", Some(at(300_000)), 21)
    );
}

#[test]
fn state_nonzero_exit_is_a_failure() {
    for st in [
        S::Running,
        S::Restarting,
        S::Updating,
        S::Creating,
        S::Stopped,
    ] {
        let (r, o) = live(st, SandboxPhase::Completed, 0, Some(3));
        let p = plan(&desired(r.clone()), &o, at(1_000), &cfg());
        assert_eq!(status(&p), Some(S::Failed), "{st:?}");
        assert!(!replaces(&p), "{st:?}: not recreated");
        let (_, o) = live(st, SandboxPhase::Completed, 0, Some(0));
        let p = plan(&desired(r), &o, at(1_000), &cfg());
        assert_eq!(status(&p), Some(S::Completed), "{st:?}: exit 0 completes");
    }
}

#[test]
fn state_restart_never_does_not_recreate_an_exit() {
    for st in [S::Running, S::Restarting, S::Creating, S::Stopped] {
        let (r, o) = live(st, SandboxPhase::Error, 0, Some(1));
        let d = DesiredAgent::new(never(r.clone()), None, |_| None);
        assert_eq!(
            d.intent.as_ref().map(|i| i.restart),
            Some(RestartPolicy::Never)
        );
        let p = plan(&d, &o, at(1_000), &cfg());
        assert_eq!(status(&p), Some(S::Failed), "{st:?}: never");
        assert!(!replaces(&p), "{st:?}: no second supervisor (D5)");
        // Under on_failure an Error stays a sandbox failure: replaced with backoff (row 18).
        let p = plan(&desired(r), &o, at(1_000), &cfg());
        assert!(p.actions.contains(&Action::Delete), "{st:?}: on_failure");
    }
}

/// The row after `n` is written at `now`.
fn apply(r: &mut AgentRecord, n: &fort_reconciler::plan::Next, now: i64) {
    r.status = n.status;
    n.reason.clone_into(&mut r.status_reason);
    r.next_attempt_at = n.next_attempt_at;
    r.last_restart_count = n.last_restart_count;
    r.stable_restart_count = n.stable_restart_count;
    r.stable_since = n.stable_since;
    r.updated_at = at(now);
}

#[test]
fn rtm_015_an_interrupted_run_waits_again() {
    // contract: RTM-015
    // Ready at restart count 9 (the base is 0) since 1 s.
    let (mut r, mut o) = live(S::Running, SandboxPhase::Ready, 9, None);
    r.stable_restart_count = Some(9);
    r.stable_since = Some(at(1_000));
    let scope = Some(fort_core::approval::StopScope::All);
    let step = |r: &mut AgentRecord, o: &ObservedAgent, stopped: bool, now: i64| {
        let d = DesiredAgent::new(r.clone(), stopped.then_some(scope).flatten(), |_| None);
        let n = plan(&d, o, at(now), &cfg()).next.unwrap();
        apply(r, &n, now);
    };
    // Stopped at 3 s, before the run lasted 10 s: the wait is dropped.
    step(&mut r, &o, true, 3_000);
    assert_eq!(r.status, S::Stopping);
    o.runtime.as_mut().unwrap().phase = SandboxPhase::Stopped;
    step(&mut r, &o, true, 4_000);
    assert_eq!((r.status, r.stable_since), (S::Stopped, None));
    // Released and started with the same count: a new run, with its own wait.
    step(&mut r, &o, false, 30_000);
    assert_eq!(r.status, S::Restarting);
    o.runtime.as_mut().unwrap().phase = SandboxPhase::Ready;
    step(&mut r, &o, false, 31_000);
    assert_eq!(r.status, S::Running);
    step(&mut r, &o, false, 32_000);
    assert_eq!(
        (r.last_restart_count, r.stable_restart_count, r.stable_since),
        (0, Some(9), Some(at(32_000))),
        "the streak has not ended"
    );
}

#[test]
fn rtm_015_a_stopped_last_known_good_run_waits_again() {
    // contract: RTM-015
    // A failed update's last-known-good sandbox, Ready at restart count 9 (the base is 0)
    // since 1 s.
    let (mut r, mut o) = live(S::Failed, SandboxPhase::Ready, 9, None);
    "deploy_failed".clone_into(&mut r.status_reason);
    r.stable_restart_count = Some(9);
    r.stable_since = Some(at(1_000));
    let scope = Some(fort_core::approval::StopScope::All);
    let step = |r: &mut AgentRecord, o: &ObservedAgent, stopped: bool, now: i64| {
        let d = DesiredAgent::new(r.clone(), stopped.then_some(scope).flatten(), |_| None);
        let p = plan(&d, o, at(now), &cfg());
        if let Some(n) = &p.next {
            apply(r, n, now);
        }
        p
    };
    // Stopped at 3 s, before the run lasted 10 s: the status stays, the wait is dropped.
    let p = step(&mut r, &o, true, 3_000);
    assert!(p.actions.contains(&Action::Stop));
    assert_eq!(
        (r.status, r.status_reason.as_str(), r.stable_since),
        (S::Failed, "deploy_failed", None)
    );
    // Released after a long stop and started again with the same count.
    o.runtime.as_mut().unwrap().phase = SandboxPhase::Stopped;
    let p = step(&mut r, &o, false, 60_000);
    assert!(p.actions.contains(&Action::Start));
    // The first Ready is a new run with its own wait, not a streak's end.
    o.runtime.as_mut().unwrap().phase = SandboxPhase::Ready;
    step(&mut r, &o, false, 61_000);
    assert_eq!(
        (r.last_restart_count, r.stable_restart_count, r.stable_since),
        (0, Some(9), Some(at(61_000))),
        "the streak has not ended"
    );
}

#[test]
fn rtm_015_an_in_place_restart_waits_again() {
    // contract: RTM-015
    let (mut r, o) = live(S::Running, SandboxPhase::Ready, 9, None);
    r.stable_restart_count = Some(9);
    r.stable_since = Some(at(1_000));
    r.restart_request = Some(fort_store::types::RestartRequest {
        mode: fort_store::types::RestartMode::InPlace,
        request_id: fort_core::runtime::OpId::from_random([3; 16]),
    });
    let d = DesiredAgent::new(r, None, |_| None);
    let p = plan(&d, &o, at(3_000), &cfg());
    assert_eq!(p.actions, vec![Action::Stop, Action::Start]);
    let n = p.next.unwrap();
    assert_eq!(
        (n.status, n.stable_restart_count, n.stable_since),
        (S::Restarting, None, None),
        "a restarted run waits its own 10 s"
    );
}

#[test]
fn rtm_015_a_stop_switch_drops_the_wait_at_once() {
    // contract: RTM-015
    let (mut r, o) = live(S::Running, SandboxPhase::Ready, 9, None);
    r.stable_restart_count = Some(9);
    r.stable_since = Some(at(1_000));
    let d = DesiredAgent::new(r, Some(fort_core::approval::StopScope::All), |_| None);
    let n = plan(&d, &o, at(3_000), &cfg()).next.unwrap();
    assert_eq!(
        (n.status, n.stable_restart_count, n.stable_since),
        (S::Stopping, None, None)
    );
}

#[test]
fn rtm_015_a_last_known_good_run_out_of_ready_waits_again() {
    // contract: RTM-015
    // A failed update's last-known-good sandbox, Ready at restart count 9 (the base is 0)
    // since 1 s.
    let (mut r, mut o) = live(S::Failed, SandboxPhase::Ready, 9, None);
    "deploy_failed".clone_into(&mut r.status_reason);
    r.stable_restart_count = Some(9);
    r.stable_since = Some(at(1_000));
    // Seen Starting at 3 s with the same count (a gateway restart): the wait is dropped.
    o.runtime.as_mut().unwrap().phase = SandboxPhase::Starting;
    let n = plan(&desired(r.clone()), &o, at(3_000), &cfg())
        .next
        .unwrap();
    assert_eq!(
        (n.status, n.reason, n.stable_restart_count, n.stable_since),
        (S::Failed, "deploy_failed", None, None)
    );
    apply(&mut r, &n, 3_000);
    // Ready again at 20 s: a new run with its own wait, not a streak's end.
    o.runtime.as_mut().unwrap().phase = SandboxPhase::Ready;
    let n = plan(&desired(r.clone()), &o, at(20_000), &cfg())
        .next
        .unwrap();
    assert_eq!(
        (n.last_restart_count, n.stable_restart_count, n.stable_since),
        (0, Some(9), Some(at(20_000))),
        "the streak has not ended"
    );
}

#[test]
fn rtm_015_out_of_ready_drops_the_wait_whatever_else_failed() {
    // contract: RTM-015
    // Ready at restart count 9 (the base is 0) since 0 s; at 3 s the runtime shows Starting
    // while the policy read failed (readiness unknown): nothing is started, the wait goes.
    let (mut r, mut o) = live(S::Running, SandboxPhase::Starting, 9, None);
    r.stable_restart_count = Some(9);
    r.stable_since = Some(at(0));
    o.readiness = fort_reconciler::model::Readiness::Unknown;
    let p = plan(&desired(r.clone()), &o, at(3_000), &cfg());
    assert!(!p.writes(), "no permissive action on an unknown read");
    let n = p.next.unwrap();
    assert_eq!(
        (n.status, n.stable_restart_count, n.stable_since),
        (S::Running, None, None)
    );
    apply(&mut r, &n, 3_000);
    // Ready at 11 s with every read back: a new run with its own wait, not a streak's end.
    let (_, ready) = live(S::Running, SandboxPhase::Ready, 9, None);
    let n = plan(&desired(r), &ready, at(11_000), &cfg()).next.unwrap();
    assert_eq!(
        (n.last_restart_count, n.stable_restart_count, n.stable_since),
        (0, Some(9), Some(at(11_000))),
        "the streak has not ended"
    );
}

#[test]
fn state_a_failed_workload_found_stopped_is_not_started() {
    // A non-zero exit under `never` left the agent failed; after a host restart the runtime
    // shows the finished sandbox Stopped. It stays failed: starting it would run the workload
    // again (owner decision on #106). The last-known-good sandbox of a failed update is.
    let (mut r, o) = live(S::Failed, SandboxPhase::Stopped, 0, Some(1));
    r = never(r);
    "exited_with_error".clone_into(&mut r.status_reason);
    let p = plan(&desired(r.clone()), &o, at(1_000), &cfg());
    assert!(!replaces(&p), "{:?}", p.actions);
    "policy_update_failed".clone_into(&mut r.status_reason);
    let p = plan(&desired(r), &o, at(1_000), &cfg());
    assert!(p.actions.contains(&Action::Start), "{:?}", p.actions);
}
