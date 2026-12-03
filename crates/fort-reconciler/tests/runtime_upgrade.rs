//! No sandbox keeps running on another OpenShell than the pinned one (M26a; design/11 §3.15.2):
//! the planner's rule for a sandbox whose `fort.io/openshell` label is missing or differs
//! (`ObservedAgent::runtime_stale`), for every agent status, with the restrictive rows first.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod support;

use fort_core::approval::StopScope;
use fort_core::runtime::{OpId, SandboxPhase};
use fort_reconciler::model::{DesiredAgent, ObservedAgent, Readiness};
use fort_reconciler::plan::{Action, AgentPlan, plan};
use fort_store::types::{AgentStatus as S, RestartMode, RestartRequest};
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

/// An agent in `status` whose mapped sandbox is in `phase`, created under OpenShell v0.1.5
/// (no version label) when `stale`.
fn agent(
    status: S,
    reason: &str,
    phase: SandboxPhase,
    stale: bool,
) -> (DesiredAgent, ObservedAgent) {
    let h = hashes(1, 1);
    let mut r = record(status, 1, h);
    reason.clone_into(&mut r.status_reason);
    let (_, mut o) = converged(h);
    let mut rt = runtime(phase);
    if stale {
        rt.labels.clear();
    }
    o.runtime = Some(rt);
    o.runtime_stale = stale;
    (desired(r), o)
}

fn restart(mode: RestartMode) -> RestartRequest {
    RestartRequest {
        mode,
        request_id: OpId::from_random([3; 16]),
    }
}

const RECREATE: [&str; 3] = ["ledger:redeploy_requested", "Stop", "Delete"];
const STOP: [&str; 2] = ["ledger:agent_stop_requested", "Stop"];

#[test]
fn rtm_008_openshell_change_recreates_every_sandbox() {
    // contract: RTM-008 (replacement is delete-then-create: the next generation is created by
    // the `deleting` row once the old sandbox is gone)
    for status_now in [S::Running, S::Updating, S::Restarting] {
        let (d, o) = agent(status_now, "", SandboxPhase::Ready, true);
        let p = run(&d, &o);
        assert_eq!(kinds(&p), RECREATE, "{status_now:?}");
        assert_eq!(status(&p), Some(S::Deleting), "{status_now:?}");
        assert_eq!(p.next.as_ref().unwrap().reason, "redeploy");
    }
    // A sandbox of the pinned version is left alone.
    let (d, o) = agent(S::Running, "", SandboxPhase::Ready, false);
    let p = run(&d, &o);
    assert!(!kinds(&p).contains(&"Delete".to_owned()), "{:?}", kinds(&p));
}

#[test]
fn runtime_upgrade_failed_last_known_good_never_started() {
    // A failed agent's last-known-good sandbox, created under v0.1.5 and still running: stopped,
    // status unchanged.
    let (d, o) = agent(S::Failed, "policy_update_failed", SandboxPhase::Ready, true);
    let p = run(&d, &o);
    assert_eq!(kinds(&p), STOP);
    assert_eq!(p.next, None);
    // After a gateway restart left it Stopped: still never started (`lifecycle::gated`'s
    // last-known-good start never sees it), and not sent a Stop every pass.
    for reason in ["policy_update_failed", "deploy_failed"] {
        let (d, o) = agent(S::Failed, reason, SandboxPhase::Stopped, true);
        let p = run(&d, &o);
        assert!(p.actions.is_empty(), "{reason}: {:?}", kinds(&p));
        assert_eq!(p.next, None);
    }
    // The same sandbox on the pinned version is started again, as before (row 26).
    let (d, o) = agent(
        S::Failed,
        "policy_update_failed",
        SandboxPhase::Stopped,
        false,
    );
    assert!(kinds(&run(&d, &o)).contains(&"Start".to_owned()));
}

#[test]
fn stp_008_released_agent_on_old_runtime_comes_back_new_generation() {
    // contract: STP-008 (a released agent restarts in place only when its sandbox still exists;
    // an old-runtime one is deleted first, so it comes back as a new generation)
    for phase in [SandboxPhase::Stopped, SandboxPhase::Stopping] {
        let (d, o) = agent(S::Stopped, "", phase, true);
        let p = run(&d, &o);
        assert!(!kinds(&p).contains(&"Start".to_owned()), "{phase:?}");
        assert!(kinds(&p).contains(&"Delete".to_owned()), "{phase:?}");
        assert_eq!(status(&p), Some(S::Deleting));
    }
}

#[test]
fn runtime_upgrade_stop_switch_rows_unchanged() {
    // contract: STP-006 (and RTM-009: the stop switch's rows come first and are the same plan
    // for an old-runtime sandbox as for any other)
    for status_now in [S::Running, S::Failed, S::Creating, S::Stopped] {
        let plans: Vec<AgentPlan> = [false, true]
            .into_iter()
            .map(|stale| {
                let (d, o) = agent(status_now, "", SandboxPhase::Ready, stale);
                let d = DesiredAgent::new(d.record, Some(StopScope::All), |_| None);
                run(&d, &o)
            })
            .collect();
        assert_eq!(plans[0], plans[1], "{status_now:?}");
        assert!(!kinds(&plans[1]).contains(&"Delete".to_owned()));
    }
}

#[test]
fn runtime_upgrade_crashed_and_completed_stop_only() {
    for (status_now, reason) in [(S::Crashed, "crash_loop"), (S::Completed, "")] {
        let (d, o) = agent(status_now, reason, SandboxPhase::Ready, true);
        let p = run(&d, &o);
        assert_eq!(kinds(&p), STOP, "{status_now:?}");
        assert_eq!(p.next, None, "{status_now:?}");
    }
}

#[test]
fn runtime_upgrade_restart_request_from_gated_status() {
    // A failed agent with a persisted RestartAgent and its status unchanged: this pass consumes
    // the request and recreates; it is not left for `lifecycle::gated`, which never sees it.
    for mode in [RestartMode::InPlace, RestartMode::Recreate] {
        let (d, o) = agent(S::Failed, "deploy_failed", SandboxPhase::Ready, true);
        let mut r = d.record.clone();
        r.failure_count = 3;
        let mut d = desired(r);
        d.restart = Some(restart(mode));
        let p = run(&d, &o);
        assert_eq!(kinds(&p), RECREATE, "{mode:?}");
        let next = p.next.unwrap();
        assert_eq!((next.status, next.reason), (S::Deleting, "redeploy"));
        assert!(next.restart_consumed);
        assert_eq!(next.failure_count, 0);
    }
    // From `running`, an in-place restart never runs on the old sandbox.
    let (mut d, o) = agent(S::Running, "", SandboxPhase::Ready, true);
    d.restart = Some(restart(RestartMode::InPlace));
    let p = run(&d, &o);
    assert!(!kinds(&p).contains(&"Start".to_owned()));
    assert_eq!(kinds(&p), RECREATE);
    assert!(p.next.unwrap().restart_consumed);
}

#[test]
fn runtime_upgrade_creating_in_progress() {
    // A create v0.0.0 had in progress, before Ready and after Ready but not yet recorded.
    for phase in [SandboxPhase::Starting, SandboxPhase::Ready] {
        let (d, o) = agent(S::Creating, "", phase, true);
        let p = run(&d, &o);
        assert_eq!(kinds(&p), RECREATE, "{phase:?}");
        assert_eq!(status(&p), Some(S::Deleting));
    }
    // Under a stop: today's stop plan only (see `runtime_upgrade_stop_switch_rows_unchanged`).
    let (d, o) = agent(S::Creating, "", SandboxPhase::Starting, true);
    let d = DesiredAgent::new(d.record, Some(StopScope::All), |_| None);
    assert!(!kinds(&run(&d, &o)).contains(&"Delete".to_owned()));
}

#[test]
fn runtime_upgrade_stops_old_sandbox_when_readiness_unknown() {
    // An unrelated read failed (`Readiness::Unknown`): the old sandbox is still stopped, with no
    // Delete or Create and the status unchanged.
    let (d, mut o) = agent(S::Running, "", SandboxPhase::Ready, true);
    o.readiness = Readiness::Unknown;
    let p = run(&d, &o);
    assert_eq!(kinds(&p), STOP);
    assert_eq!(p.next, None);
    // A sandbox of the pinned version: nothing, as before.
    let (d, mut o) = agent(S::Running, "", SandboxPhase::Ready, false);
    o.readiness = Readiness::Unknown;
    assert!(run(&d, &o).actions.is_empty());
    // With readiness back, the recreate goes ahead.
    let (d, o) = agent(S::Running, "", SandboxPhase::Ready, true);
    assert_eq!(kinds(&run(&d, &o)), RECREATE);
}

#[test]
fn unknown_phase_is_not_running() {
    // contract: RTM-009 (OpenShell v0.1.9's suspend phases read as `Unknown`, M26a: such a sandbox
    // is never counted running, and under a stop it is stopped like a running one)
    let (d, o) = agent(S::Creating, "", SandboxPhase::Unknown, false);
    assert_ne!(
        status(&run(&d, &o)),
        Some(S::Running),
        "Creating is never promoted"
    );
    for status_now in [S::Creating, S::Running] {
        let (d, o) = agent(status_now, "", SandboxPhase::Unknown, false);
        let d = DesiredAgent::new(d.record, Some(StopScope::All), |_| None);
        let p = run(&d, &o);
        assert_eq!(kinds(&p), STOP, "{status_now:?}");
    }
}
