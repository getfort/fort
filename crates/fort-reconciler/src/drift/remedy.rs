//! The drift remedy: what an empty or overridden plan becomes under drift (the correction or
//! the `drift_action = stop` hold), and the observations it judges by.

use fort_core::TimestampMs;
use fort_core::ledger::payload::DriftKind;
use fort_core::runtime::SandboxPhase;
use fort_store::types::{AgentStatus, OpKind};

use super::{DRIFT_STOPPED, Detection, remedied};
use crate::ReconcilerDeps;
use crate::config::DriftAction as Configured;
use crate::exec::permit;
use crate::model::{DesiredAgent, ObservedAgent, Readiness};
use crate::plan::{Action, AgentPlan, Next};

/// What an empty plan becomes: the drift hold's re-stop, or the policy correction (`None`: the
/// empty plan stands).
pub(super) fn remediate(
    deps: &ReconcilerDeps,
    d_: &DesiredAgent,
    o: &ObservedAgent,
    found: &[Detection],
) -> Option<AgentPlan> {
    let held = d_.record.status == AgentStatus::Failed && d_.record.status_reason == DRIFT_STOPPED;
    let stop_open = o
        .open_op
        .as_ref()
        .is_some_and(|x| x.kind == OpKind::StopSandbox);
    let up = up(o);
    if held {
        // The hold keeps stopping until the sandbox is down (gate 2 round 5).
        return (up && !stop_open).then(|| AgentPlan {
            next: None,
            actions: vec![Action::Stop],
        });
    }
    let rt = o.runtime.as_ref()?;
    found.iter().find(|f| remedied(d_, f))?;
    // A kept `failed` sandbox (last-known-good) is held, never kept running, under another's
    // active policy, an unattributed one (adoption records the runtime's revision, round 16), or
    // a changed image or providers (round 17); after a failed correction too (gate 3 sweep).
    let failed_hold = foreign_active(o)
        || found
            .iter()
            .any(|f| f.kind != DriftKind::PolicyChanged && remedied(d_, f));
    let now = deps.clock.now();
    let to_hold = || {
        let stop = (up && !stop_open).then_some(Action::Stop);
        AgentPlan {
            next: Some(next(d_, AgentStatus::Failed, DRIFT_STOPPED, now, deps)),
            actions: stop.into_iter().collect(),
        }
    };
    match d_.record.status {
        AgentStatus::Running => {}
        // Released from its stop, or restarting, and about to start, or creating: corrected or
        // held as a running one is (gate 3 rounds 9, 10 and 12); under an active stop nothing
        // runs.
        AgentStatus::Stopped | AgentStatus::Restarting | AgentStatus::Creating
            if d_.stop.is_none() => {}
        AgentStatus::Failed if failed_hold => return Some(to_hold()),
        // Updating under another's policy with `drift_action = stop`: held too, never replanned
        // into another update the hold then drops (gate 3 round 11). Correcting, the planner's
        // own update stands.
        AgentStatus::Updating if deps.config.drift_action == Configured::Stop => {
            return Some(to_hold());
        }
        _ => return None,
    }
    Some(match deps.config.drift_action {
        // Unknown readiness blocks the permissive correction; the hold still runs (sweep #10).
        Configured::Correct if o.readiness != Readiness::Known => return None,
        // A down sandbox loads no correction (it stays pending until its supervisor runs), and
        // another's revision in force refuses its Start: held at once, never left `updating`
        // until a timeout (gate 3 round 30, coordinator decision option 1).
        Configured::Correct if !up && foreign_active(o) => to_hold(),
        // An update never stands in for a recreate: a static change needs a new sandbox
        // (RTM-013, gate 3 round 19).
        Configured::Correct if static_changed(d_, o) => return None,
        Configured::Correct => {
            let update = Action::UpdatePolicy {
                expected_resource_version: rt.resource_version,
            };
            AgentPlan {
                next: Some(next(d_, AgentStatus::Updating, "policy_update", now, deps)),
                actions: vec![Action::ledger("policy_update_requested"), update],
            }
        }
        Configured::Stop => to_hold(),
    })
}

/// The sandbox may be running. An unobserved live one counts as up, so the hold stops it from
/// its stored identity; a failing Stop stays open and is re-sent per `RESTOP_AFTER` (gate 3
/// round 12). So does a phase this adapter cannot read (the coordinator's sweep #9).
pub(super) fn up(o: &ObservedAgent) -> bool {
    let unobserved = o.sandbox.is_some() && o.readiness != Readiness::Known;
    o.runtime.as_ref().map_or(unobserved, |rt| {
        matches!(
            rt.phase,
            SandboxPhase::Ready
                | SandboxPhase::Starting
                | SandboxPhase::Provisioning
                | SandboxPhase::Unknown
        )
    })
}

/// The revision in force is not the one the store recorded, or the record is adoption's (an
/// adopted version proves nothing, the coordinator's sweep #2): someone else's policy runs.
pub(super) fn foreign_active(o: &ObservedAgent) -> bool {
    let (Some(p), Some(sbx)) = (o.policy.as_ref(), o.sandbox.as_ref()) else {
        return false;
    };
    if permit::adopted_record(o) && u64::from(p.active_version) == sbx.policy_version {
        return true;
    }
    let active = u64::from(p.active_version);
    let rehashed = u64::from(p.latest.version) == active && p.latest.policy_hash != sbx.policy_hash;
    active != sbx.policy_version || rehashed
}

/// The sandbox runs an older static intent than the agent's: only a recreate applies it.
fn static_changed(d_: &DesiredAgent, o: &ObservedAgent) -> bool {
    o.sandbox
        .as_ref()
        .is_some_and(|s| s.hashes.static_hash != d_.record.hashes.static_hash)
}

/// The row's next values for a drift remediation, keeping its counters.
fn next(
    d_: &DesiredAgent,
    status: AgentStatus,
    reason: &'static str,
    now: TimestampMs,
    deps: &ReconcilerDeps,
) -> Next {
    let r = &d_.record;
    let deadline = (status == AgentStatus::Updating)
        .then(|| now.saturating_add(deps.config.ready_timeout.get()));
    Next {
        status,
        reason,
        failure_count: r.failure_count,
        failure_window_start: r.failure_window_start,
        next_attempt_at: deadline.or(r.next_attempt_at),
        restart_consumed: false,
        last_restart_count: r.last_restart_count,
        stable_restart_count: r.stable_restart_count,
        stable_since: r.stable_since,
    }
}
