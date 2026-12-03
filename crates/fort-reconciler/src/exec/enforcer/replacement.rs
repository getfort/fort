//! A Stop→Delete (row 13 recreate or static change, rows 2–3 leftover, rows 24/27 removal)
//! cut before `deleting`: its first intent failed, so the agent keeps its old status behind
//! an unsent typed Stop. The replanned Stop→Delete drops that Stop for the open row, yet its
//! Delete would still run beside the workload. Settlement re-derives THIS pass's plan and,
//! only when it is exactly that Stop→Delete (whatever the status), runs its normal Stop
//! write first; the old Stop stays immutable debt. A row-16 crash-loop Stop cut before its
//! `crashed` transition is the same: its replanned Stop-only plan would be dropped whole.
use fort_store::types::{AgentStatus as S, OpKind, RuntimeOp, SandboxRecord};

use super::RecoveryStop;
use super::cleanup::cleanup_target;
use super::history::{self, History, on};
use super::restart::idle;
use crate::backoff::{JitterSource, SystemJitter};
use crate::exec::enforcer::registry;
use crate::exec::{Exec, Run, agent, ledger_events};
use crate::model::{DesiredAgent, ObservedAgent};
use crate::plan::{Action, AgentPlan, PlanConfig};
use crate::{ReconcileError, ReconcilerDeps};

/// The current plan's shape this recovery serves.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shape {
    /// Stop then Delete into `deleting`: its Delete must never run first.
    Replace,
    /// Row 16's Stop alone into `crashed/crash_loop`: no Delete waits behind it.
    CrashLoop,
}

/// Under the real lease: `NotNeeded` unless the current plan is that replacement or crash-loop
/// Stop with an open Stop on its target. Then sent/live/unknown history or busy, unverified,
/// backed-off or restricted authority is `Waiting` for a replacement (never Delete beside the
/// workload) and `NotNeeded` for a crash loop (as before); otherwise the normal Stop write:
/// fresh owned op, its row-kind intent, the plan's CAS, then the Stop call.
pub(crate) async fn resume_replacement(
    x: &Exec<'_>,
    d: &DesiredAgent,
    o: &ObservedAgent,
    open: &[RuntimeOp],
) -> Result<RecoveryStop, ReconcileError> {
    if !owed_stop(o, open) {
        return Ok(RecoveryStop::NotNeeded);
    }
    let plan = current_plan(x.deps, d, o);
    let Some((sbx, shape)) = candidate(d, o, &plan) else {
        return Ok(RecoveryStop::NotNeeded);
    };
    let mut run = Run::new(x, d, o, &plan);
    let owed = matches!(history::unsent(&run, sbx, open).await?, History::Owed(_));
    if !owed || !idle(&run, sbx)? {
        return Ok(if shape == Shape::Replace {
            RecoveryStop::Waiting
        } else {
            RecoveryStop::NotNeeded
        });
    }
    let (intent, cause) = stop_intent(&plan);
    let step = agent::write(&mut run, &Action::Stop, intent, cause).await?;
    Ok(RecoveryStop::Issued(step))
}

/// The same pure classification, for the settlement-budget fallback: a replacement or a bind
/// clean-up whose Stop may be owed keeps the lease turn (requeue) and grants nothing. `open`
/// is the list already read; no new await.
pub(crate) fn replacement_pending(
    deps: &ReconcilerDeps,
    d: &DesiredAgent,
    o: &ObservedAgent,
    open: &[RuntimeOp],
) -> bool {
    owed_stop(o, open)
        && (cleanup_target(d, o).is_some()
            || candidate(d, o, &current_plan(deps, d, o))
                .is_some_and(|(_, shape)| shape == Shape::Replace))
}

/// The cheap fact before planning: an open Stop on the mapping. No status is enumerated; the
/// current plan alone decides (a pristine first removal has no open Stop and stays normal).
fn owed_stop(o: &ObservedAgent, open: &[RuntimeOp]) -> bool {
    o.sandbox.as_ref().is_some_and(|sbx| {
        open.iter()
            .any(|op| op.kind == OpKind::StopSandbox && on(op, sbx))
    })
}

fn current_plan(deps: &ReconcilerDeps, d: &DesiredAgent, o: &ObservedAgent) -> AgentPlan {
    let cfg = PlanConfig::from_config(&deps.config, SystemJitter.unit());
    crate::plan::plan(d, o, deps.clock.now(), &cfg)
}

/// The current plan is the canonical Stop→Delete into `deleting`, or the canonical row-16
/// Stop alone into `crashed/crash_loop` (any status the planner takes there, `creating` too),
/// of this exact live, unreused mapping of the row's generation, observed up or not yet
/// observed (then `idle` refuses). A cleared cause plans neither, so no Stop follows.
fn candidate<'a>(
    d: &DesiredAgent,
    o: &'a ObservedAgent,
    plan: &AgentPlan,
) -> Option<(&'a SandboxRecord, Shape)> {
    let sbx = o.sandbox.as_ref()?;
    let writes: Vec<&Action> = plan
        .actions
        .iter()
        .filter(|a| a.is_runtime_write())
        .collect();
    let next = plan.next.as_ref()?;
    let shape = if writes == [&Action::Stop, &Action::Delete] && next.status == S::Deleting {
        Shape::Replace
    } else if writes == [&Action::Stop] && next.status == S::Crashed && next.reason == "crash_loop"
    {
        Shape::CrashLoop
    } else {
        return None;
    };
    let up = o.runtime.as_ref().is_none_or(|r| registry::up(r.phase));
    (up && d.stop.is_none()
        && d.record.generation == Some(sbx.generation)
        && sbx.ended_at.is_none()
        && o.name_reused.is_none())
    .then_some((sbx, shape))
}

/// The Stop's row-kind intent and cause exactly as the executor's walk derives them: a
/// requested kind right before it is its intent; the latest kind is its cause.
fn stop_intent(plan: &AgentPlan) -> (Option<&'static str>, Option<&'static str>) {
    let (mut cause, mut before) = (None, None);
    for action in &plan.actions {
        match action {
            Action::Ledger { kind, .. } => (cause, before) = (Some(*kind), Some(*kind)),
            Action::Stop => {
                return (before.filter(|k| ledger_events::is_requested(k)), cause);
            }
            _ => before = None,
        }
    }
    (None, cause)
}
