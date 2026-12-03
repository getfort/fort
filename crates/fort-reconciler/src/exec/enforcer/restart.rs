//! Row 28 cut before its `next` (the Stop intent or the Start issue failed): the agent stays
//! `running` behind an unsent Stop the planner's Stop–Start is dropped for. Authority comes
//! from THIS real pass and its own current plan; the old Stop is never sent and stays debt.
use std::ops::ControlFlow;

use fort_core::ledger::payload::RuntimeWrite;
use fort_core::runtime::OpId;
use fort_store::types::{
    AgentStatus as S, OpKind, OpOutcome, OpState, RestartMode, RuntimeOp, SandboxRecord,
    WorkerStopPurpose as Purpose,
};

use super::history::{self, History, on};
use super::{held, issue, recovery_target};
use crate::ReconcileError;
use crate::backoff::{JitterSource, SystemJitter};
use crate::exec::{Exec, Outcome, Run, Step, ops};
use crate::model::{DesiredAgent, ObservedAgent};
use crate::plan::{Action, PlanConfig};

/// Only if the re-derived plan is still that exact restart, its normal order: a fresh Stop
/// op and durable intent, the Start continuation, the `restarting` CAS on the row read
/// (consuming the request), then the Stop and, once seen Stopped, the guarded Start.
pub(crate) async fn resume_interrupted(
    x: &Exec<'_>,
    d: &DesiredAgent,
    o: &ObservedAgent,
    open: &[RuntimeOp],
) -> Result<Option<Step>, ReconcileError> {
    let Some(sbx) = interrupted(d, o, open) else {
        return Ok(None);
    };
    let cfg = PlanConfig::from_config(&x.deps.config, SystemJitter.unit());
    let plan = crate::plan::plan(d, o, x.deps.clock.now(), &cfg);
    let restart = plan.actions == [Action::Stop, Action::Start]
        && plan
            .next
            .as_ref()
            .is_some_and(|n| n.status == S::Restarting && n.restart_consumed);
    let mut run = Run::new(x, d, o, &plan);
    let Some(start) = continuation(d, sbx, open).filter(|_| restart) else {
        return Ok(None);
    };
    // An existing unsent Start keeps its same-id replay rule: past the window, or once seen
    // unreplayable, its id is never sent; it is retired below instead of reused.
    let expired = past_window(&run, start);
    // Any earlier owned unsent Stop (whatever its old purpose) is history only.
    let History::Owed(old) = history::unsent(&run, sbx, open).await? else {
        return Ok(None);
    };
    if !idle(&run, sbx)? || run.guard().await.is_some() {
        return Ok(None);
    }
    if let Some(op) = expired {
        return retire_expired(&run, sbx, op).await;
    }
    let stop = issue(&run, sbx, Purpose::StopBeforeStart, Some(old)).await?;
    run.write_requested(stop, RuntimeWrite::Stop, sbx.name.as_str(), "stop_recovery")
        .await?;
    let (start, reused) = start_intent(&run, sbx, start).await?;
    crate::exec::agent::stop_then_start(&mut run, sbx, stop, start, reused)
        .await
        .map(Some)
}

/// An expired or sticky Start continuation of the still-legitimate restart, under this real
/// uncancelled lease: re-read, it must be exactly the listed never-sent op (Issued, no
/// attempt, same id/digest/agent/generation/name/times) with no call in this process; then it
/// is `abandoned`, as `replayable`'s refusal ends it. No Stop or Start is sent and no Stop debt
/// changes; the key reloads, and a later pass issues a fresh Stop and a new Start.
async fn retire_expired(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: &RuntimeOp,
) -> Result<Option<Step>, ReconcileError> {
    let deps = run.deps();
    // A failed read propagates: the Start is retained.
    let current = deps.ops.get(op.id).await?;
    let calls = &run.x.stops.ops;
    let lease = run.x.stop_pass.as_ref().is_some_and(|p| !p.cancelled());
    let exact = current.as_ref() == Some(op)
        && op.state == OpState::Issued
        && op.attempts == 0
        && on(op, sbx)
        && op.payload_digest == start_spec(run.f.d, sbx).digest;
    if !lease || !exact || calls.live(op.id) || calls.last_call(op.id).is_some() {
        return Ok(None);
    }
    crate::exec::classify::end(deps, op.id, OpOutcome::Abandoned).await?;
    Ok(Some(Step::Halt(Outcome::Again)))
}

/// `settle::replayable`'s window and sticky refusal for an unsent Start sent with its own id:
/// younger than `op_resume_window` (from its unchanged `created_at`) and never seen
/// unreplayable. One that fails is remembered unreplayable from now on, as there.
pub(crate) fn unsent_replayable(run: &Run<'_>, op: &RuntimeOp) -> bool {
    let deps = run.deps();
    let now = deps.clock.now();
    let calls = &run.x.stops.ops;
    let age = now.duration_since(op.created_at).unwrap_or_default();
    if age < deps.config.op_resume_window.get() && calls.seen_unreplayable(op.id).is_none() {
        return true;
    }
    calls.unreplayable(op.id, now);
    false
}

/// The reused Start when it is past its window or sticky (marked as `replayable` does).
fn past_window<'a>(run: &Run<'_>, start: Continuation<'a>) -> Option<&'a RuntimeOp> {
    match start {
        Continuation::Reuse(op) if !unsent_replayable(run, op) => Some(op),
        _ => None,
    }
}

/// The cheap facts first: present, unstopped, `running` with an `IN_PLACE` request on its
/// current live mapping, with an open Stop on it (its history is checked separately).
fn interrupted<'a>(
    d: &DesiredAgent,
    o: &'a ObservedAgent,
    open: &[RuntimeOp],
) -> Option<&'a SandboxRecord> {
    let sbx = o.sandbox.as_ref()?;
    let asked = d
        .restart
        .as_ref()
        .is_some_and(|r| r.mode == RestartMode::InPlace);
    if !asked
        || !d.present
        || d.stop.is_some()
        || d.record.status != S::Running
        || d.record.generation != Some(sbx.generation)
        || sbx.ended_at.is_some()
        || o.name_reused.is_some()
        || o.runtime.is_none()
    {
        return None;
    }
    open.iter()
        .any(|op| op.kind == OpKind::StopSandbox && on(op, sbx))
        .then_some(sbx)
}

/// This pass's real uncancelled lease, no restriction cause, and the existing recovery target
/// rule: verified, unreplaced, up and proved by this pass's observation, with no backoff and
/// no live call. Shared with the replacement recovery.
pub(super) fn idle(run: &Run<'_>, sbx: &SandboxRecord) -> Result<bool, ReconcileError> {
    let e = run.deps().control.enforcer().ok_or_else(held)?;
    let lease = run.x.stop_pass.as_ref().is_some_and(|p| !p.cancelled());
    Ok(lease
        && e.cause(run.agent()).is_none()
        && matches!(
            recovery_target(run, &e, sbx, false, false),
            ControlFlow::Continue(_)
        ))
}

/// The restart's Start: a new op, or the one exact unsent Start an earlier cut left.
#[derive(Clone, Copy)]
enum Continuation<'a> {
    Issue,
    Reuse(&'a RuntimeOp),
}

/// The Start continuation; `None` (no recovery) when any other Start is open on the sandbox.
fn continuation<'a>(
    d: &DesiredAgent,
    sbx: &SandboxRecord,
    open: &'a [RuntimeOp],
) -> Option<Continuation<'a>> {
    let digest = start_spec(d, sbx).digest;
    let mut starts = open
        .iter()
        .filter(|op| op.kind == OpKind::StartSandbox && op.target == sbx.name.as_str());
    match (starts.next(), starts.next()) {
        (None, _) => Some(Continuation::Issue),
        (Some(op), None) if op.attempts == 0 && on(op, sbx) && op.payload_digest == digest => {
            Some(Continuation::Reuse(op))
        }
        _ => None,
    }
}

/// The Start with its intent awaited durable: the reused unsent op with a `resume` intent
/// (returned, so its replay rule is checked again right before its send), or a new op with
/// the plan's cause.
async fn start_intent<'a>(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    start: Continuation<'a>,
) -> Result<(OpId, Option<&'a RuntimeOp>), ReconcileError> {
    let (op, reused) = match start {
        Continuation::Reuse(op) => (op.id, Some(op)),
        Continuation::Issue => (
            ops::issue(run.deps(), &start_spec(run.f.d, sbx)).await?,
            None,
        ),
    };
    let cause = if reused.is_some() {
        "resume"
    } else {
        run.cause(None)
    };
    run.write_requested(op, RuntimeWrite::Start, sbx.name.as_str(), cause)
        .await?;
    Ok((op, reused))
}

fn start_spec(d: &DesiredAgent, sbx: &SandboxRecord) -> ops::OpSpec {
    ops::OpSpec::sandbox(OpKind::StartSandbox, sbx, d.record.agent.project_id)
}
