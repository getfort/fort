//! Sending a sandbox Delete and settling a sandbox that is gone (impl-plan "Settlement and
//! recovery"). OpenShell deletes by name, so every Delete first reads that the name still holds
//! the mapped sandbox (A6, ENF-011): a replacement is never deleted.

use fort_core::ledger::payload::SandboxDeleteOutcome;
use fort_core::runtime::{DeleteOutcome, OpId, RuntimeError, SandboxObservation};
use fort_store::StoreError;
use fort_store::types::{
    AgentRecord, AgentStatus as S, Desired, OpKind, OpOutcome, RuntimeOp, SandboxRecord,
};

use super::calls::Answer;
use super::classify;
use super::enforcer::discovery;
use super::ops;
use super::settle::{Done, OBSERVE_BUDGET};
use super::settle_observe::sandbox_failed;
use super::{Run, Step, ledger_events};
use crate::{ReconcileError, ReconcilerDeps};

/// The attempt, then `Runtime.delete`: completed or already absent ends the sandbox; `Accepted`
/// keeps the mapping and the op until the sandbox is seen gone.
pub(super) async fn send_delete(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    replay: bool,
) -> Result<Step, ReconcileError> {
    let deps = run.deps();
    ops::attempt(deps, op).await?;
    // OpenShell deletes by name: after the attempt's own await, a fresh read proves the name still
    // holds this sandbox. Gone or replaced, its bookkeeping settles with no call; unreadable,
    // nothing is sent, and it fails as an unavailable runtime would (retried after its wait).
    match read_own(deps, sbx).await {
        Ok(Some(_)) => {}
        Ok(None) => {
            sandbox_gone(run, sbx, op, SandboxDeleteOutcome::AlreadyAbsent).await?;
            return Ok(Step::Continue);
        }
        Err(()) => return unproven(run, sbx, op, OpKind::DeleteSandbox, replay).await,
    }
    let sref = Run::sandbox_ref(sbx);
    let call = run.x.stops.ops.call(op, deps.clock.now());
    let r = crate::beat::within(deps.runtime.delete(&sref, op)).await;
    match r {
        Ok(DeleteOutcome::Accepted) => {
            call.answer(Answer::Accepted);
            Ok(Step::Continue)
        }
        Ok(answer) => {
            call.answer(Answer::Ok);
            let outcome = match answer {
                DeleteOutcome::AlreadyAbsent => SandboxDeleteOutcome::AlreadyAbsent,
                _ => SandboxDeleteOutcome::Completed,
            };
            sandbox_gone(run, sbx, op, outcome).await?;
            Ok(Step::Continue)
        }
        Err(e) => {
            call.answer(Answer::failed(&e));
            let w = sandbox_failed(op, OpKind::DeleteSandbox, sbx, replay);
            classify::failed(run, w, Some(sbx), e).await
        }
    }
}

/// The sandbox is gone: `end` (already ended counts as done), the index, `end_sandbox`,
/// `sandbox_deleted`, the delete op `succeeded`, then the sandbox's other open ops settled by
/// that observation (a Stop or a duplicate delete `succeeded`, a Start `abandoned`).
pub(super) async fn sandbox_gone(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    outcome: SandboxDeleteOutcome,
) -> Result<(), ReconcileError> {
    let deps = run.deps();
    match deps.sandboxes.end(&sbx.sandbox_id, deps.clock.now()).await {
        Ok(()) | Err(StoreError::Conflict) => {}
        Err(e) => return Err(e.into()),
    }
    deps.sandbox_index.end(&sbx.sandbox_id);
    deps.gate.end_sandbox(sbx.sandbox_id.clone()).await;
    run.x.bound.remove(&sbx.sandbox_id);
    // Its mapping ended: should the same sandbox still be listed, adoption classifies it again.
    if let Some(e) = deps.control.enforcer() {
        e.forget_classification(&sbx.sandbox_id);
    }
    let body = ledger_events::sandbox_deleted(run.f.common, op, sbx.sandbox_id.clone(), outcome);
    ledger_events::observed(deps, run.stream(), body).await?;
    classify::end(deps, op, OpOutcome::Succeeded).await?;
    let open = deps.ops.open_ops().await?;
    let on_sandbox = open
        .iter()
        .filter(|o| o.agent_id == Some(sbx.agent_id) && o.target == sbx.name.as_str());
    for other in on_sandbox {
        let outcome = match other.kind {
            OpKind::StopSandbox | OpKind::DeleteSandbox => OpOutcome::Succeeded,
            OpKind::StartSandbox => OpOutcome::Abandoned,
            _ => continue,
        };
        classify::end(deps, other.id, outcome).await?;
    }
    Ok(())
}

/// Whether settlement may still send `op`, a Delete of `sbx` (SPA-586), going by `row`, the
/// agent's row read fresh. The op must be bound to this very mapping: its generation, and a
/// mapping no newer than the op (a sandbox linked after the op was issued was never its
/// target). The row must then show a deletion of that sandbox still under way: the agent
/// removed, a newer generation, `deleting`, `pending` (whose plan deletes any sandbox left), or
/// exactly the status and reason a deleting plan writes. Any other row, whatever its status,
/// may still want the sandbox (a running one, a stopped one or a last-known-good one): a Delete
/// beside it is one whose transition failed or that the row has since moved past, and it is
/// withdrawn, never sent (fail closed).
pub(super) fn still_wanted(op: &RuntimeOp, sbx: &SandboxRecord, row: &AgentRecord) -> bool {
    if op.generation != Some(sbx.generation) || sbx.created_at > op.created_at {
        return false;
    }
    let newer = row.generation.is_some_and(|g| g > sbx.generation);
    if row.desired == Desired::Absent || newer {
        return true;
    }
    if row.generation != Some(sbx.generation) {
        return false;
    }
    match (row.status, row.status_reason.as_str()) {
        (S::Deleting | S::Pending, _) => true,
        // The reasons of `lost`, `admission_rejected`, `not_ready` and a bind clean-up at the
        // recreate limit; `sandbox_lost` alone when a stop finds its sandbox gone.
        (S::Crashed, r) => DELETING_CRASH.contains(&r),
        (S::Stopped, r) => r == SANDBOX_LOST,
        _ => false,
    }
}

const SANDBOX_LOST: &str = "sandbox_lost";

/// The reasons of a `crashed` row whose plan deletes its sandbox.
const DELETING_CRASH: [&str; 4] = [
    SANDBOX_LOST,
    "admission_rejected",
    "not_ready",
    classify::BIND_FAILED,
];

/// Before settlement sends or retries `op`, a Delete of `sbx`: `None` when it is
/// [`still_wanted`]; otherwise the op is abandoned with no call (its row and intents stay as
/// history) and the planner decides afresh. A row that cannot be read decides nothing: the op
/// stays open and nothing is sent.
pub(super) async fn withdrawn(
    run: &Run<'_>,
    op: &RuntimeOp,
    sbx: &SandboxRecord,
) -> Result<Option<Done>, ReconcileError> {
    let deps = run.deps();
    let Some(row) = deps.agents.get(run.agent()).await? else {
        return Ok(Some(Done::Open));
    };
    if still_wanted(op, sbx, &row) {
        return Ok(None);
    }
    tracing::info!(agent = %run.agent(), op = %op.id, "a Delete no longer wanted is withdrawn");
    classify::end(deps, op.id, OpOutcome::Abandoned).await?;
    Ok(Some(Done::Changed))
}

/// A fresh bounded read of `sbx`'s name, the last step before a call that OpenShell addresses by
/// name: `Ok(Some(_))` when the name still holds this exact sandbox, `Ok(None)` when it is gone
/// (absent, or another sandbox holds the name), `Err(())` when the read failed or named no id
/// (fail closed: nothing is sent and nothing is settled from it).
pub(super) async fn read_own(
    deps: &ReconcilerDeps,
    sbx: &SandboxRecord,
) -> Result<Option<SandboxObservation>, ()> {
    let sref = Run::sandbox_ref(sbx);
    match crate::beat::within(tokio::time::timeout(
        OBSERVE_BUDGET,
        deps.runtime.get_agent(&sref),
    ))
    .await
    {
        Ok(Ok(now)) => match discovery::holds(now.as_ref(), &sbx.sandbox_id) {
            Some(true) => Ok(now),
            Some(false) => Ok(None),
            None => Err(()),
        },
        Ok(Err(RuntimeError::NotFound)) => Ok(None),
        Ok(Err(_)) | Err(_) => Err(()),
    }
}

/// A by-name call whose target no read could prove: never sent, and failed as an unavailable
/// runtime fails it, so the op is retried after its wait like any failed call (ENF-011).
pub(super) async fn unproven(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    kind: OpKind,
    replay: bool,
) -> Result<Step, ReconcileError> {
    let e = RuntimeError::Unavailable {
        retry_after: std::time::Duration::ZERO,
    };
    run.x
        .stops
        .ops
        .call(op, run.deps().clock.now())
        .answer(Answer::failed(&e));
    classify::failed(run, sandbox_failed(op, kind, sbx, replay), Some(sbx), e).await
}

/// [`read_own`] for a by-name call of `kind`: the observation to go on with, or the step that
/// ends it (gone or replaced: no call, the op settles by observation; unreadable: [`unproven`]).
pub(super) async fn own_or_end(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    kind: OpKind,
    replay: bool,
) -> Result<Result<SandboxObservation, Step>, ReconcileError> {
    match read_own(run.deps(), sbx).await {
        Ok(Some(now)) => Ok(Ok(now)),
        Ok(None) => Ok(Err(Step::Halt(super::Outcome::Again))),
        Err(()) => unproven(run, sbx, op, kind, replay).await.map(Err),
    }
}

#[cfg(test)]
#[path = "settle_delete_tests.rs"]
mod tests;
