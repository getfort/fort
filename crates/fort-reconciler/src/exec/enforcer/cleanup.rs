//! A bind clean-up (`crashed/bind_failed`) whose Stop never took effect: its attempt failed or
//! the daemon stopped first, so the Stop and Delete stay open, `bind_cleanup` journals no new
//! pair, and settlement would reach the Delete beside the unbound workload. Settlement first
//! sends a fresh Stop under the CURRENT `bind_failed` purpose; the old rows stay immutable
//! history, and an attempted old Stop is never permission, only a reason one may be owed.
use std::ops::ControlFlow;

use fort_core::ledger::payload::RuntimeWrite;
use fort_store::types::{AgentStatus as S, SandboxRecord, WorkerStopPurpose as Purpose};

use super::{RecoveryStop, held, issue, recovery_target, removal_stop_owed};
use crate::ReconcileError;
use crate::exec::{Run, classify, settle_observe};
use crate::model::{DesiredAgent, ObservedAgent};

/// Before any clean-up Delete settles: `NotNeeded` without a current bind clean-up, under a
/// restriction cause (its own Stop owns the target) or with no Stop owed. Then a missing or
/// cancelled lease, an unknown, unproven or replaced target, backoff or a live call waits
/// (requeue, no Delete); a proven down or absent target lets the clean-up go on. Otherwise a
/// fresh `BindCleanup` op, its durable `bind_failed` intent, then the Stop, whose final claim
/// rechecks the row, mapping, lease and purpose.
pub(crate) async fn resume_cleanup(run: &Run<'_>) -> Result<RecoveryStop, ReconcileError> {
    let Some(sbx) = cleanup_target(run.f.d, run.f.o) else {
        return Ok(RecoveryStop::NotNeeded);
    };
    let e = run.deps().control.enforcer().ok_or_else(held)?;
    if e.cause(run.agent()).is_some() || !removal_stop_owed(run, &e, sbx).await? {
        return Ok(RecoveryStop::NotNeeded);
    }
    if run.x.stop_pass.as_ref().is_none_or(|p| p.cancelled()) {
        return Ok(RecoveryStop::Waiting);
    }
    let predecessor = match recovery_target(run, &e, sbx, true, true) {
        ControlFlow::Continue(predecessor) => predecessor,
        ControlFlow::Break(stop) => return Ok(stop),
    };
    let op = issue(run, sbx, Purpose::BindCleanup, predecessor).await?;
    run.write_requested(
        op,
        RuntimeWrite::Stop,
        sbx.name.as_str(),
        classify::BIND_FAILED,
    )
    .await?;
    Ok(RecoveryStop::Issued(
        settle_observe::send_stop(run, sbx, op, false).await?,
    ))
}

/// The live, unreused mapping of a current `crashed/bind_failed` row at its own generation.
pub(super) fn cleanup_target<'a>(
    d: &DesiredAgent,
    o: &'a ObservedAgent,
) -> Option<&'a SandboxRecord> {
    let sbx = o.sandbox.as_ref()?;
    (d.record.status == S::Crashed
        && d.record.status_reason == classify::BIND_FAILED
        && d.record.generation == Some(sbx.generation)
        && sbx.ended_at.is_none()
        && o.name_reused.is_none())
    .then_some(sbx)
}
