//! Pure checks for the accepted Stop journal transitions; no clock or runtime I/O.
use crate::StoreError;
use crate::types::{
    NewRuntimeOp, NonWorkerStopPurpose, OpKind, OpOutcome, OpState, RuntimeOp, StopContextV1,
    StopContextV2, StopJournal, StopOwner, StopSettlementBasis as Basis, StopSettlementV1,
};

pub(super) fn context(op: &NewRuntimeOp, c: &StopContextV1) -> Result<(), StoreError> {
    if op.kind != OpKind::StopSandbox
        || op.target != c.target.sandbox.name.as_str()
        || op.generation != Some(c.target.generation)
        || op.payload_digest != c.target.stop_payload_digest()
        || c.target.sandbox.id.is_none()
        || c.target.agent_row != op.agent_id.is_some()
        || op.agent_id.is_some_and(|a| a != c.target.agent)
        || (c.target.agent_row && c.evidence.is_none())
    {
        return Err(StoreError::Constraint("stop_context"));
    }
    Ok(())
}

/// A version-two context of an unnamed target: no agent, no generation, only the sandbox, and
/// an owner that is the non-worker orphan quarantine.
pub(super) fn context_v2(op: &NewRuntimeOp, c: &StopContextV2) -> Result<(), StoreError> {
    if op.kind != OpKind::StopSandbox
        || op.target != c.target.sandbox.name.as_str()
        || op.generation.is_some()
        || op.agent_id.is_some()
        || c.target.sandbox.id.is_none()
        || !matches!(
            c.owner,
            StopOwner::NonWorker {
                purpose: NonWorkerStopPurpose::OrphanQuarantine,
                ..
            }
        )
    {
        return Err(StoreError::Constraint("stop_context"));
    }
    Ok(())
}

pub(super) fn state(outcome: &OpOutcome) -> OpState {
    match outcome {
        OpOutcome::Succeeded => OpState::Succeeded,
        OpOutcome::Failed(_) => OpState::Failed,
        OpOutcome::Abandoned => OpState::Abandoned,
    }
}

fn observed(s: &StopSettlementV1) -> bool {
    matches!(
        s.basis,
        Basis::ObservedStopped { .. } | Basis::ObservedAbsent { .. }
    )
}

fn uncertain(outcome: &OpOutcome) -> bool {
    // Only positively determinate replies are terminal. New/unknown codes stay owed.
    matches!(outcome, OpOutcome::Failed(code) if !matches!(code.as_str(), "denied" | "not_found"))
}

/// True means the exact retained evidence still has a recovery/return owner.
pub(super) fn owed(s: &StopSettlementV1) -> bool {
    s.return_pending
        || matches!(s.basis, Basis::CallInterrupted)
        || (matches!(s.basis, Basis::RpcReturned) && uncertain(&s.outcome))
}

/// `false` is an identical committed acknowledgement, with no timestamp rewrite.
pub(super) fn transition(
    row: &StopJournal,
    expected: Option<&StopSettlementV1>,
    next: &StopSettlementV1,
) -> Result<bool, StoreError> {
    if row.context.is_none() == row.unnamed.is_none() {
        return Err(StoreError::Constraint("owned_stop_context"));
    }
    if row.settlement.as_ref() == Some(next) && row.op.state == state(&next.outcome) {
        return Ok(false);
    }
    if row.settlement.as_ref() != expected {
        return Err(StoreError::Conflict);
    }
    let Some(old) = row.settlement.as_ref() else {
        return if row.op.state == OpState::Issued {
            Ok(true)
        } else {
            Err(StoreError::Conflict)
        };
    };
    if old
        .returned
        .as_ref()
        .is_some_and(|answer| next.returned.as_ref() != Some(answer))
    {
        return Err(StoreError::Conflict);
    }
    let allowed = if observed(old) {
        next.basis == old.basis
            && next.outcome == old.outcome
            && (!next.return_pending || old.return_pending)
            && (old.return_pending || next.returned.is_some())
    } else if matches!(old.basis, Basis::CallInterrupted) {
        observed(next) || matches!(next.basis, Basis::RpcReturned)
    } else {
        matches!(old.basis, Basis::RpcReturned) && uncertain(&old.outcome) && observed(next)
    };
    if allowed {
        Ok(true)
    } else {
        Err(StoreError::Conflict)
    }
}

pub(super) fn purgeable(row: &StopJournal) -> bool {
    if row.op.state == OpState::Issued {
        return false;
    }
    match (
        row.context.is_some() || row.unnamed.is_some(),
        &row.settlement,
    ) {
        (true, Some(s)) => !owed(s),
        (false, None) => {
            row.op.attempts == 0
                || row.op.state == OpState::Succeeded
                || (row.op.state == OpState::Failed
                    && matches!(row.op.last_error.as_str(), "denied" | "not_found"))
        }
        _ => false,
    }
}

pub(super) fn same_legacy(original: &RuntimeOp, expected: &RuntimeOp) -> bool {
    let mut comparable = original.clone();
    comparable.state = expected.state;
    comparable.updated_at = expected.updated_at;
    comparable.last_error.clone_from(&expected.last_error);
    comparable == *expected
}
