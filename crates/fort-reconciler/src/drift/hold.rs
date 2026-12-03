//! The `drift_action = stop` hold: a sandbox kept stopped under another's policy, and the record
//! its Stop owes.

use fort_core::TimestampMs;
use fort_core::ledger::payload::DriftAction;
use fort_core::runtime::OpId;
use fort_store::types::{
    AgentRecord, AgentStatus, SandboxRecord, StopContextV1, StopSettlementBasis,
};

use super::DRIFT_STOPPED;
use super::correct::{append, unrecorded};
use super::lookup::{Correctable, Resolved, resolve};
use crate::exec::ledger_events::Common;
use crate::{ReconcileError, ReconcilerDeps};

/// The hold still wants its Stop: the row is held for drift at the mapped generation, which is
/// still its sandbox. No phase is read: an unknown phase never releases a hold.
pub(crate) fn holds(row: &AgentRecord, mapped: &SandboxRecord) -> bool {
    row.status == AgentStatus::Failed
        && row.status_reason == DRIFT_STOPPED
        && row.generation == Some(mapped.generation)
}

/// A hold's Stop succeeded: `drift_corrected {stop}`, durable before the op ends. The drift it
/// holds for is read back from the ledger. Only if that can never be decided (ambiguous,
/// overflowed), the Stop was settled by an observation of the sandbox, and the held sandbox is
/// gone since the Stop was issued (an exact read then found it absent, or its row ended: a
/// removal, a recreate or a fresh `sandbox_gone`, impl-plan §9.7), is the record waived and
/// counted.
/// Otherwise, an unreadable ledger or a sandbox still there included, the op stays open and the
/// append is retried (ENF-011).
pub(crate) async fn correct_hold(
    deps: &ReconcilerDeps,
    context: &StopContextV1,
    op: OpId,
    issued_at: TimestampMs,
    basis: &StopSettlementBasis,
) -> Result<(), ReconcileError> {
    let (Some(evidence), Some(sandbox)) = (
        context.evidence.as_ref(),
        context.target.sandbox.id.as_ref(),
    ) else {
        return Ok(());
    };
    let agent = context.target.agent;
    let common = Common {
        generation: context.target.generation,
        bundle_hash: evidence.bundle_hash,
        intent_hash: evidence.intent_hash,
    };
    match resolve(deps, agent, sandbox, issued_at, Correctable::Hold).await {
        Resolved::NotACorrection => Ok(()),
        Resolved::Kind(drift) => {
            append(
                deps,
                common,
                (agent, sandbox, issued_at),
                (op, drift, DriftAction::Stop),
            )
            .await
        }
        Resolved::Unreadable => Err(unrecorded()),
        Resolved::Unresolved => {
            // §9.7's fresh evidence that the held sandbox is gone: an exact read taken after the
            // Stop that found it absent (rule (a)), or its row ended since (a journalled
            // removal or recreate). Seen stopped, it is still there: no waiver.
            let fresh_absent = matches!(
                basis,
                StopSettlementBasis::ObservedAbsent { at } if *at >= issued_at
            );
            let observed =
                fresh_absent || matches!(basis, StopSettlementBasis::ObservedStopped { .. });
            if observed && (fresh_absent || gone_since(deps, sandbox, issued_at).await?) {
                deps.status.count_abandoned();
                tracing::warn!(%op, "drift hold stopped; its correction cannot be decided and is waived");
                Ok(())
            } else {
                Err(unrecorded())
            }
        }
    }
}

/// The held sandbox's row ended at or after `issued_at`: it was removed, recreated or seen gone
/// through the journal since the Stop. An unreadable map is an error (the op stays open).
async fn gone_since(
    deps: &ReconcilerDeps,
    sandbox: &fort_core::SandboxId,
    issued_at: TimestampMs,
) -> Result<bool, ReconcileError> {
    let row = deps.sandboxes.by_sandbox_id(sandbox).await?;
    Ok(row.is_some_and(|r| r.ended_at.is_some_and(|t| t >= issued_at)))
}

#[cfg(test)]
#[path = "hold_tests.rs"]
mod tests;
