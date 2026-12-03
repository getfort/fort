//! The exact typed Stop history of one target. History grants nothing: it only shows that
//! every open Stop there is a typed, never-sent Stop (worker- or restriction-owned alike), so
//! a fresh Stop of the CURRENT plan may follow while each old row (context, owner, evidence,
//! attempts) stays immutable debt until observed. Any other open Stop fails closed.
use fort_core::runtime::OpId;
use fort_store::types::{OpKind, OpState, RuntimeOp, SandboxRecord};

use crate::ReconcileError;
use crate::control::lock;
use crate::exec::Run;
use crate::exec::enforcer::{Enforcer, identity::Identity};

/// The open Stops of one target.
pub(super) enum History {
    /// None is open.
    Clear,
    /// Every one is an exact typed never-sent Stop: the oldest, as provenance only.
    Owed(OpId),
    /// One is sent, live, settled, legacy, untyped, foreign or unreadable: retained.
    Unknown,
}

/// Each listed open Stop of `sbx`, re-read through its journal. A failed read fails the pass.
pub(super) async fn unsent(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    open: &[RuntimeOp],
) -> Result<History, ReconcileError> {
    let mut oldest: Option<&RuntimeOp> = None;
    for op in open
        .iter()
        .filter(|op| op.kind == OpKind::StopSandbox && on(op, sbx))
    {
        if !typed_unsent(run, sbx, op.id).await? {
            return Ok(History::Unknown);
        }
        if oldest.is_none_or(|o| op.created_at < o.created_at) {
            oldest = Some(op);
        }
    }
    Ok(oldest.map_or(History::Clear, |op| History::Owed(op.id)))
}

/// Still `issued` with no attempt or settlement, not live here, not a legacy row, and with a
/// typed context (any owner: a cut restriction intent leaves one too) for exactly this agent,
/// generation and sandbox.
async fn typed_unsent(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
) -> Result<bool, ReconcileError> {
    let Some(row) = run.deps().ops.stop_journal(op).await? else {
        return Ok(false);
    };
    Ok(row.op.state == OpState::Issued
        && row.op.attempts == 0
        && row.settlement.is_none()
        && row.legacy_observation.is_none()
        && !run.x.stops.live(op)
        && row.context.is_some_and(|c| {
            c.target.sandbox == Run::sandbox_ref(sbx)
                && c.target.agent == sbx.agent_id
                && c.target.generation == sbx.generation
        }))
}

/// An op of this exact sandbox: agent, generation and name.
pub(super) fn on(op: &RuntimeOp, sbx: &SandboxRecord) -> bool {
    op.agent_id == Some(sbx.agent_id)
        && op.generation == Some(sbx.generation)
        && op.target == sbx.name.as_str()
}

pub(super) fn recovery_predecessor(e: &Enforcer, identity: &Identity) -> Option<OpId> {
    // Only positively retained exact owned debt provides a predecessor.
    // A completed historical row may be unavailable after restart: None is honest.
    lock(&e.debt).iter().find_map(|(op, context)| {
        Identity::recover(context, None)
            .ok()
            .filter(|old| {
                old.agent == identity.agent
                    && old.generation == identity.generation
                    && old.sandbox == identity.sandbox
                    && old.probe == identity.probe
                    && old.common == identity.common
            })
            .map(|_| *op)
    })
}
