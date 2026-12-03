//! Settlement's recovery before any potentially held op of the key.
use std::sync::atomic::Ordering;

use fort_store::types::RuntimeOp;

use super::{Cx, Settlement, of_agent};
use crate::ReconcileError;
use crate::exec::enforcer::worker::{self, RecoveryStop};
use crate::exec::{Outcome, Step};

/// Recovery before any potentially held op; `true` ends settlement here. Removal: a
/// removed agent left `running` before `ensure_next`, or any `deleting` one (removed,
/// recreated or replaced), retries its due restrictive Stop before a held/failed Delete.
/// A bind clean-up sends its fresh Stop before its Delete settles. A replacement, crash-loop
/// Stop or in-place restart cut before its `next` re-runs from this pass's own plan (one
/// that cannot yet holds the lease, never a Delete), and the key reloads before anything
/// else settles against the row it moved.
pub(super) async fn recover_first(
    cx: &Cx<'_, '_>,
    s: &mut Settlement,
    removal: bool,
    mine: &[RuntimeOp],
) -> Result<bool, ReconcileError> {
    let run = cx.run;
    if removal {
        return removal_first(cx, s).await;
    }
    let (x, d, o) = (run.x, run.f.d, run.f.o);
    let mut recovered = worker::resume_cleanup(run).await?;
    if matches!(recovered, RecoveryStop::NotNeeded) {
        recovered = worker::resume_replacement(x, d, o, mine).await?;
    }
    let step = match recovered {
        RecoveryStop::Waiting => {
            s.waiting_for_stop = true;
            return Ok(true);
        }
        RecoveryStop::Issued(step) => step,
        RecoveryStop::NotNeeded => match worker::resume_interrupted(x, d, o, mine).await? {
            Some(step) => step,
            None => return Ok(false),
        },
    };
    s.changed = true;
    s.fenced |= matches!(step, Step::Halt(Outcome::Fenced));
    s.open = of_agent(run.deps(), run.agent()).await?;
    Ok(true)
}

/// The existing removal retry: a due Stop is waited for; an issued one marks the pass stale.
async fn removal_first(cx: &Cx<'_, '_>, s: &mut Settlement) -> Result<bool, ReconcileError> {
    let run = cx.run;
    let Some(sbx) = run.f.o.sandbox.as_ref() else {
        return Ok(false);
    };
    match worker::resume_recovery_stop(run, sbx).await? {
        RecoveryStop::NotNeeded => {}
        RecoveryStop::Waiting => {
            s.waiting_for_stop = true;
            return Ok(true);
        }
        RecoveryStop::Issued(step) => {
            s.changed = true;
            cx.stale.store(true, Ordering::Relaxed);
            s.fenced |= matches!(step, Step::Halt(Outcome::Fenced));
        }
    }
    Ok(false)
}
