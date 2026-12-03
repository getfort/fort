//! The current Stop target of a worker recovery, and whether a Stop may still be owed on it.
//! Both only classify: fresh authority still comes from the current purpose, lease and offer.
use std::ops::ControlFlow;

use fort_core::runtime::OpId;
use fort_store::types::{OpKind, SandboxRecord};

use super::{RecoveryStop, history};
use crate::ReconcileError;
use crate::control::lock;
use crate::exec::Run;
use crate::exec::enforcer::{Enforcer, registry};

/// The verified current target, under one registry lock and with no await: its predecessor,
/// or how recovery ends without a new Stop (no verified target, backoff or a live call).
/// `busy_waits`: backoff or a live call waits (requeue). `unknown_waits`: an unknown or
/// unproven target waits too; only a proven down or gone one ends it, so a Delete owed after
/// that Stop never runs beside an unobserved workload. Otherwise both end as `NotNeeded`.
pub(super) fn recovery_target(
    run: &Run<'_>,
    e: &Enforcer,
    sbx: &SandboxRecord,
    busy_waits: bool,
    unknown_waits: bool,
) -> ControlFlow<RecoveryStop, Option<OpId>> {
    let hold = |waits: bool| {
        ControlFlow::Break(if waits {
            RecoveryStop::Waiting
        } else {
            RecoveryStop::NotNeeded
        })
    };
    let key = format!("{}/{}", sbx.workspace.as_str(), sbx.name.as_str());
    let registry = lock(&e.registry);
    let Some(t) = registry.targets.get(&key) else {
        return hold(unknown_waits);
    };
    let Some(observed) = run.f.o.runtime.as_ref() else {
        // Answered absent (the planner's `gone`) ends it; a failed read is unknown.
        if run.f.o.readiness == crate::model::Readiness::Known {
            return ControlFlow::Break(RecoveryStop::NotNeeded);
        }
        return hold(unknown_waits);
    };
    let sref = Run::sandbox_ref(sbx);
    if t.identity.sandbox != sref || t.replaced || !t.identity.proves(observed) {
        return hold(unknown_waits);
    }
    if !registry::up(observed.phase) {
        return ControlFlow::Break(RecoveryStop::NotNeeded);
    }
    if tokio::time::Instant::now() < t.next_stop
        || t.receipt
            .as_ref()
            .is_some_and(|r| r.owner.key == t.verification_key() && e.stops.live(r.op))
    {
        return hold(busy_waits);
    }
    ControlFlow::Continue(history::recovery_predecessor(e, &t.identity))
}

/// A Stop may still be owed on this target: retained debt on this physical agent,
/// workspace and name (any owner or generation; not exact-generation history), or an open
/// Stop row of its agent, generation and name, which survives a restart before inventory
/// republishes debt. Fresh authority still proves the exact current identity and purpose.
/// A failed read fails the pass.
pub(super) async fn removal_stop_owed(
    run: &Run<'_>,
    e: &Enforcer,
    sbx: &SandboxRecord,
) -> Result<bool, ReconcileError> {
    let sandbox = Run::sandbox_ref(sbx);
    let debt = lock(&e.debt).values().any(|c| {
        c.target.agent == sbx.agent_id
            && c.target.sandbox.workspace == sandbox.workspace
            && c.target.sandbox.name == sandbox.name
    });
    if debt {
        return Ok(true);
    }
    let open = run.deps().ops.open_ops().await?;
    Ok(open.iter().any(|op| {
        op.kind == OpKind::StopSandbox
            && op.agent_id == Some(sbx.agent_id)
            && op.generation == Some(sbx.generation)
            && op.target == sbx.name.as_str()
    }))
}
