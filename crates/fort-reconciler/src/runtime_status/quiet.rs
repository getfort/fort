//! The quiet exit's scan (design/06 §3.16): what the degraded state waits on.

use std::time::Duration;

use fort_store::types::{AgentStatus, OpKind};

use super::Delayed;
use crate::ReconcilerDeps;

/// The scan of delayed work, at most: one that hangs counts as unread (stay degraded).
const DELAYED_BUDGET: Duration = Duration::from_secs(2);
/// The op kinds whose calls reach the gateway's interceptor (§3.16).
const INTERCEPTED: [OpKind; 6] = [
    OpKind::CreateSandbox,
    OpKind::UpdatePolicy,
    OpKind::DeleteSandbox,
    OpKind::RegisterProvider,
    OpKind::RotateProvider,
    OpKind::DeleteProvider,
];

/// One quiet-exit check, if the state is degraded: a recovery it decides is queued behind the
/// restriction edges.
pub(crate) async fn check(deps: &ReconcilerDeps) {
    if !deps.status.snapshot().degraded {
        return;
    }
    let scan = tokio::time::timeout(DELAYED_BUDGET, delayed(deps))
        .await
        .ok()
        .flatten();
    if let Some(entry) = deps.status.quiet_tick(scan) {
        deps.control.push_status(entry);
    }
}

/// What the quiet exit waits on; `None` when it could not be read (stay degraded).
async fn delayed(deps: &ReconcilerDeps) -> Option<Delayed> {
    let agents = deps.agents.desired_all().await.ok()?;
    let ops = deps.ops.open_ops().await.ok()?;
    Some(Delayed {
        agents_denied: agents
            .iter()
            .any(|a| a.status == AgentStatus::Pending && a.status_reason == "runtime_write_denied"),
        ops_open: ops.iter().any(|op| INTERCEPTED.contains(&op.kind)),
    })
}
