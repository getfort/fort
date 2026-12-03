//! What a permissive write needs besides the guard's stop, fence and control checks (M08e2): no
//! drift hold on the agent, and, for a Start, the revision in force verified as Fort's own. The
//! policy correction (an `UpdatePolicy`) and restrictive writes are not gated here.

use std::time::Duration;

use fort_core::runtime::{OpId, PolicyObservation, SandboxObservation, SandboxRef};
use fort_store::types::{AgentStatus, OpKind};

use crate::ReconcilerDeps;
use crate::drift::{DRIFT_STOPPED, OP_ID};
use crate::model::{DesiredAgent, ObservedAgent};

/// How long a fresh policy read before a Start may take.
const READ_BUDGET: Duration = Duration::from_secs(2);

/// The agent is under the durable `drift_action = stop` hold.
pub(crate) fn drift_held(d: &DesiredAgent) -> bool {
    d.record.status == AgentStatus::Failed && d.record.status_reason == DRIFT_STOPPED
}

/// The revision in force is the one the store recorded, or, before any is recorded (a create
/// in progress), the create's own revision 1 with no other. A pending or failed newer one of
/// ours does not count; an unreadable policy is not ours (fail closed).
pub(crate) fn active_ours(o: &ObservedAgent) -> bool {
    let (Some(sbx), Some(p)) = (o.sandbox.as_ref(), o.policy.as_ref()) else {
        return false;
    };
    let (active, latest) = (u64::from(p.active_version), u64::from(p.latest.version));
    if sbx.policy_version == 0 {
        return latest <= 1 && active <= 1 && !p.source_global;
    }
    let same_hash = latest != active || p.latest.policy_hash == sbx.policy_hash;
    // Recording a revision proves nothing: adoption records the runtime's and keeps the create
    // op. In force as the latest, the row's last op made it; under a newer pending or failed
    // one, the record is not adoption's (a revision past 1 under the create op). Unobserved:
    // not ours.
    let made = o.runtime.as_ref().is_some_and(|rt| {
        if latest == active {
            recorded_by(rt, p) == Some(sbx.last_op_id)
        } else {
            !adopted_record(o)
        }
    });
    active == sbx.policy_version && same_hash && made && !p.source_global
}

/// The op that made the latest revision: revision 1 by the sandbox's create annotation (M0
/// L-G1), a later one by its `fort.io/op-id` provenance.
pub(crate) fn recorded_by(rt: &SandboxObservation, p: &PolicyObservation) -> Option<OpId> {
    if p.latest.version <= 1 {
        return created_by(rt);
    }
    p.provenance.get(OP_ID).and_then(|v| v.parse::<OpId>().ok())
}

/// The record is adoption's, never proof of ownership: a revision past 1 recorded under the
/// create op, which makes only revision 1 (adoption records the runtime's revision).
pub(crate) fn adopted_record(o: &ObservedAgent) -> bool {
    let (Some(sbx), Some(rt)) = (o.sandbox.as_ref(), o.runtime.as_ref()) else {
        return false;
    };
    sbx.policy_version > 1 && created_by(rt) == Some(sbx.last_op_id)
}

/// The op that created the sandbox (its `fort.io/op-id` annotation).
fn created_by(rt: &SandboxObservation) -> Option<OpId> {
    rt.annotations
        .get(OP_ID)
        .and_then(|v| v.parse::<OpId>().ok())
}

/// A Start may go out: no drift hold on the agent, gateway auth not degraded, and the revision in
/// force Fort's own.
pub(crate) fn start(deps: &ReconcilerDeps, d: &DesiredAgent, o: &ObservedAgent) -> bool {
    !drift_held(d) && !deps.status.blocks_start() && active_ours(o)
}

/// At a Start's dispatch, after its journalling and its attempt's write: a fresh read shows the
/// revision in force as Fort's own. A failed or late read refuses (fail closed).
pub(crate) async fn dispatchable(
    deps: &ReconcilerDeps,
    d: &DesiredAgent,
    o: &ObservedAgent,
    sbx: &SandboxRef,
) -> bool {
    // Never a Start of a sandbox of another OpenShell, or of one not observed (M26a; fail
    // closed). Its label is set at create and never changes, so this pass's read is enough.
    let current = o
        .runtime
        .as_ref()
        .is_some_and(|s| crate::model::runtime_current(s, &deps.expected_runtime_version));
    if !current {
        return false;
    }
    let read = crate::beat::within(deps.runtime.policy_status(sbx));
    let Ok(Ok(policy)) = tokio::time::timeout(READ_BUDGET, read).await else {
        return false;
    };
    // A newer revision still pending loads when the sandbox starts: it must be this agent's own
    // update, by its `fort.io/op-id` in the journal, or nothing starts.
    if policy.latest.version != policy.active_version && !pending_ours(deps, d, &policy).await {
        return false;
    }
    let fresh = ObservedAgent {
        policy: Some(policy),
        ..o.clone()
    };
    start(deps, d, &fresh)
}

/// The pending revision `p.latest` was made by one of this agent's `UpdatePolicy` ops; a failed
/// read is not ours (fail closed).
async fn pending_ours(deps: &ReconcilerDeps, d: &DesiredAgent, p: &PolicyObservation) -> bool {
    let Some(op) = p.provenance.get(OP_ID).and_then(|v| v.parse::<OpId>().ok()) else {
        return false;
    };
    let agent = d.record.agent.id;
    deps.ops.get(op).await.is_ok_and(|r| {
        r.is_some_and(|r| r.kind == OpKind::UpdatePolicy && r.agent_id == Some(agent))
    })
}
