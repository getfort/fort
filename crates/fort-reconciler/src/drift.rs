//! Drift detection and correction (design/06 §3.9, RTM-010).
//!
//! [`check`] runs on every agent pass, after planning and before anything executes, so no
//! remediation runs before its `drift_detected` is durable. The planner goes first: its
//! non-empty plan (a restrictive row, row 13's recreate, a stop) runs unchanged and drift only
//! records; an empty plan is replaced by the policy correction, or by the drift hold's Stop.
//! `drift_corrected` for a policy correction is written when its update completes (Loaded, in
//! force), never on the call's acceptance, and before the op ends: see `exec::results`.

use fort_core::ledger::payload::DriftKind;
use fort_core::runtime::OpId;
use fort_store::types::{AgentStatus, OpKind};

use crate::config::DriftAction as Configured;
use crate::model::{DesiredAgent, ObservedAgent};
use crate::plan::{Action, AgentPlan};
use crate::{ReconcileError, ReconcilerDeps};

mod correct;
mod detect;
mod hold;
pub(crate) mod lookup;
mod remedy;
mod retain;

pub(crate) use correct::{correct_update, keep_updated, update_completed};
pub(crate) use detect::{Detection, detect};
pub(crate) use hold::{correct_hold, holds};
pub(crate) use retain::Drifts;

use remedy::remediate;

pub(crate) const OP_ID: &str = "fort.io/op-id";
/// The status reason of the operator-held `drift_action = stop`.
pub(crate) const DRIFT_STOPPED: &str = "drift_stopped";

/// The latest revision's `fort.io/op-id` is this agent's own `UpdatePolicy` op in the journal.
async fn attributed(
    deps: &ReconcilerDeps,
    d_: &DesiredAgent,
    o: &ObservedAgent,
) -> Result<bool, ReconcileError> {
    let Some(op) = o
        .policy
        .as_ref()
        .and_then(|p| p.provenance.get(OP_ID))
        .and_then(|v| v.parse::<OpId>().ok())
    else {
        return Ok(false);
    };
    let agent = d_.record.agent.id;
    Ok(deps
        .ops
        .get(op)
        .await?
        .is_some_and(|r| r.kind == OpKind::UpdatePolicy && r.agent_id == Some(agent)))
}

/// A drift the remedy acts on: policy drift, and on a kept `failed` sandbox, which no planner
/// row corrects, image or provider drift too.
fn remedied(d_: &DesiredAgent, f: &Detection) -> bool {
    let spec = matches!(
        f.kind,
        DriftKind::ImageChanged | DriftKind::ProvidersChanged
    );
    is_policy(f) || (spec && d_.record.status == AgentStatus::Failed)
}

fn is_policy(f: &Detection) -> bool {
    matches!(
        f.kind,
        DriftKind::PolicyChanged | DriftKind::PolicyUnattributed
    )
}

/// Records every new drift of the pass, then returns the plan to execute. A plan whose only
/// permissive write is a Start never brings a sandbox up under policy drift: the remedy (the
/// correction, or the hold) replaces it, and with no remedy nothing starts; a create, a delete
/// or a restrictive plan keeps its precedence. No plan runs before every detection of the pass
/// is durable (RTM-010, design/06 §3.9.1): a failed append ends the pass and is retried. Only
/// the drift hold's own re-stop, whose drift is recorded already, still runs beside the error.
/// The stop switch's, a global policy's and a governance loss's Stops do not wait for passes:
/// the enforcer sends them.
pub(crate) async fn check(
    drifts: &Drifts,
    deps: &ReconcilerDeps,
    d_: &DesiredAgent,
    o: &ObservedAgent,
    planned: AgentPlan,
) -> Result<(AgentPlan, Option<ReconcileError>), ReconcileError> {
    let found = match record(drifts, deps, d_, o).await {
        Ok(found) => found,
        Err(e) => {
            let restop = (planned == AgentPlan::default() && crate::exec::permit::drift_held(d_))
                .then(|| remediate(deps, d_, o, &[]))
                .flatten()
                .filter(|p| crate::exec::restrictive_only(&p.actions));
            return match restop {
                Some(p) => Ok((p, Some(e))),
                None => Err(e),
            };
        }
    };
    if planned == AgentPlan::default() {
        return Ok((remediate(deps, d_, o, &found).unwrap_or(planned), None));
    }
    // A plan recording the observed revision never promotes one found drifted.
    let records = planned
        .actions
        .iter()
        .any(|a| matches!(a, Action::RecordPolicy { .. }));
    let replaced =
        overridden(deps.config.drift_action, &planned) || (records && found.iter().any(is_policy));
    if replaced && found.iter().any(|f| remedied(d_, f)) {
        return Ok((remediate(deps, d_, o, &found).unwrap_or_default(), None));
    }
    Ok((planned, None))
}

/// A plan the drift remedy replaces under policy drift: one whose only permissive write is a
/// Start, or with `drift_action = stop` an Update too (the hold wins over a planned network
/// update). A create or a delete keeps its precedence.
pub(crate) fn overridden(action: Configured, plan: &AgentPlan) -> bool {
    let update = plan
        .actions
        .iter()
        .any(|a| matches!(a, Action::UpdatePolicy { .. }));
    let replaces = plan
        .actions
        .iter()
        .any(|a| matches!(a, Action::CreateAgent { .. } | Action::Delete));
    starts_only(plan) || (action == Configured::Stop && update && !replaces)
}

/// A plan whose only permissive write is a Start (a restart, or a start after a stop).
fn starts_only(plan: &AgentPlan) -> bool {
    let has = |f: fn(&Action) -> bool| plan.actions.iter().any(f);
    has(|a| *a == Action::Start)
        && !has(|a| matches!(a, Action::CreateAgent { .. } | Action::Delete))
}

/// Detects, and makes every detection durable.
async fn record(
    drifts: &Drifts,
    deps: &ReconcilerDeps,
    d_: &DesiredAgent,
    o: &ObservedAgent,
) -> Result<Vec<Detection>, ReconcileError> {
    let found = detect(d_, o, attributed(deps, d_, o).await?);
    // Only a pass that read both the runtime and the policy can end an episode.
    let complete =
        o.readiness == crate::model::Readiness::Known && o.runtime.is_some() && o.policy.is_some();
    if let Some(sbx) = o.sandbox.as_ref() {
        drifts
            .record(deps, d_, &sbx.sandbox_id, (&found, complete))
            .await?;
    }
    Ok(found)
}

#[cfg(test)]
#[path = "drift_tests.rs"]
mod tests;
