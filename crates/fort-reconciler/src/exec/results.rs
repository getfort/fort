//! Result entries, per write and outcome (impl-plan "Result entries"), and the planner's
//! bookkeeping actions. A failed write is [`classify`](super::classify)'s; a failed read ends
//! the pass as an error ([`failed_call`]).
//!
//! Settlement writes an update's result as soon as it sees the revision (whatever the agent's
//! status) and a stop-switch Stop's `agent_stopped`; the planner's own entry for an op whose
//! result is already written is skipped.

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::RuntimeWrite;
use fort_core::runtime::PolicyRevision;
use fort_core::runtime::{OpId, RuntimeError};
use fort_store::StoreError;
use fort_store::types::{OpKind, OpOutcome, OpState, RecordPolicy, RuntimeOp, SandboxRecord};

use super::ledger_events::{self, Common};
use super::ops;
use super::{Run, Step};
use crate::model::ObservedAgent;
use crate::plan::{Action, AgentPlan};
use crate::{ReconcileError, ReconcilerDeps};

/// The revision provenance naming the update op that stored it (design/06 §3.12.1).
const OP_ID_ANNOTATION: &str = "fort.io/op-id";

/// The error code of a policy revision the supervisor rejected (never runtime text).
pub(crate) const POLICY_LOAD_FAILED: &str = "policy_load_failed";
/// `deploy_failed`'s code for a sandbox removed before it was ever deployed.
const REMOVED_BEFORE_READY: &str = "removed_before_ready";

/// A failed runtime read: the pass ends with the error.
pub(crate) fn failed_call(e: RuntimeError) -> ReconcileError {
    ReconcileError::Runtime(e)
}

/// A plan that deletes a linked sandbox with no recorded policy (its row's `last_op_id` is
/// still its create op) first writes that create's result, `deploy_failed
/// {removed_before_ready}`, awaited durable before the plan's first write.
pub(crate) async fn removed_before_ready(
    deps: &ReconcilerDeps,
    plan: &AgentPlan,
    o: &ObservedAgent,
    common: Common,
) -> Result<(), ReconcileError> {
    let Some(sbx) = &o.sandbox else {
        return Ok(());
    };
    let deletes =
        plan.actions.contains(&Action::Delete) || plan.actions.contains(&Action::ForgetSandbox);
    if !deletes || !sbx.policy_hash.is_empty() {
        return Ok(());
    }
    let body = ledger_events::deploy_failed(common, sbx.last_op_id, REMOVED_BEFORE_READY);
    ledger_events::intent(deps, StreamRef::Agent(sbx.agent_id), body).await
}

/// A plan action that is no runtime write: a ledger entry, a recorded revision, a superseded
/// generation.
pub(super) async fn bookkeeping(
    run: &mut Run<'_>,
    action: &Action,
) -> Result<Step, ReconcileError> {
    match action {
        Action::Ledger { kind, .. } => ledger(run, kind).await?,
        Action::RecordPolicy {
            version,
            policy_hash,
            bundle_hash,
            hashes,
        } => {
            let p = Recorded {
                version: *version,
                policy_hash,
                bundle_hash: *bundle_hash,
                hashes: *hashes,
            };
            record(run, &p).await?;
        }
        Action::SupersedeGeneration(g) => run.deps().generations.superseded(run.agent(), *g),
        Action::ForgetSandbox => forget(run).await?,
        _ => return Err(ops::missing("a write without its journal")),
    }
    Ok(Step::Continue)
}

/// [`Action::ForgetSandbox`]: the lost sandbox's mapping ends as a confirmed deletion ends it
/// (the row, the index, the gate's binding, the bound set), and the open Stop, Delete and Start
/// ops on it are settled. Nothing is sent: the sandbox under that name is not ours (RTM-003).
/// The plan's `next` is written first and the mapping ends last, so a pass that fails part way
/// leaves the agent's new status with the mapping still there for the next pass to forget;
/// never a status that needs the ended row. A link that never recorded a policy also records
/// its create's result.
async fn forget(run: &mut Run<'_>) -> Result<(), ReconcileError> {
    run.ensure_next(None).await?;
    let deps = run.deps();
    let sbx = run.sandbox()?;
    removed_before_ready(deps, run.f.plan, run.f.o, run.f.common).await?;
    let open = deps.ops.open_ops().await?;
    let on_sandbox = open
        .iter()
        .filter(|o| o.agent_id == Some(sbx.agent_id) && o.target == sbx.name.as_str());
    for op in on_sandbox {
        let outcome = match op.kind {
            OpKind::StopSandbox | OpKind::DeleteSandbox => OpOutcome::Succeeded,
            OpKind::StartSandbox => OpOutcome::Abandoned,
            _ => continue,
        };
        super::classify::end(deps, op.id, outcome).await?;
    }
    match deps.sandboxes.end(&sbx.sandbox_id, deps.clock.now()).await {
        Ok(()) | Err(StoreError::Conflict) => {}
        Err(e) => return Err(e.into()),
    }
    deps.sandbox_index.end(&sbx.sandbox_id);
    deps.gate.end_sandbox(sbx.sandbox_id.clone()).await;
    run.x.bound.remove(&sbx.sandbox_id);
    // No longer mapped, it may still be running: adoption classifies it again.
    if let Some(e) = deps.control.enforcer() {
        e.forget_classification(&sbx.sandbox_id);
    }
    Ok(())
}

/// A ledger action not attached to a write.
async fn ledger(run: &mut Run<'_>, kind: &str) -> Result<(), ReconcileError> {
    match kind {
        "deployed" => deployed(run).await,
        "policy_updated" => policy_updated(run).await,
        "policy_update_failed" => policy_update_failed(run).await,
        "agent_stopped" => agent_stopped(run).await,
        _ => {
            let body = ledger_events::plain(kind, &run.f)?;
            ledger_events::observed(run.deps(), run.stream(), body).await
        }
    }
}

/// The revision a `RecordPolicy` action records.
struct Recorded<'p> {
    version: u64,
    policy_hash: &'p str,
    bundle_hash: fort_core::BundleHash,
    hashes: fort_core::runtime::IntentHashes,
}

fn planned_record(plan: &AgentPlan) -> Option<Recorded<'_>> {
    plan.actions.iter().find_map(|a| match a {
        Action::RecordPolicy {
            version,
            policy_hash,
            bundle_hash,
            hashes,
        } => Some(Recorded {
            version: *version,
            policy_hash,
            bundle_hash: *bundle_hash,
            hashes: *hashes,
        }),
        _ => None,
    })
}

fn has_kind(plan: &AgentPlan, kind: &str) -> bool {
    plan.actions
        .iter()
        .any(|a| matches!(a, Action::Ledger { kind: k, .. } if *k == kind))
}

/// Row 6: `deployed` with the create op of the linked row and the revision the plan records
/// (or the row's, when already recorded); with nothing left to record, the commit follows.
async fn deployed(run: &mut Run<'_>) -> Result<(), ReconcileError> {
    let sbx = run.sandbox()?;
    let image = ledger_events::observed_digest(run.f.o)?;
    let body = match planned_record(run.f.plan) {
        Some(p) => ledger_events::deployed(run.f.common, sbx, image, p.version, p.policy_hash)?,
        None => ledger_events::deployed(
            run.f.common,
            sbx,
            image,
            sbx.policy_version,
            &sbx.policy_hash,
        )?,
    };
    ledger_events::observed(run.deps(), run.stream(), body).await?;
    if planned_record(run.f.plan).is_none() {
        commit(run, sbx).await;
    }
    Ok(())
}

async fn commit(run: &Run<'_>, sbx: &SandboxRecord) {
    run.deps()
        .gate
        .commit_deployment(run.agent(), sbx.generation, sbx.bundle_hash)
        .await;
}

/// `RecordPolicy`: the loaded revision on the sandbox row. For an update (row 11, the plan
/// writes `policy_updated`): `stage_deployment` with the sandbox, then the commit (a restart
/// may have emptied the gate's staged set), then the update op `succeeded`. For a create's
/// Ready (row 6): the commit.
async fn record(run: &mut Run<'_>, p: &Recorded<'_>) -> Result<(), ReconcileError> {
    let deps = run.deps();
    let sbx = run.sandbox()?;
    let update = has_kind(run.f.plan, "policy_updated");
    let op = if update {
        update_op(run, sbx).await?
    } else {
        sbx.last_op_id
    };
    let recorded = sbx.policy_hash == p.policy_hash
        && sbx.bundle_hash == p.bundle_hash
        && sbx.hashes == p.hashes;
    if update && recorded && ended(deps, op).await? {
        // Settlement recorded and committed it when it saw the revision.
        return Ok(());
    }
    let rp = RecordPolicy {
        sandbox_id: sbx.sandbox_id.clone(),
        policy_version: p.version,
        policy_hash: p.policy_hash.to_owned(),
        bundle_hash: p.bundle_hash,
        hashes: p.hashes,
        op,
        now: deps.clock.now(),
    };
    deps.sandboxes.record_policy(rp).await?;
    if !update {
        let recorded = SandboxRecord {
            bundle_hash: p.bundle_hash,
            ..sbx.clone()
        };
        commit(run, &recorded).await;
        return Ok(());
    }
    let agent = &run.f.d.record.agent;
    deps.gate
        .stage_deployment(
            agent,
            sbx.generation,
            p.bundle_hash,
            Some(sbx.sandbox_id.clone()),
        )
        .await
        .map_err(|e| ops::gate_error(&e))?;
    deps.gate
        .commit_deployment(agent.id, sbx.generation, p.bundle_hash)
        .await;
    complete_update(run, sbx, op).await
}

/// An update op whose revision loaded and is in force ends: any drift it corrected is recorded
/// first (`drift_corrected`, durable before the op ends), on every path that completes an update
/// (settlement's `update_loaded` and the planner's row 11).
async fn complete_update(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
) -> Result<(), ReconcileError> {
    let deps = run.deps();
    crate::drift::correct_update(deps, run.f.common, sbx.agent_id, &sbx.sandbox_id, op).await?;
    finish_open(deps, op).await
}

/// An update `op` whose `policy_updated` is already durable did complete: its correction and its
/// end are finished from that record, whatever the runtime shows now. `false` when it has none.
pub(crate) async fn completed_update(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: &RuntimeOp,
) -> Result<bool, ReconcileError> {
    let deps = run.deps();
    if op.kind != OpKind::UpdatePolicy
        || crate::drift::update_completed(deps, sbx.agent_id, &sbx.sandbox_id, op)
            .await?
            .is_none()
    {
        return Ok(false);
    }
    complete_update(run, sbx, op.id).await?;
    Ok(true)
}

/// Ends `op` as `succeeded` unless it already ended (a duplicate pass).
async fn finish_open(deps: &ReconcilerDeps, op: OpId) -> Result<(), ReconcileError> {
    match super::classify::end(deps, op, OpOutcome::Succeeded).await {
        Ok(()) => Ok(()),
        Err(e) => Err(e),
    }
}

/// The update op of the revision `policy_status` shows: its `fort.io/op-id` provenance, else
/// the newest open update op on the sandbox. None found fails closed.
async fn update_op(run: &Run<'_>, sbx: &SandboxRecord) -> Result<OpId, ReconcileError> {
    let annotated = run
        .f
        .o
        .policy
        .as_ref()
        .and_then(|p| p.provenance.get(OP_ID_ANNOTATION))
        .and_then(|v| v.parse::<OpId>().ok());
    if let Some(op) = annotated {
        return Ok(op);
    }
    let open = run.deps().ops.open_ops().await?;
    open.into_iter()
        .rev()
        .find(|op| {
            op.kind == OpKind::UpdatePolicy
                && op.agent_id == Some(sbx.agent_id)
                && op.target == sbx.name.as_str()
        })
        .map(|op| op.id)
        .ok_or(ReconcileError::Store(StoreError::NotFound))
}

/// `op` has ended (its result is written).
async fn ended(deps: &ReconcilerDeps, op: OpId) -> Result<bool, ReconcileError> {
    let row = deps.ops.get(op).await?;
    Ok(row.is_none_or(|o| o.state != OpState::Issued))
}

/// Row 11: `policy_updated` for the update op whose revision loaded, unless settlement wrote it.
async fn policy_updated(run: &mut Run<'_>) -> Result<(), ReconcileError> {
    let sbx = run.sandbox()?;
    let op = update_op(run, sbx).await?;
    if ended(run.deps(), op).await? {
        return Ok(());
    }
    let (version, hash) = match (planned_record(run.f.plan), run.f.o.policy.as_ref()) {
        (Some(p), _) => (p.version, p.policy_hash.to_owned()),
        (None, Some(pol)) => (
            u64::from(pol.latest.version),
            pol.latest.policy_hash.clone(),
        ),
        (None, None) => return Err(ops::missing("no policy revision")),
    };
    let body =
        ledger_events::policy_updated(run.f.common, op, sbx.sandbox_id.clone(), version, &hash)?;
    crate::drift::keep_updated(run.deps(), (sbx.agent_id, &sbx.sandbox_id, op), body).await
}

/// Row 12 at its limit: `policy_update_failed` for the update op whose revision failed, which
/// then ends `succeeded` (the call itself did what it was asked).
async fn policy_update_failed(run: &mut Run<'_>) -> Result<(), ReconcileError> {
    let deps = run.deps();
    let sbx = run.sandbox()?;
    let op = update_op(run, sbx).await?;
    if ended(deps, op).await? {
        return Ok(());
    }
    let attempts = deps.ops.get(op).await?.map_or(0, |o| o.attempts);
    update_failed(run, sbx, op, attempts, POLICY_LOAD_FAILED).await?;
    finish_open(deps, op).await
}

/// `policy_update_failed {op_id, attempt, code}` for `op` on `sbx`.
pub(crate) async fn update_failed(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    attempts: u32,
    code: &str,
) -> Result<(), ReconcileError> {
    let id = sbx.sandbox_id.clone();
    let body = ledger_events::policy_update_failed(run.f.common, op, id, attempts, code);
    ledger_events::observed(run.deps(), run.stream(), body).await
}

/// A Loaded revision of update `op`, seen by settlement: `policy_updated` at once, whatever the
/// agent's status. When its provenance is the current row's (`matches`), the row's bundle and
/// hashes are recorded on the sandbox, staged with it and committed; otherwise the gate keeps
/// the old binding (fail closed) and the planner's next update records its own. A sandbox not
/// bound here (being cleaned up) gets no gate state. Then the op `succeeded`.
pub(crate) async fn update_loaded(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    rev: &PolicyRevision,
    matches: bool,
) -> Result<(), ReconcileError> {
    let deps = run.deps();
    let version = u64::from(rev.version);
    let id = sbx.sandbox_id.clone();
    let body = ledger_events::policy_updated(run.f.common, op, id, version, &rev.policy_hash)?;
    crate::drift::keep_updated(deps, (sbx.agent_id, &sbx.sandbox_id, op), body).await?;
    if matches && run.x.bound.contains(&sbx.sandbox_id) {
        let r = &run.f.d.record;
        let rp = RecordPolicy {
            sandbox_id: sbx.sandbox_id.clone(),
            policy_version: version,
            policy_hash: rev.policy_hash.clone(),
            bundle_hash: r.bundle_hash,
            hashes: r.hashes,
            op,
            now: deps.clock.now(),
        };
        deps.sandboxes.record_policy(rp).await?;
        let sandbox = Some(sbx.sandbox_id.clone());
        deps.gate
            .stage_deployment(&r.agent, sbx.generation, r.bundle_hash, sandbox)
            .await
            .map_err(|e| ops::gate_error(&e))?;
        deps.gate
            .commit_deployment(r.agent.id, sbx.generation, r.bundle_hash)
            .await;
    }
    complete_update(run, sbx, op).await
}

/// At the pass's end: the Stop ops whose `agent_stopped` settlement wrote `succeeded`.
pub(crate) async fn finish_reported(
    deps: &ReconcilerDeps,
    reported: &[OpId],
) -> Result<(), ReconcileError> {
    for op in reported {
        finish_open(deps, *op).await?;
    }
    Ok(())
}

/// Rows 19/20: `agent_stopped` with the Stop op it reports, which then ends `succeeded`. With
/// no Stop op of ours (the stop found the sandbox already stopped), an idempotent Stop is
/// journalled first (`confirm_stopped`) so the entry has its own op.
async fn agent_stopped(run: &mut Run<'_>) -> Result<(), ReconcileError> {
    let deps = run.deps();
    let sbx = run.sandbox()?;
    if let Some(actor) = deps.control.enforcer()
        && super::enforcer::journal::actor_reported(&actor, sbx)?
    {
        return Ok(());
    }
    let open = deps.ops.open_ops().await?;
    let found = open.into_iter().rev().find(|op| {
        op.kind == OpKind::StopSandbox
            && op.agent_id == Some(sbx.agent_id)
            && op.target == sbx.name.as_str()
    });
    let op = match found {
        Some(op) if run.reported.contains(&op.id) => return Ok(()),
        Some(op) => op.id,
        None => confirm_stop(run, sbx).await?,
    };
    let body = ledger_events::agent_stopped(run.f.common, op, sbx.sandbox_id.clone());
    ledger_events::observed(deps, run.stream(), body).await?;
    finish_open(deps, op).await
}

async fn confirm_stop(run: &mut Run<'_>, sbx: &SandboxRecord) -> Result<OpId, ReconcileError> {
    let deps = run.deps();
    let op = super::enforcer::worker::issue(
        run,
        sbx,
        fort_store::types::WorkerStopPurpose::ConfirmStopped,
        None,
    )
    .await?;
    run.write_requested(op, RuntimeWrite::Stop, sbx.name.as_str(), "confirm_stopped")
        .await?;
    run.ensure_next(Some(op)).await?;
    ops::attempt(deps, op).await?;
    run.send_stop(sbx, op).await.map_err(failed_call)?;
    Ok(op)
}
