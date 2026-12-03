//! The agent writes (design/06 §3.11): create (the pending-row transition, `begin_generation`,
//! the intent, `stage_deployment`, the call, `link` and the post-link step), update
//! (`stage_deployment` with the live sandbox, then the call), stop, start, delete (`end`, the
//! index, `end_sandbox`, `sandbox_deleted`), and the Stop–Start of an in-place restart.
//!
//! Sent stop, start and update ops stay open after their call: their outcome is observed
//! (settlement; an update's at its Loaded revision, rows 11/12). A delete's outcome is its
//! answer, or, after `Accepted`, the sandbox seen gone. A failed call goes to
//! [`classify`](super::classify).

use fort_core::TimestampMs;
use fort_core::ledger::payload::RuntimeWrite;
use fort_core::runtime::{AgentDeployment, OpId, RuntimeError, SandboxPhase, WorkspaceRef};
use fort_core::{Generation, OrgId};
use fort_store::StoreError;
use fort_store::types::{
    AgentRecord, AgentStatus, AgentTransition, BeginGeneration, OpKind, OpOutcome, SandboxRecord,
};

use super::calls::Answer;
use super::classify::{self, Failed};
use super::ops::{self, Created, OpSpec, PayloadDigest};
use super::settle_observe::{send_delete, send_start, send_stop};
use super::{Outcome, Run, Step, ledger_events, results};
use crate::ReconcileError;
use crate::plan::{Action, Next};

/// One write of the plan, with the row kind before it (`intent`) and the latest row kind
/// (`cause`).
pub(super) async fn write(
    run: &mut Run<'_>,
    action: &Action,
    intent: Option<&'static str>,
    cause: Option<&'static str>,
) -> Result<Step, ReconcileError> {
    match action {
        Action::CreateAgent { generation } => create(run, *generation).await,
        Action::UpdatePolicy {
            expected_resource_version,
        } => update(run, *expected_resource_version, intent, cause).await,
        Action::Stop => stop(run, intent, cause).await,
        Action::Start => start(run, intent, cause).await,
        Action::Delete => delete(run, intent, cause).await,
        _ => Err(ops::missing("a project write in an agent plan")),
    }
}

/// The one place an executor `AgentTransition` is built: compare-and-swap on the
/// `(status, generation)` of `read`, the row this pass read, to `status` with the rest of
/// `next`; the restart request stays pending unless the plan consumed it.
pub(super) fn transition_from(
    read: &AgentRecord,
    next: &Next,
    status: AgentStatus,
    now: TimestampMs,
) -> AgentTransition {
    AgentTransition {
        id: read.agent.id,
        expected_status: read.status,
        expected_generation: read.generation,
        status,
        status_reason: next.reason.to_owned(),
        failure_count: next.failure_count,
        failure_window_start: next.failure_window_start,
        next_attempt_at: next.next_attempt_at,
        restart_request: (!next.restart_consumed)
            .then(|| read.restart_request.clone())
            .flatten(),
        // The request this pass read: the store writes `restart_request` only while the agent
        // still holds it, so a restart requested meanwhile is kept (owner decision 9 on #166).
        read_restart: read.restart_request.as_ref().map(|r| r.request_id),
        read_deployment: None,
        last_restart_count: next.last_restart_count,
        stable_restart_count: next.stable_restart_count,
        stable_since: next.stable_since,
        now,
    }
}

/// The agent's deployment at `generation`: the row's intent, hashes and bundle, and who
/// applied it. A spec that does not decode or an apply that is not stored fails closed.
pub(super) async fn deployment(
    run: &Run<'_>,
    generation: Generation,
) -> Result<AgentDeployment, ReconcileError> {
    let r = &run.f.d.record;
    let intent = run
        .f
        .d
        .intent
        .clone()
        .ok_or(ReconcileError::Store(StoreError::Corrupt))?;
    let apply_id = r
        .policy_apply_id
        .ok_or(ReconcileError::Store(StoreError::NotFound))?;
    let apply = run
        .deps()
        .bundles
        .get_apply(apply_id)
        .await?
        .ok_or(ReconcileError::Store(StoreError::NotFound))?;
    Ok(AgentDeployment {
        agent: r.agent.clone(),
        generation,
        bundle_hash: r.bundle_hash,
        intent,
        hashes: r.hashes,
        applied_by: apply.applied_by,
        apply_id,
    })
}

/// The agent's project workspace.
pub(super) async fn workspace(run: &Run<'_>) -> Result<WorkspaceRef, ReconcileError> {
    let r = &run.f.d.record;
    let project = run
        .deps()
        .projects
        .resolve(&OrgId::default(), &r.agent.project_id.to_string())
        .await?
        .ok_or(ReconcileError::Store(StoreError::NotFound))?;
    Ok(project.workspace)
}

/// The create digest: kind, workspace, sandbox name and the whole deployment.
pub(super) fn create_digest(ws: &WorkspaceRef, name: &str, dep: &AgentDeployment) -> [u8; 32] {
    PayloadDigest::new(OpKind::CreateSandbox, ws.as_str(), name)
        .deployment(dep)
        .finish()
}

/// The update digest: kind, workspace, name, the deployment, the sandbox id and the expected
/// resource version.
pub(super) fn update_digest(sbx: &SandboxRecord, dep: &AgentDeployment, rv: u64) -> [u8; 32] {
    PayloadDigest::new(
        OpKind::UpdatePolicy,
        sbx.workspace.as_str(),
        sbx.name.as_str(),
    )
    .deployment(dep)
    .text(sbx.sandbox_id.as_str())
    .field(&rv.to_be_bytes())
    .finish()
}

fn sent(op: OpId, kind: OpKind, target: &str) -> Failed<'_> {
    Failed {
        op,
        kind,
        target,
        replay: false,
    }
}

/// Row 3: the rest of `next` while still `pending`, then `begin_generation` (which issues the
/// op), `deploy_requested`, `stage_deployment`, the call, `link` and the post-link step.
async fn create(run: &mut Run<'_>, generation: Generation) -> Result<Step, ReconcileError> {
    if let Some(out) = run.guard().await {
        return Ok(Step::Halt(out));
    }
    let deps = run.deps();
    let ws = workspace(run).await?;
    let dep = deployment(run, generation).await?;
    let name = ops::sandbox_name(run.agent(), generation)?;
    if let Some(n) = run.f.plan.next.as_ref() {
        run.transition(n, run.status).await?;
    }
    run.next_written = true;
    let op = ops::new_op_id()?;
    let begin = BeginGeneration {
        id: run.agent(),
        expected_status: run.status,
        expected_generation: run.generation,
        op,
        target: name.clone(),
        payload_digest: create_digest(&ws, name.as_str(), &dep),
        now: deps.clock.now(),
    };
    let (rec, _) = deps.agents.begin_generation(begin).await?;
    (run.status, run.generation) = (rec.status, rec.generation);
    run.f.common = ledger_events::Common::of(&rec);
    if rec.generation != Some(generation) {
        // The row moved past the planned generation: this op's digest names another one.
        ops::finish(deps, op, OpOutcome::Abandoned).await?;
        return Err(ReconcileError::Store(StoreError::Conflict));
    }
    let body = ledger_events::deploy_requested(run.f.common, op, name.as_str(), &rec)?;
    ledger_events::intent(deps, run.stream(), body).await?;
    match send_create(run, &dep, &ws, op).await? {
        Ok(_) => Ok(Step::Continue),
        Err(e) => {
            let w = sent(op, OpKind::CreateSandbox, name.as_str());
            classify::failed(run, w, None, e).await
        }
    }
}

/// Stage, attempt, `create_agent`, then link and the post-link step (also a replay's path).
/// The call's own error is returned to the caller, which classifies it.
pub(super) async fn send_create(
    run: &Run<'_>,
    dep: &AgentDeployment,
    ws: &WorkspaceRef,
    op: OpId,
) -> Result<Result<SandboxRecord, RuntimeError>, ReconcileError> {
    let deps = run.deps();
    deps.gate
        .stage_deployment(&dep.agent, dep.generation, dep.bundle_hash, None)
        .await
        .map_err(|e| ops::gate_error(&e))?;
    ops::attempt(deps, op).await?;
    if deps.control.held(Some(dep.agent.id)) {
        return Err(RuntimeError::Unavailable {
            retry_after: std::time::Duration::ZERO,
        }
        .into());
    }
    let Some(enforcer) = deps.control.enforcer() else {
        return Err(RuntimeError::Unavailable {
            retry_after: std::time::Duration::ZERO,
        }
        .into());
    };
    enforcer.register_create(
        dep,
        ws,
        op,
        ops::sandbox_name(dep.agent.id, dep.generation)?,
    );
    let call = run.x.stops.ops.call(op, deps.clock.now());
    let obs = match crate::beat::within(deps.runtime.create_agent(dep, ws, op)).await {
        Ok(obs) => {
            call.answer(Answer::Ok);
            obs
        }
        Err(e) => {
            call.answer(Answer::failed(&e));
            return Ok(Err(e));
        }
    };
    enforcer.register_created(dep, ws, op, &obs);
    let created = Created {
        obs: &obs,
        workspace: ws,
        generation: dep.generation,
        bundle: dep.bundle_hash,
        op,
        hashes: run.f.d.record.hashes,
        status: AgentStatus::Creating,
        adopted: false,
        expected: None,
    };
    ops::link_created(deps, run.x.bound, &run.f.d.record, created)
        .await
        .map(Ok)
}

/// Row 10/12: the op, its intent, `next`, `stage_deployment` with the live sandbox, the call.
/// The op stays open until its revision is seen Loaded or Failed.
async fn update(
    run: &mut Run<'_>,
    expected_resource_version: u64,
    intent: Option<&'static str>,
    cause: Option<&'static str>,
) -> Result<Step, ReconcileError> {
    if let Some(out) = run.guard().await {
        return Ok(Step::Halt(out));
    }
    let deps = run.deps();
    let sbx = run.sandbox()?;
    let dep = deployment(run, sbx.generation).await?;
    let digest = update_digest(sbx, &dep, expected_resource_version);
    let spec = OpSpec {
        digest,
        ..OpSpec::sandbox(OpKind::UpdatePolicy, sbx, dep.agent.project_id)
    };
    let op = journal(run, &spec, sbx, intent, RuntimeWrite::UpdatePolicy, cause).await?;
    deps.gate
        .stage_deployment(
            &dep.agent,
            sbx.generation,
            dep.bundle_hash,
            Some(sbx.sandbox_id.clone()),
        )
        .await
        .map_err(|e| ops::gate_error(&e))?;
    ops::attempt(deps, op).await?;
    let call = run.x.stops.ops.call(op, deps.clock.now());
    let r = deps
        .runtime
        .update_policy(&Run::sandbox_ref(sbx), &dep, expected_resource_version, op)
        .await;
    call.answer(Answer::of(&r));
    match r {
        Ok(_) => Ok(Step::Continue),
        Err(e) => {
            let w = sent(op, OpKind::UpdatePolicy, sbx.name.as_str());
            classify::failed(run, w, Some(sbx), e).await
        }
    }
}

/// Steps 1, 2 and 2a of a write on `sbx`: the op, its intent, then the plan's `next`.
async fn journal(
    run: &mut Run<'_>,
    spec: &OpSpec,
    sbx: &SandboxRecord,
    intent: Option<&'static str>,
    write: RuntimeWrite,
    cause: Option<&'static str>,
) -> Result<OpId, ReconcileError> {
    let op = issue_with_intent(run, spec, sbx, intent, write, cause).await?;
    run.ensure_next(Some(op)).await?;
    Ok(op)
}

/// Steps 1 and 2: the op and its intent, awaited durable. The row kind is the intent when it
/// carries the op; otherwise `runtime_write_requested`, with the row kind or the plan reason
/// as its cause.
async fn issue_with_intent(
    run: &Run<'_>,
    spec: &OpSpec,
    sbx: &SandboxRecord,
    intent: Option<&'static str>,
    write: RuntimeWrite,
    cause: Option<&'static str>,
) -> Result<OpId, ReconcileError> {
    let deps = run.deps();
    let op = if spec.kind == OpKind::StopSandbox {
        super::enforcer::worker::issue(run, sbx, super::enforcer::worker::purpose(run), None)
            .await?
    } else {
        ops::issue(deps, spec).await?
    };
    if let Some(body) = row_intent(run, intent, op, sbx).await? {
        ledger_events::intent(deps, run.stream(), body).await?;
        return Ok(op);
    }
    let cause = if intent.is_some() {
        // No persisted stop found: the Stop goes out all the same (question 5).
        tracing::warn!(agent = %run.agent(), "no stop id for a stop; intent recorded without one");
        stop_cause(run)
    } else {
        run.cause(cause)
    };
    run.write_requested(op, write, sbx.name.as_str(), cause)
        .await?;
    Ok(op)
}

/// The row kind's own intent entry for `op`, if it has one.
async fn row_intent(
    run: &Run<'_>,
    intent: Option<&'static str>,
    op: OpId,
    sbx: &SandboxRecord,
) -> Result<Option<fort_core::ledger::payload::EntryBody>, ReconcileError> {
    let Some(kind) = intent else {
        return Ok(None);
    };
    let stop_id = if kind == "agent_stop_requested" {
        run.x.stops.stop_id(run.deps(), run.agent()).await
    } else {
        None
    };
    ledger_events::requested(kind, &run.f, op, sbx, stop_id)
}

fn stop_cause(run: &Run<'_>) -> &'static str {
    if run.f.d.stop.is_some() {
        "stop_switch"
    } else {
        "runtime_not_governed"
    }
}

/// A Stop: journalled and sent; its outcome is observed later.
async fn stop(
    run: &mut Run<'_>,
    intent: Option<&'static str>,
    cause: Option<&'static str>,
) -> Result<Step, ReconcileError> {
    let sbx = run.sandbox()?;
    let spec = OpSpec::sandbox(OpKind::StopSandbox, sbx, run.f.d.record.agent.project_id);
    let op = journal(run, &spec, sbx, intent, RuntimeWrite::Stop, cause).await?;
    send_stop(run, sbx, op, false).await
}

/// A Start: guarded, journalled and sent; its outcome is observed later.
async fn start(
    run: &mut Run<'_>,
    intent: Option<&'static str>,
    cause: Option<&'static str>,
) -> Result<Step, ReconcileError> {
    if let Some(out) = run.guard().await {
        return Ok(Step::Halt(out));
    }
    let sbx = run.sandbox()?;
    let spec = OpSpec::sandbox(OpKind::StartSandbox, sbx, run.f.d.record.agent.project_id);
    let op = journal(run, &spec, sbx, intent, RuntimeWrite::Start, cause).await?;
    send_start(run, sbx, op, false).await
}

/// Rows 28, 17a/b: both ops issued and both intents durable before the Stop call; the Start
/// goes out only once the sandbox is seen Stopped (otherwise its op stays open for
/// settlement), and only past the guard.
pub(super) async fn stop_start(
    run: &mut Run<'_>,
    intent: Option<&'static str>,
    cause: Option<&'static str>,
) -> Result<Step, ReconcileError> {
    let sbx = run.sandbox()?;
    let project = run.f.d.record.agent.project_id;
    let stop_spec = OpSpec::sandbox(OpKind::StopSandbox, sbx, project);
    let stop_op =
        issue_with_intent(run, &stop_spec, sbx, intent, RuntimeWrite::Stop, cause).await?;
    let start_spec = OpSpec::sandbox(OpKind::StartSandbox, sbx, project);
    let start_op =
        issue_with_intent(run, &start_spec, sbx, None, RuntimeWrite::Start, cause).await?;
    // Row 17b's one restart per outage is consumed only now, with both ops and their intents
    // durable: however its Start is later sent (this pass or settlement), and never by a pass
    // that failed before.
    let after_gateway = run.f.plan.actions.iter().any(
        |a| matches!(a, Action::Ledger { kind, .. } if *kind == "sandbox_restart_after_gateway"),
    );
    if after_gateway {
        run.deps()
            .status
            .note_restart_after_gateway(&sbx.sandbox_id);
    }
    stop_then_start(run, sbx, stop_op, start_op, None).await
}

/// Step 2a on of a Stop–Start whose ops and intents are durable: `next` (a conflict abandons
/// the Stop, and the Start when this pass issued it), the Stop, then the Start as above.
/// A `reused` earlier unsent Start goes out with its own id only inside its replay window.
pub(super) async fn stop_then_start(
    run: &mut Run<'_>,
    sbx: &SandboxRecord,
    stop_op: OpId,
    start_op: OpId,
    reused: Option<&fort_store::types::RuntimeOp>,
) -> Result<Step, ReconcileError> {
    let deps = run.deps();
    if let Err(e) = run.ensure_next(Some(stop_op)).await {
        if reused.is_none() && matches!(e, ReconcileError::Store(StoreError::Conflict)) {
            ops::finish(deps, start_op, OpOutcome::Abandoned).await?;
        }
        return Err(e);
    }
    let sref = Run::sandbox_ref(sbx);
    if let Step::Halt(out) = send_stop(run, sbx, stop_op, false).await? {
        return Ok(Step::Halt(out));
    }
    let stopped = deps
        .runtime
        .get_agent(&sref)
        .await
        .map_err(results::failed_call)?;
    // Its own Stopped, never a same-named replacement's.
    if stopped.is_none_or(|s| {
        s.phase != SandboxPhase::Stopped || s.sandbox.id.as_ref() != Some(&sbx.sandbox_id)
    }) {
        return Ok(Step::Halt(Outcome::Again));
    }
    // Seen Stopped, and no stop covers the agent (the guard below re-checks): the Stop's
    // effect is observed and it has no result kind of its own.
    classify::end(deps, stop_op, OpOutcome::Succeeded).await?;
    if let Some(out) = run.guard().await {
        return Ok(Step::Halt(out));
    }
    // Rechecked after every await above: past its window it stays open for settlement.
    if reused.is_some_and(|op| !super::enforcer::worker::unsent_replayable(run, op)) {
        return Ok(Step::Halt(Outcome::Again));
    }
    send_start(run, sbx, start_op, false).await
}

/// A Delete: journalled and sent. Completed or already absent: `end`, the index,
/// `end_sandbox`, `sandbox_deleted`, then the op `succeeded`, and the open Stop and Start ops
/// on the sandbox settled by that observation. Accepted: the mapping and the op stay until the
/// sandbox is seen gone (settlement), and the `next` step 2a wrote is kept.
async fn delete(
    run: &mut Run<'_>,
    intent: Option<&'static str>,
    cause: Option<&'static str>,
) -> Result<Step, ReconcileError> {
    let sbx = run.sandbox()?;
    let spec = OpSpec::sandbox(OpKind::DeleteSandbox, sbx, run.f.d.record.agent.project_id);
    let op = journal(run, &spec, sbx, intent, RuntimeWrite::Delete, cause).await?;
    send_delete(run, sbx, op, false).await
}
