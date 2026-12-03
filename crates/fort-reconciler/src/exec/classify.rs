//! Failed runtime calls (impl-plan "Failed runtime calls", the `classify` table): what a
//! write's error means for its op, its result entry and the agent's status.
//!
//! | Error | Op | Then |
//! |---|---|---|
//! | `Unavailable`, `NotGoverned`, `Protocol` | stays `issued` (a delete too) | key retried with backoff, settled next pass |
//! | `Rejected` on a create or an update | `Failed(code)` | `deploy_failed`/`policy_update_failed`, then `failed` (last-known-good kept) |
//! | `Rejected` `FAILED_PRECONDITION` on a replay | — | a reused-id refusal: a sandbox op is observed, a project or provider op abandoned |
//! | `Timeout` (OpenShell's `REQUEST_OUTCOME_UNCERTAIN`, SPA-620) | stays `issued`, never replayed | the outcome is unknown: a sandbox op is observed (an absent create is given up after 60 s and redeployed under a new op), a project or provider op abandoned |
//! | `Denied` on a create | `Failed("denied")` | `runtime_write_denied`, then `pending/runtime_write_denied` |
//! | `Denied` on an update, start, delete, project or provider op | stays `issued` | `runtime_write_denied` once per op; no status change |
//! | `NotFound` on a start | `abandoned` | row 18 handles the lost sandbox |
//! | `NotFound` on a stop or delete | `succeeded` | a delete's result is `sandbox_deleted {already_absent}` |
//! | `AlreadyExists` on a create | settled by name | — |
//! | `Conflict` on an update | `Failed("conflict")` | replanned at once (`next_attempt_at = now`) |
//!
//! Anything else (for example `Rejected` on a stop) is not in the table and fails closed as a
//! retry: the op stays `issued` and settlement resolves it. The reconciler never matches the
//! runtime's message text (ARC-001); a denial is logged by its class only.

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{EntryBody, RuntimeWrite, RuntimeWriteDenied};
use fort_core::runtime::{OpId, RejectReason, RuntimeError};
use fort_store::StoreError;
use fort_store::types::{AgentStatus, DeploymentRead, OpKind, OpOutcome, SandboxRecord};

use super::{Exec, Outcome, Run, Step, agent, ledger_events, ops, settle_create, settle_observe};
use crate::backoff::{JitterSource, SystemJitter};
use crate::model::{DesiredAgent, ObservedAgent};
use crate::plan::{AgentPlan, Next, PlanConfig, failure};
use crate::{ReconcileError, ReconcilerDeps};

/// The gRPC code of a precondition refusal, which a replay of a reused id also gets (L-G3).
pub(crate) const FAILED_PRECONDITION: &str = "FAILED_PRECONDITION";

/// What one failed write means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// The op stays `issued`; the pass fails and the key is retried with backoff.
    Retry,
    /// The op ends `Failed` with this code.
    Fail(String),
    /// The op stays `issued`; `runtime_write_denied` once.
    Denied,
    /// The sandbox is gone: the op `succeeded`.
    Gone,
    /// The op is `abandoned`.
    Abandon,
    /// The create is settled by name.
    ByName,
    /// The update is replanned at the current resource version.
    Conflict,
    /// A replay refused as a reused id: observe (sandbox ops) or abandon (project ops).
    Mismatch,
    /// An unknown outcome (`Timeout`): the id can never succeed again, so it is observed (sandbox
    /// ops) or abandoned (project ops), never replayed (SPA-620).
    Uncertain,
}

/// The class of `e` on a write of `kind`; `replay` when the op had an attempt before.
pub(crate) fn classify(kind: OpKind, e: &RuntimeError, replay: bool) -> Class {
    use OpKind as K;
    use RuntimeError as E;
    match (kind, e) {
        (_, E::Timeout) => Class::Uncertain,
        (_, E::Rejected { reason }) if replay && reason.code == FAILED_PRECONDITION => {
            Class::Mismatch
        }
        (K::CreateSandbox | K::UpdatePolicy, E::Rejected { reason }) => {
            Class::Fail(reject_code(reason))
        }
        (K::CreateSandbox, E::Denied { .. }) => Class::Fail("denied".to_owned()),
        (
            K::UpdatePolicy
            | K::StartSandbox
            | K::DeleteSandbox
            | K::EnsureProject
            | K::DeleteProject
            | K::DeleteProvider,
            E::Denied { .. },
        ) => Class::Denied,
        (K::StartSandbox, E::NotFound) => Class::Abandon,
        (K::StopSandbox | K::DeleteSandbox, E::NotFound) => Class::Gone,
        (K::CreateSandbox, E::AlreadyExists) => Class::ByName,
        (K::UpdatePolicy, E::Conflict) => Class::Conflict,
        _ => Class::Retry,
    }
}

/// The op outcome's code for a rejection: the gRPC code name, lowercase (never its message).
fn reject_code(r: &RejectReason) -> String {
    r.code.to_ascii_lowercase()
}

/// The OpenShell method of a write, as `fort-openshell` names it.
pub(crate) fn rpc(kind: OpKind) -> &'static str {
    match kind {
        OpKind::EnsureProject => "CreateWorkspace",
        OpKind::DeleteProject => "DeleteWorkspace",
        OpKind::CreateSandbox => "CreateSandbox",
        OpKind::UpdatePolicy => "UpdateConfig",
        OpKind::StopSandbox => "StopSandbox",
        OpKind::StartSandbox => "StartSandbox",
        OpKind::DeleteSandbox => "DeleteSandbox",
        OpKind::RegisterProvider => "CreateProvider",
        OpKind::RotateProvider => "RotateProviderCredential",
        OpKind::DeleteProvider => "DeleteProvider",
    }
}

/// The gRPC code of a denial, from its class as the adapter maps it: `unauthenticated` is
/// `UNAUTHENTICATED`, every other reason `PERMISSION_DENIED`.
pub(crate) fn grpc_code(e: &RuntimeError) -> &'static str {
    match e {
        RuntimeError::Denied { reason } if reason == "unauthenticated" => "UNAUTHENTICATED",
        _ => "PERMISSION_DENIED",
    }
}

/// One write that failed.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Failed<'s> {
    /// Its op.
    pub op: OpId,
    /// Its kind.
    pub kind: OpKind,
    /// Its target (sandbox, workspace or provider name).
    pub target: &'s str,
    /// The op had an attempt before this call (a replay).
    pub replay: bool,
}

/// `runtime_write_denied {op_id, rpc, target, grpc_code}` on `system`, once per op in this
/// process (a restart repeats it, with the same `op_id`).
pub(crate) async fn denied_entry(
    deps: &ReconcilerDeps,
    calls: &super::calls::OpCalls,
    w: Failed<'_>,
    e: &RuntimeError,
) -> Result<(), ReconcileError> {
    if !calls.denial_unreported(w.op) {
        return Ok(());
    }
    tracing::warn!(op = %w.op, rpc = rpc(w.kind), "the runtime denied one of Fort's writes");
    let body = EntryBody::RuntimeWriteDenied(RuntimeWriteDenied {
        op_id: w.op.to_string(),
        rpc: rpc(w.kind).to_owned(),
        target: w.target.to_owned(),
        grpc_code: grpc_code(e).to_owned(),
    });
    ledger_events::observed(deps, StreamRef::System, body).await?;
    calls.denial_reported(w.op);
    Ok(())
}

/// A failed agent write, by its class. `sbx` is the sandbox an update or a delete targets.
pub(crate) async fn failed(
    run: &Run<'_>,
    w: Failed<'_>,
    sbx: Option<&SandboxRecord>,
    e: RuntimeError,
) -> Result<Step, ReconcileError> {
    let deps = run.deps();
    let calls = &run.x.stops.ops;
    let sandbox = || sbx.ok_or(ReconcileError::Store(StoreError::NotFound));
    match classify(w.kind, &e, w.replay) {
        Class::Fail(code) if w.kind == OpKind::CreateSandbox => {
            create_failed(run, w, &e, code).await
        }
        Class::Fail(code) => update_ended(run, w, sandbox()?, code).await,
        Class::Conflict => update_ended(run, w, sandbox()?, "conflict".to_owned()).await,
        Class::Denied => {
            denied_entry(deps, calls, w, &e).await?;
            Ok(Step::Halt(Outcome::Again))
        }
        Class::Gone => gone(run, w, sbx).await,
        Class::Abandon => {
            end(deps, w.op, OpOutcome::Abandoned).await?;
            Ok(Step::Halt(Outcome::Again))
        }
        Class::ByName if settle_create::found(run, w.op).await? => Ok(Step::Halt(Outcome::Again)),
        Class::Retry | Class::ByName => Err(ReconcileError::Runtime(e)),
        Class::Mismatch => {
            // Observed from now on, never replayed again.
            calls.unreplayable(w.op, deps.clock.now());
            Ok(Step::Halt(Outcome::Again))
        }
        Class::Uncertain => {
            // The same id could only come back uncertain: observed from now on, never replayed;
            // a later attempt is a new op (SPA-620).
            calls.uncertain(w.op, deps.clock.now());
            Ok(Step::Halt(Outcome::Again))
        }
    }
}

/// An update that ended: rejected (`policy_update_failed {code}`, then `failed`, keeping the
/// last-known-good sandbox, no commit) or in conflict (`policy_update_failed {conflict}`,
/// replanned at once at the current resource version).
async fn update_ended(
    run: &Run<'_>,
    w: Failed<'_>,
    sbx: &SandboxRecord,
    code: String,
) -> Result<Step, ReconcileError> {
    update_failed_entry(run, sbx, w.op, &code).await?;
    let conflict = code == "conflict";
    let out = if conflict {
        let now = run.deps().clock.now();
        to_status(run, w.op, AgentStatus::Updating, "", |n| {
            n.next_attempt_at = Some(now);
        })
        .await?;
        Outcome::Again
    } else {
        to_status(
            run,
            w.op,
            AgentStatus::Failed,
            "policy_update_failed",
            |_| {},
        )
        .await?;
        Outcome::Done
    };
    end(run.deps(), w.op, OpOutcome::Failed(code)).await?;
    Ok(Step::Halt(out))
}

/// The sandbox a Stop or Delete targets is gone: the op `succeeded`; a delete's result is
/// `sandbox_deleted {already_absent}`.
async fn gone(
    run: &Run<'_>,
    w: Failed<'_>,
    sbx: Option<&SandboxRecord>,
) -> Result<Step, ReconcileError> {
    match sbx {
        Some(sbx) if w.kind == OpKind::DeleteSandbox => {
            let outcome = fort_core::ledger::payload::SandboxDeleteOutcome::AlreadyAbsent;
            settle_observe::sandbox_gone(run, sbx, w.op, outcome).await?;
        }
        _ => end(run.deps(), w.op, OpOutcome::Succeeded).await?,
    }
    Ok(Step::Continue)
}

/// A create that ended: rejected (`deploy_failed {code}`, then `failed`, row 7) or denied
/// (`runtime_write_denied`, then `pending/runtime_write_denied`, retried each resync).
async fn create_failed(
    run: &Run<'_>,
    w: Failed<'_>,
    e: &RuntimeError,
    code: String,
) -> Result<Step, ReconcileError> {
    let deps = run.deps();
    let (status, reason) = if matches!(e, RuntimeError::Denied { .. }) {
        denied_entry(deps, &run.x.stops.ops, w, e).await?;
        (AgentStatus::Pending, "runtime_write_denied")
    } else {
        let body = ledger_events::deploy_failed(run.f.common, w.op, &code);
        ledger_events::observed(deps, run.stream(), body).await?;
        (AgentStatus::Failed, "deploy_failed")
    };
    to_status(run, w.op, status, reason, |n| n.next_attempt_at = None).await?;
    end(deps, w.op, OpOutcome::Failed(code)).await?;
    Ok(Step::Halt(Outcome::Done))
}

/// A failed project or provider write: denials are reported and kept open, a reused-id
/// refusal or an uncertain answer abandons the op (the planner issues a fresh one), everything
/// else is retried.
pub(crate) async fn failed_project(
    deps: &ReconcilerDeps,
    calls: &super::calls::OpCalls,
    w: Failed<'_>,
    e: RuntimeError,
) -> Result<Outcome, ReconcileError> {
    match classify(w.kind, &e, w.replay) {
        Class::Denied => {
            denied_entry(deps, calls, w, &e).await?;
            Ok(Outcome::Again)
        }
        Class::Mismatch | Class::Uncertain => {
            end(deps, w.op, OpOutcome::Abandoned).await?;
            Ok(Outcome::Again)
        }
        _ => Err(ReconcileError::Runtime(e)),
    }
}

/// A refusal a crash cut short before the op's finish: its result entry and the agent's status
/// are written, so the op ends with that outcome, no second entry and no
/// `create_lost`/`update_lost`. `true` once ended. The status is written only while the row
/// holds the op's deployment (`read_deployment`), so the op's generation is the check: never
/// the replay digest, which a later resource version (a Stop) or apply changes.
pub(crate) async fn refusal_kept(
    run: &Run<'_>,
    op: &fort_store::types::RuntimeOp,
) -> Result<bool, ReconcileError> {
    let r = &run.f.d.record;
    let code = match (op.kind, r.status, r.status_reason.as_str()) {
        (OpKind::CreateSandbox, AgentStatus::Pending, "runtime_write_denied") => "denied",
        (OpKind::CreateSandbox, AgentStatus::Failed, "deploy_failed") => "deploy_failed",
        (OpKind::UpdatePolicy, AgentStatus::Failed, "policy_update_failed") => {
            "policy_update_failed"
        }
        _ => return Ok(false),
    };
    if r.generation != op.generation {
        return Ok(false);
    }
    end(run.deps(), op.id, OpOutcome::Failed(code.to_owned())).await?;
    Ok(true)
}

/// `policy_update_failed {op_id, attempt, code}` for `op` on `sbx`.
async fn update_failed_entry(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    op: OpId,
    code: &str,
) -> Result<(), ReconcileError> {
    let deps = run.deps();
    let attempts = deps.ops.get(op).await?.map_or(0, |o| o.attempts);
    let id = sbx.sandbox_id.clone();
    let body = ledger_events::policy_update_failed(run.f.common, op, id, attempts, code);
    ledger_events::observed(deps, run.stream(), body).await
}

/// Ends `op` with `outcome`; one that already ended counts as done.
pub(crate) async fn end(
    deps: &ReconcilerDeps,
    op: OpId,
    outcome: OpOutcome,
) -> Result<(), ReconcileError> {
    if let Some(row) = deps.ops.get(op).await?
        && row.kind == OpKind::StopSandbox
    {
        let actor = deps.control.enforcer().ok_or(StoreError::NotImplemented)?;
        super::enforcer::journal::recover(&actor, op);
        // Generic completion can neither invent a basis nor overwrite the owner's
        // retained answer. Terminal owner state is acknowledged verbatim.
        return if row.state == fort_store::types::OpState::Issued {
            Err(StoreError::Conflict.into())
        } else {
            Ok(())
        };
    }
    match ops::finish(deps, op, outcome).await {
        Ok(()) | Err(ReconcileError::Store(StoreError::Conflict)) => Ok(()),
        Err(e) => Err(e),
    }
}

/// The transition a failed write's row makes: `status` with `reason`, the rest of the row as it
/// is now, then `edit`; compare-and-swap on the row read fresh, and only while it is still at
/// `op`'s generation (a row that moved on keeps its own status).
pub(crate) async fn to_status(
    run: &Run<'_>,
    op: OpId,
    status: AgentStatus,
    reason: &'static str,
    edit: impl FnOnce(&mut Next),
) -> Result<(), ReconcileError> {
    let deps = run.deps();
    let Some(read) = deps.agents.get(run.agent()).await? else {
        return Ok(());
    };
    let generation = deps.ops.get(op).await?.and_then(|o| o.generation);
    if generation.is_some() && read.generation != generation {
        return Ok(());
    }
    let reason = if reason.is_empty() {
        kept(&read.status_reason)
    } else {
        reason
    };
    let mut n = Next {
        status,
        reason,
        failure_count: read.failure_count,
        failure_window_start: read.failure_window_start,
        next_attempt_at: read.next_attempt_at,
        restart_consumed: false,
        last_restart_count: read.last_restart_count,
        stable_restart_count: read.stable_restart_count,
        stable_since: read.stable_since,
    };
    edit(&mut n);
    // Only while the row still holds the op's deployment, checked by the store in the write
    // itself: a newer apply (which keeps an `updating` row's status and generation) keeps its
    // own status, and the op's result entry stands.
    let was = DeploymentRead::of(&run.f.d.record);
    let mut t = agent::transition_from(&read, &n, status, deps.clock.now());
    t.read_deployment = Some(was);
    match deps.agents.transition(t).await {
        Ok(_) => Ok(()),
        Err(StoreError::Conflict) => {
            let now = deps.agents.get(run.agent()).await?;
            match now {
                Some(r) if DeploymentRead::of(&r) != was => Ok(()),
                _ => Err(ReconcileError::Store(StoreError::Conflict)),
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// The reasons an update's transition keeps (the planner's own; any other is cleared).
fn kept(reason: &str) -> &'static str {
    [
        "policy_update",
        "policy_update_retry_1",
        "policy_update_retry_2",
    ]
    .into_iter()
    .find(|r| *r == reason)
    .unwrap_or("policy_update")
}

/// The reason of a sandbox the gate registry ended at bind time.
pub(crate) const BIND_FAILED: &str = "bind_failed";

/// A bind error that ends the sandbox (`GateError::Internal`), handled like row 18:
/// `sandbox_lost` and one failure. Below `recreate_limit`, `pending/bind_failed` (the next pass
/// cleans up, then recreates after the backoff); at it, the clean-up is journalled durable
/// before `crashed/bind_failed`, which suppresses re-binding, and only then sent.
pub(crate) async fn bind_lost(
    ex: &Exec<'_>,
    d: &DesiredAgent,
    o: &ObservedAgent,
    sbx: &SandboxRecord,
) -> Result<Outcome, ReconcileError> {
    let deps = ex.deps;
    let cfg = PlanConfig::from_config(&deps.config, SystemJitter.unit());
    let fail = failure::record(&d.record, deps.clock.now(), &cfg);
    let plan = AgentPlan {
        next: Some(bind_failed_next(&d.record, fail)),
        actions: Vec::new(),
    };
    let mut run = Run::new(ex, d, o, &plan);
    tracing::warn!(agent = %run.agent(), "the gate registry ended a sandbox at bind time");
    let body = ledger_events::plain("sandbox_lost", &run.f)?;
    ledger_events::observed(deps, run.stream(), body).await?;
    let cleanup = if fail.crashed {
        Some(journal_cleanup(&run, sbx).await?)
    } else {
        None
    };
    if let Some(n) = plan.next.as_ref() {
        run.transition(n, n.status).await?;
    }
    match cleanup {
        Some(ops) => send_cleanup(&run, sbx, ops).await,
        None => Ok(Outcome::Again),
    }
}

/// `crashed` (at the limit) or `pending` with the failure counted, reason `bind_failed`.
fn bind_failed_next(r: &fort_store::types::AgentRecord, fail: failure::Failure) -> Next {
    Next {
        status: if fail.crashed {
            AgentStatus::Crashed
        } else {
            AgentStatus::Pending
        },
        reason: BIND_FAILED,
        failure_count: fail.count,
        failure_window_start: fail.window_start,
        next_attempt_at: fail.retry_at,
        restart_consumed: false,
        last_restart_count: r.last_restart_count,
        stable_restart_count: None,
        stable_since: None,
    }
}

/// A `crashed/bind_failed` agent whose live sandbox has no open Stop or Delete op: its clean-up
/// is journalled and sent again (a crash or a store failure cut it short).
pub(crate) async fn bind_cleanup(
    ex: &Exec<'_>,
    d: &DesiredAgent,
    o: &ObservedAgent,
    sbx: &SandboxRecord,
) -> Result<Option<Outcome>, ReconcileError> {
    let open = ex.deps.ops.open_ops().await?;
    let standing = open.iter().any(|op| {
        matches!(op.kind, OpKind::StopSandbox | OpKind::DeleteSandbox)
            && op.agent_id == Some(sbx.agent_id)
            && op.target == sbx.name.as_str()
    });
    if standing {
        return Ok(None);
    }
    let plan = AgentPlan::default();
    let run = Run::new(ex, d, o, &plan);
    let ops = journal_cleanup(&run, sbx).await?;
    send_cleanup(&run, sbx, ops).await.map(Some)
}

/// The Stop and Delete ops of `sbx`, each with its intent awaited durable.
async fn journal_cleanup(
    run: &Run<'_>,
    sbx: &SandboxRecord,
) -> Result<(OpId, OpId), ReconcileError> {
    let project = run.f.d.record.agent.project_id;
    let mut ids = [None, None];
    let kinds = [
        (OpKind::StopSandbox, RuntimeWrite::Stop),
        (OpKind::DeleteSandbox, RuntimeWrite::Delete),
    ];
    for (slot, (kind, write)) in ids.iter_mut().zip(kinds) {
        let op = if kind == OpKind::StopSandbox {
            super::enforcer::worker::issue(
                run,
                sbx,
                fort_store::types::WorkerStopPurpose::BindCleanup,
                None,
            )
            .await?
        } else {
            ops::issue(run.deps(), &ops::OpSpec::sandbox(kind, sbx, project)).await?
        };
        run.write_requested(op, write, sbx.name.as_str(), BIND_FAILED)
            .await?;
        *slot = Some(op);
    }
    match ids {
        [Some(stop), Some(delete)] => Ok((stop, delete)),
        _ => Err(ops::missing("a clean-up op")),
    }
}

/// The clean-up's Stop call, then its Delete call.
async fn send_cleanup(
    run: &Run<'_>,
    sbx: &SandboxRecord,
    (stop, delete): (OpId, OpId),
) -> Result<Outcome, ReconcileError> {
    if let Step::Halt(out) = settle_observe::send_stop(run, sbx, stop, false).await? {
        return Ok(out);
    }
    match settle_observe::send_delete(run, sbx, delete, false).await? {
        Step::Halt(out) => Ok(out),
        Step::Continue => Ok(Outcome::Again),
    }
}
