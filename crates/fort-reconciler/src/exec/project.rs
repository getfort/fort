//! Project and tool-server plans (design/06 §3.8): the workspace (`ensure_project`, then
//! `project_ready`; `delete_project`, then `project_deleted`), a removed project's providers
//! (`delete_provider`, then `ProviderRepo::delete`, which writes `provider_deleted` in its own
//! transaction; `NotFound` means already done), and tool servers through the `ToolHost`.
//! Project and provider writes are journalled like sandbox writes, with their intent on the
//! `system` stream.
//!
//! **Settlement** ([`settle`], before a project is planned): project and provider ops are only
//! ever replayed with their own id, never observed (the runtime has no read-only workspace
//! lookup, and `ensure_project` writes). A replay needs the stored digest, an op younger than
//! `op_resume_window` and a write still wanted (the project present for an ensure, removed for a
//! delete); otherwise the op is `abandoned` and the planner issues a fresh one. A delete
//! answered `Accepted` is held, and past `delete_wait_timeout` replaced by a fresh op,
//! replacement first (coordinator decision 3a on #184), so the old id is never sent again.

use fort_core::ledger::payload::{EntryBody, ProjectEvent, ProviderDeleted, RuntimeWrite};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
use fort_core::policy_ir::ProviderName;
use fort_core::provider::ProviderRecord;
use fort_core::runtime::{DeleteOutcome, OpId, ProjectRuntimeSpec};
use fort_core::toolhost::ToolServerId;
use fort_core::{OrgId, ProjectId};
use fort_store::StoreError;
use fort_store::types::{Desired, OpKind, OpOutcome, Project, ProviderQuery, RuntimeOp};
use fort_toolhost::{ToolHostError, ToolServerSpec};

use super::calls::Answer;
use super::classify::{self, Failed};
use super::ops::{self, OpSpec, PayloadDigest};
use super::{Exec, Outcome, ledger_events};
use crate::plan::{Action, Plan};
use crate::{QueueKey, ReconcileError, ReconcilerDeps};

/// Runs a project's or a tool server's plan; a write that is not done ends it.
pub(super) async fn run(
    x: &Exec<'_>,
    key: QueueKey,
    plan: &Plan,
) -> Result<Outcome, ReconcileError> {
    let deps = x.deps;
    for action in &plan.actions {
        let out = match (action, key) {
            (Action::EnsureProject(id), _) => ensure(x, *id).await?,
            (Action::DeleteProject(id), _) => delete(x, *id).await?,
            (Action::DeleteProvider(name), QueueKey::Project(id)) => provider(x, id, name).await?,
            (Action::RemoveToolServer(id), _) => {
                crate::beat::within(deps.toolhost.remove(id)).await?;
                Outcome::Done
            }
            (Action::EnsureToolServer(id), _) => {
                tool_server(deps, *id).await?;
                Outcome::Done
            }
            _ => return Err(ops::missing("an action outside a project plan")),
        };
        if out != Outcome::Done {
            return Ok(out);
        }
    }
    Ok(Outcome::Done)
}

/// Converges one tool server's container from the spec fort-api stored at apply: the executor
/// decodes `tool_servers.spec_json` and never builds a spec of its own, so both sides hash the
/// same value (owner decision on #156, issuecomment-6628356173). A row that is gone, a spec that
/// does not decode or one naming another server fails the step (fail closed).
async fn tool_server(deps: &ReconcilerDeps, id: ToolServerId) -> Result<(), ReconcileError> {
    let servers = deps.tool_servers.desired_all().await?;
    let row = servers
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| ops::missing("the tool server row is gone"))?;
    let spec: ToolServerSpec = serde_json::from_str(&row.spec_json)
        .map_err(|_| ops::missing("the stored tool server spec does not decode"))?;
    if spec.id != id {
        return Err(ops::missing(
            "the stored tool server spec names another server",
        ));
    }
    match crate::beat::within(deps.toolhost.ensure(&spec)).await {
        // A later apply changed or removed the row and queued its own step (design/10 §3).
        Ok(_) | Err(ToolHostError::NotWanted) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

async fn project(deps: &ReconcilerDeps, id: ProjectId) -> Result<Option<Project>, ReconcileError> {
    Ok(deps
        .projects
        .resolve(&OrgId::default(), &id.to_string())
        .await?)
}

/// Steps 1–2 of a project or provider write: the op and its `system` intent.
async fn journal(
    deps: &ReconcilerDeps,
    spec: &OpSpec,
    write: RuntimeWrite,
    cause: &str,
) -> Result<OpId, ReconcileError> {
    let op = ops::issue(deps, spec).await?;
    intent(deps, op, write, &spec.target, cause).await?;
    Ok(op)
}

async fn intent(
    deps: &ReconcilerDeps,
    op: OpId,
    write: RuntimeWrite,
    target: &str,
    cause: &str,
) -> Result<(), ReconcileError> {
    let body = ledger_events::write_requested(None, op, write, target, cause);
    ledger_events::intent(deps, StreamRef::System, body).await
}

fn project_spec(kind: OpKind, p: &Project, digest: [u8; 32]) -> OpSpec {
    OpSpec {
        kind,
        agent: None,
        project: Some(p.id),
        generation: None,
        target: p.workspace.as_str().to_owned(),
        digest,
    }
}

fn ensure_spec(p: &Project) -> OpSpec {
    let ws = p.workspace.as_str();
    let digest = PayloadDigest::new(OpKind::EnsureProject, ws, ws)
        .text(&p.id.to_string())
        .text(p.name.as_str())
        .finish();
    project_spec(OpKind::EnsureProject, p, digest)
}

fn delete_spec(p: &Project) -> OpSpec {
    let ws = p.workspace.as_str();
    let digest = PayloadDigest::new(OpKind::DeleteProject, ws, ws).finish();
    project_spec(OpKind::DeleteProject, p, digest)
}

fn provider_spec(p: &Project, name: &ProviderName) -> OpSpec {
    let digest = PayloadDigest::new(OpKind::DeleteProvider, p.workspace.as_str(), name.as_str())
        .text(name.as_str())
        .finish();
    OpSpec {
        target: name.as_str().to_owned(),
        ..project_spec(OpKind::DeleteProvider, p, digest)
    }
}

fn project_event(p: &Project) -> ProjectEvent {
    ProjectEvent {
        project_id: p.id,
        name: p.name.clone(),
        workspace: p.workspace.as_str().to_owned(),
    }
}

fn failed(op: OpId, kind: OpKind, target: &str, replay: bool) -> Failed<'_> {
    Failed {
        op,
        kind,
        target,
        replay,
    }
}

/// The workspace: journalled `ensure_project`, then sent.
pub(super) async fn ensure(x: &Exec<'_>, id: ProjectId) -> Result<Outcome, ReconcileError> {
    let Some(p) = project(x.deps, id).await? else {
        return Ok(Outcome::Done);
    };
    let op = journal(
        x.deps,
        &ensure_spec(&p),
        RuntimeWrite::EnsureProject,
        "project_present",
    )
    .await?;
    send_ensure(x, &p, op, false).await
}

/// The attempt and `ensure_project`, then the project `ready`, `project_ready`, and the op
/// `succeeded`.
async fn send_ensure(
    x: &Exec<'_>,
    p: &Project,
    op: OpId,
    replay: bool,
) -> Result<Outcome, ReconcileError> {
    let deps = x.deps;
    ops::attempt(deps, op).await?;
    let rs = ProjectRuntimeSpec {
        id: p.id,
        name: p.name.clone(),
    };
    let call = x.stops.ops.call(op, deps.clock.now());
    let r = crate::beat::within(deps.runtime.ensure_project(&rs, op)).await;
    call.answer(Answer::of(&r));
    if let Err(e) = r {
        let w = failed(op, OpKind::EnsureProject, p.workspace.as_str(), replay);
        return classify::failed_project(deps, &x.stops.ops, w, e).await;
    }
    let now = deps.clock.now();
    deps.projects
        .set_state(p.id, fort_core::runtime::ProjectState::Ready, "", now)
        .await?;
    let body = EntryBody::ProjectReady(project_event(p));
    ledger_events::observed(deps, StreamRef::System, body).await?;
    ops::finish(deps, op, OpOutcome::Succeeded).await?;
    Ok(Outcome::Done)
}

/// A removed project's workspace: journalled `delete_project`, then sent.
async fn delete(x: &Exec<'_>, id: ProjectId) -> Result<Outcome, ReconcileError> {
    let Some(p) = project(x.deps, id).await? else {
        return Ok(Outcome::Done);
    };
    let op = journal(
        x.deps,
        &delete_spec(&p),
        RuntimeWrite::DeleteProject,
        "project_removed",
    )
    .await?;
    send_delete(x, &p, op, false).await
}

/// The attempt and `delete_project`; once gone, the project `deleted`, `project_deleted`, and
/// the op `succeeded`. While the runtime still deletes (`Accepted`) the op stays open.
async fn send_delete(
    x: &Exec<'_>,
    p: &Project,
    op: OpId,
    replay: bool,
) -> Result<Outcome, ReconcileError> {
    let deps = x.deps;
    ops::attempt(deps, op).await?;
    let call = x.stops.ops.call(op, deps.clock.now());
    let answer = match crate::beat::within(deps.runtime.delete_project(&p.workspace, op)).await {
        Ok(a) => a,
        Err(e) => {
            call.answer(Answer::failed(&e));
            let w = failed(op, OpKind::DeleteProject, p.workspace.as_str(), replay);
            return classify::failed_project(deps, &x.stops.ops, w, e).await;
        }
    };
    if answer == DeleteOutcome::Accepted {
        call.answer(Answer::Accepted);
        return Ok(Outcome::Again);
    }
    call.answer(Answer::Ok);
    // The result before the soft delete, which hides the row from a resume (RTM-011).
    let body = EntryBody::ProjectDeleted(project_event(p));
    ledger_events::observed(deps, StreamRef::System, body).await?;
    let now = deps.clock.now();
    deps.projects
        .set_state(p.id, fort_core::runtime::ProjectState::Deleted, "", now)
        .await?;
    ops::finish(deps, op, OpOutcome::Succeeded).await?;
    Ok(Outcome::Done)
}

/// The provider row named `name` in project `id`.
async fn provider_row(
    deps: &ReconcilerDeps,
    id: ProjectId,
    name: &str,
) -> Result<Option<ProviderRecord>, ReconcileError> {
    let q = ProviderQuery {
        org: OrgId::default(),
        project: Some(id),
        status: None,
    };
    let rows = deps.providers.list(q).await?;
    Ok(rows.into_iter().find(|r| r.name.as_str() == name))
}

/// A removed project's provider: journalled `delete_provider`, then sent.
async fn provider(
    x: &Exec<'_>,
    id: ProjectId,
    name: &ProviderName,
) -> Result<Outcome, ReconcileError> {
    let Some(p) = project(x.deps, id).await? else {
        return Ok(Outcome::Done);
    };
    let Some(row) = provider_row(x.deps, id, name.as_str()).await? else {
        return Ok(Outcome::Done);
    };
    let spec = provider_spec(&p, name);
    let op = journal(
        x.deps,
        &spec,
        RuntimeWrite::DeleteProvider,
        "project_removed",
    )
    .await?;
    send_provider(x, &p, &row, op, false).await
}

/// The attempt and `delete_provider`, then the provider row deleted with its
/// `provider_deleted` entry (`NotFound` = already done), then the op `succeeded`.
async fn send_provider(
    x: &Exec<'_>,
    p: &Project,
    row: &ProviderRecord,
    op: OpId,
    replay: bool,
) -> Result<Outcome, ReconcileError> {
    let deps = x.deps;
    ops::attempt(deps, op).await?;
    let call = x.stops.ops.call(op, deps.clock.now());
    let r = deps
        .runtime
        .delete_provider(&p.workspace, &row.name, op)
        .await;
    call.answer(Answer::of(&r));
    if let Err(e) = r {
        let w = failed(op, OpKind::DeleteProvider, row.name.as_str(), replay);
        return classify::failed_project(deps, &x.stops.ops, w, e).await;
    }
    let body = EntryBody::ProviderDeleted(ProviderDeleted {
        provider_id: row.id,
        name: row.name.clone(),
    });
    let draft = LedgerDraft::new(
        StreamRef::System.id(),
        deps.clock.now(),
        Actor::System {},
        None,
        body,
    )?;
    match deps.providers.delete(&row.id, draft).await {
        Ok(()) | Err(StoreError::NotFound) => {}
        Err(e) => return Err(e.into()),
    }
    ops::finish(deps, op, OpOutcome::Succeeded).await?;
    Ok(Outcome::Done)
}

/// Settles project `id`'s open ops; `true` while one is still open (the pass then plans
/// nothing).
pub(crate) async fn settle(x: &Exec<'_>, id: ProjectId) -> Result<bool, ReconcileError> {
    let deps = x.deps;
    let mine = |op: &RuntimeOp| {
        op.project_id == Some(id)
            && op.agent_id.is_none()
            && matches!(
                op.kind,
                OpKind::EnsureProject | OpKind::DeleteProject | OpKind::DeleteProvider
            )
    };
    let open: Vec<RuntimeOp> = deps
        .ops
        .open_ops()
        .await?
        .into_iter()
        .filter(mine)
        .collect();
    for op in &open {
        let Some(p) = project(deps, id).await? else {
            // Soft-deleted: only a delete whose result is durable does that.
            let done = op.kind == OpKind::DeleteProject;
            let outcome = if done {
                OpOutcome::Succeeded
            } else {
                OpOutcome::Abandoned
            };
            classify::end(deps, op.id, outcome).await?;
            continue;
        };
        settle_op(x, &p, op).await?;
    }
    let left = deps.ops.open_ops().await?;
    Ok(left.iter().any(mine))
}

/// One open project or provider op: replayed, replaced (a held delete) or abandoned.
async fn settle_op(x: &Exec<'_>, p: &Project, op: &RuntimeOp) -> Result<(), ReconcileError> {
    let deps = x.deps;
    let calls = &x.stops.ops;
    let removed = p.desired == Desired::Absent || p.deleted_at.is_some();
    let row = match op.kind {
        OpKind::DeleteProvider => provider_row(deps, p.id, &op.target).await?,
        _ => None,
    };
    let (spec, write, wanted) = match op.kind {
        OpKind::EnsureProject => (ensure_spec(p), RuntimeWrite::EnsureProject, !removed),
        OpKind::DeleteProject => (delete_spec(p), RuntimeWrite::DeleteProject, removed),
        _ => match (&row, ProviderName::new(&op.target)) {
            (Some(_), Ok(name)) => (
                provider_spec(p, &name),
                RuntimeWrite::DeleteProvider,
                removed,
            ),
            // The provider row is gone: its delete is done.
            _ => return classify::end(deps, op.id, OpOutcome::Succeeded).await,
        },
    };
    let now = deps.clock.now();
    let since = |t: fort_core::TimestampMs| now.duration_since(t).unwrap_or_default();
    let young = since(op.created_at) < deps.config.op_resume_window.get();
    let refused = calls.seen_unreplayable(op.id).is_some();
    if spec.digest != op.payload_digest || !young || refused || !wanted {
        return classify::end(deps, op.id, OpOutcome::Abandoned).await;
    }
    if op.kind == OpKind::DeleteProject && op.attempts > 0 {
        let last = calls.last_call(op.id).unwrap_or(op.created_at);
        if since(last) >= deps.config.delete_wait_timeout.get() {
            // Replacement first: the fresh op's intent is durable before the old op ends, and
            // the old id is never sent again.
            let fresh = journal(deps, &spec, write, "delete_retry").await?;
            classify::end(deps, op.id, OpOutcome::Abandoned).await?;
            send_delete(x, p, fresh, false).await?;
            return Ok(());
        }
        if calls.answer(op.id) == Some(Answer::Accepted) {
            return Ok(());
        }
    }
    intent(deps, op.id, write, &op.target, "resume").await?;
    let replay = op.attempts > 0;
    match (op.kind, &row) {
        (OpKind::EnsureProject, _) => send_ensure(x, p, op.id, replay).await?,
        (OpKind::DeleteProject, _) => send_delete(x, p, op.id, replay).await?,
        (_, Some(row)) => send_provider(x, p, row, op.id, replay).await?,
        (_, None) => Outcome::Done,
    };
    Ok(())
}
