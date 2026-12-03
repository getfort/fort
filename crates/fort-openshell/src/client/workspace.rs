//! A project's workspace (design/06 §3.12.1, §3.12.5): created with Fort's labels if missing,
//! refused when the name belongs to someone else. Workspace writes are not interceptable
//! (design/07 §3.4), so they register no intent.

use std::collections::HashMap;

use fort_core::runtime::{
    DeleteOutcome, OpId, ProjectRuntimeSpec, RejectReason, RuntimeError, WorkspaceRef,
};

use super::OpenShellRuntime;
use super::observe;
use super::retry::{Call, run};
use super::sandbox::{FORTD, MANAGED_BY, PROJECT};
use crate::pb::openshell::v1;

pub(super) fn rejected(code: &str, message: &str) -> RuntimeError {
    RuntimeError::Rejected {
        reason: RejectReason {
            code: code.to_owned(),
            message: message.to_owned(),
        },
    }
}

/// The project's workspace, created if missing.
pub(super) async fn ensure_project(
    rt: &OpenShellRuntime,
    p: &ProjectRuntimeSpec,
    op: OpId,
) -> Result<WorkspaceRef, RuntimeError> {
    let name = WorkspaceRef::new(p.name.as_str()).map_err(|_| {
        rejected(
            "INVALID_ARGUMENT",
            "project name is not a valid workspace name",
        )
    })?;
    if let Some(ws) = lookup(rt, &name, p).await? {
        return Ok(ws);
    }
    let req = v1::CreateWorkspaceRequest {
        name: name.to_string(),
        labels: HashMap::from([
            (MANAGED_BY.to_owned(), FORTD.to_owned()),
            (PROJECT.to_owned(), p.id.to_string()),
        ]),
        request_id: op.to_string(),
    };
    let call = Call::write(rt, "CreateWorkspace", op, name.to_string());
    let created = run(rt, &call, |mut c| {
        let r = req.clone();
        async move { c.create_workspace(r).await }
    })
    .await;
    match created {
        Ok(_) => Ok(name),
        // A race with another creator: look once more.
        Err(RuntimeError::AlreadyExists) => lookup(rt, &name, p)
            .await?
            .ok_or(RuntimeError::AlreadyExists),
        Err(e) => Err(e),
    }
}

/// `Some` when the workspace exists with our labels, `None` when absent; a workspace with other
/// labels is `Rejected(workspace_name_taken)`.
async fn lookup(
    rt: &OpenShellRuntime,
    name: &WorkspaceRef,
    p: &ProjectRuntimeSpec,
) -> Result<Option<WorkspaceRef>, RuntimeError> {
    let req = v1::GetWorkspaceRequest {
        name: name.to_string(),
    };
    let call = Call::read(rt, "GetWorkspace", name.to_string());
    let found = run(rt, &call, |mut c| {
        let r = req.clone();
        async move { c.get_workspace(r).await }
    })
    .await;
    let resp = match found {
        Ok(resp) => resp,
        Err(RuntimeError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    let labels = resp
        .workspace
        .and_then(|w| w.metadata)
        .map(|m| m.labels)
        .unwrap_or_default();
    let project = p.id.to_string();
    let ours = labels.get(MANAGED_BY).map(String::as_str) == Some(FORTD)
        && labels.get(PROJECT) == Some(&project);
    if ours {
        Ok(Some(name.clone()))
    } else {
        Err(rejected("FAILED_PRECONDITION", "workspace_name_taken"))
    }
}

/// Deletes the workspace; one that still holds resources is `Rejected` (L-B5).
pub(super) async fn delete_project(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    op: OpId,
) -> Result<DeleteOutcome, RuntimeError> {
    let req = v1::DeleteWorkspaceRequest {
        name: w.to_string(),
        allow_missing: true,
        request_id: op.to_string(),
    };
    let call = Call::write(rt, "DeleteWorkspace", op, w.to_string());
    let resp = run(rt, &call, |mut c| {
        let r = req.clone();
        async move { c.delete_workspace(r).await }
    })
    .await?;
    observe::deletion(resp.outcome)
}
