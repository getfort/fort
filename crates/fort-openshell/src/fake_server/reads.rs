//! Handler bodies the service delegates to, run under the world's lock.

use std::collections::BTreeMap;

use tonic::Status;

use super::service::scope;
use super::state::{World, check_name};
use super::watch::{WatchStream, terminal};
use super::{Events, selectors};
use crate::pb::openshell::datamodel::v1 as dm;
use crate::pb::openshell::sandbox::v1 as sb;
use crate::pb::openshell::v1;
use dm::workspace_selector::Selection;

fn workspace_pb(name: &str, labels: &std::collections::HashMap<String, String>) -> dm::Workspace {
    dm::Workspace {
        metadata: Some(dm::ObjectMeta {
            id: format!("ws-{name}"),
            name: name.to_owned(),
            labels: labels.clone(),
            ..Default::default()
        }),
        status: Some(dm::WorkspaceStatus {
            phase: dm::WorkspacePhase::Active.into(),
        }),
    }
}

pub(crate) fn create_workspace(
    world: &mut World,
    r: &v1::CreateWorkspaceRequest,
) -> Result<v1::CreateWorkspaceResponse, Status> {
    check_name(&r.name)?;
    if world.workspaces.contains_key(&r.name) {
        return Err(Status::already_exists(format!(
            "workspace '{}' already exists",
            r.name
        )));
    }
    world.workspaces.insert(r.name.clone(), r.labels.clone());
    Ok(v1::CreateWorkspaceResponse {
        workspace: Some(workspace_pb(&r.name, &r.labels)),
    })
}

pub(crate) fn get_workspace(world: &World, name: &str) -> Result<v1::GetWorkspaceResponse, Status> {
    let labels = world
        .workspaces
        .get(name)
        .ok_or_else(|| Status::not_found(format!("workspace '{name}' not found")))?;
    Ok(v1::GetWorkspaceResponse {
        workspace: Some(workspace_pb(name, labels)),
    })
}

/// One workspace or `all_workspaces` (L-B3), label selector, offset page tokens.
pub(crate) fn list_sandboxes(
    world: &World,
    r: &v1::ListSandboxesRequest,
) -> Result<v1::ListSandboxesResponse, Status> {
    let only = match r
        .workspace_scope
        .as_ref()
        .and_then(|s| s.selection.as_ref())
    {
        Some(Selection::AllWorkspaces(_)) => None,
        _ => Some(scope(r.workspace_scope.as_ref())?),
    };
    let terms = selectors::parse(&r.label_selector)?;
    let start: usize = if r.page_token.is_empty() {
        0
    } else {
        r.page_token
            .parse()
            .map_err(|_| Status::invalid_argument("bad page_token"))?
    };
    // Zero uses 100, negatives are refused, more than 1000 is capped (the vendored proto).
    let size = match usize::try_from(r.page_size) {
        Err(_) => return Err(Status::invalid_argument("page_size must not be negative")),
        Ok(0) => 100,
        Ok(n) => n.min(1000),
    };
    let all: Vec<v1::Sandbox> = world
        .sandboxes
        .iter()
        .filter(|((w, _), _)| only.as_ref().is_none_or(|o| o == w))
        .filter(|(_, s)| {
            let labels: BTreeMap<_, _> = s
                .labels
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            selectors::matches(&labels, &terms)
        })
        .map(|((w, n), s)| s.to_pb(w, n))
        .collect();
    let end = start.saturating_add(size).min(all.len());
    let page = all.get(start..end).map(<[_]>::to_vec).unwrap_or_default();
    let next_page_token = if end < all.len() {
        end.to_string()
    } else {
        String::new()
    };
    Ok(v1::ListSandboxesResponse {
        sandboxes: page,
        next_page_token,
    })
}

/// Deleted at once; the name is reusable right away (L-G5).
pub(crate) fn delete_sandbox(
    world: &mut World,
    ws: &str,
    r: &v1::DeleteSandboxRequest,
) -> Result<v1::DeleteSandboxResponse, Status> {
    match world.sandboxes.remove(&(ws.to_owned(), r.name.clone())) {
        Some(mut sbx) => {
            sbx.phase = v1::SandboxPhase::Deleting;
            sbx.touched(ws, &r.name);
            sbx.hub.close();
            Ok(v1::DeleteSandboxResponse {
                outcome: v1::DeletionOutcome::Accepted.into(),
                sandbox_id: sbx.id,
            })
        }
        None if r.allow_missing => Ok(v1::DeleteSandboxResponse {
            outcome: v1::DeletionOutcome::AlreadyAbsent.into(),
            sandbox_id: String::new(),
        }),
        None => Err(Status::not_found(format!("sandbox '{}' not found", r.name))),
    }
}

/// `version` 0 is the latest revision.
pub(crate) fn policy_status(
    world: &mut World,
    r: &v1::GetSandboxPolicyStatusRequest,
) -> Result<v1::GetSandboxPolicyStatusResponse, Status> {
    if r.global {
        if world.global_policy_headless {
            return Ok(v1::GetSandboxPolicyStatusResponse::default());
        }
        let revision = world
            .global_policy
            .clone()
            .ok_or_else(|| Status::not_found("no global policy"))?;
        // The real gateway never sets `active_version` for a global query (0 unless a test says).
        return Ok(v1::GetSandboxPolicyStatusResponse {
            active_version: world.global_active_version,
            revision: Some(revision),
        });
    }
    let ws = scope(r.workspace_scope.as_ref())?;
    let sbx = world.sandbox(&ws, &r.sandbox)?;
    let revision = if r.version == 0 {
        sbx.revisions.last()
    } else {
        sbx.revisions.iter().find(|v| v.version == r.version)
    };
    let revision = revision
        .cloned()
        .ok_or_else(|| Status::not_found("no such policy revision"))?;
    Ok(v1::GetSandboxPolicyStatusResponse {
        revision: Some(revision),
        active_version: sbx.current_policy_version,
    })
}

pub(crate) fn sandbox_config(
    world: &mut World,
    r: &sb::GetSandboxConfigRequest,
) -> Result<sb::GetSandboxConfigResponse, Status> {
    let ws = scope(r.workspace_scope.as_ref())?;
    let sbx = world.sandbox(&ws, &r.name)?;
    let latest = sbx.revisions.last().cloned().unwrap_or_default();
    Ok(sb::GetSandboxConfigResponse {
        policy: latest.policy,
        version: latest.version,
        policy_hash: latest.policy_hash,
        config_revision: sbx.resource_version,
        policy_source: sb::PolicySource::Sandbox.into(),
        ..Default::default()
    })
}

/// Newest first.
pub(crate) fn list_policies(
    world: &mut World,
    r: &v1::ListSandboxPoliciesRequest,
) -> Result<v1::ListSandboxPoliciesResponse, Status> {
    let ws = scope(r.workspace_scope.as_ref())?;
    let sbx = world.sandbox(&ws, &r.sandbox)?;
    let size = usize::try_from(r.page_size)
        .ok()
        .filter(|n| *n > 0)
        .unwrap_or(100);
    Ok(v1::ListSandboxPoliciesResponse {
        revisions: sbx.revisions.iter().rev().take(size).cloned().collect(),
        next_page_token: String::new(),
    })
}

/// The current snapshot, the buffered events after the cursor, then live events.
pub(crate) fn watch(world: &mut World, r: &v1::WatchSandboxRequest) -> Result<Events, Status> {
    let ws = scope(r.workspace_scope.as_ref())?;
    let sbx = world.sandbox(&ws, &r.sandbox)?;
    let (replay, live) = sbx.hub.subscribe(&r.resume_after_cursor)?;
    let snapshot = v1::SandboxStreamEvent {
        payload: Some(v1::sandbox_stream_event::Payload::Sandbox(
            sbx.to_pb(&ws, &r.sandbox),
        )),
        cursor: String::new(),
    };
    let done = r.stop_on_terminal && terminal(&snapshot);
    let first = std::iter::once(snapshot).chain(replay).collect();
    let live = (!done).then_some(live);
    Ok(Box::pin(WatchStream::new(first, live, r.stop_on_terminal)))
}

/// One receipt per sandbox of the workspace that attaches the provider.
pub(crate) fn update_provider(
    world: &mut World,
    ws: &str,
    r: &v1::UpdateProviderRequest,
) -> Result<v1::ProviderResponse, Status> {
    let p = r.provider.clone().unwrap_or_default();
    let name = p
        .metadata
        .as_ref()
        .map(|m| m.name.clone())
        .unwrap_or_default();
    let attached: Vec<(String, String)> = world
        .sandboxes
        .iter()
        .filter(|((w, _), s)| w == ws && s.spec.providers.contains(&name))
        .map(|((_, n), s)| (s.id.clone(), n.clone()))
        .collect();
    world.providers.update(ws, p, &attached)
}
