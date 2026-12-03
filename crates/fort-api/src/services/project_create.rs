//! `ProjectService.CreateProject` (design/06 §2.4, §3.13; M24a): an empty project made before
//! its first apply, so that a provider and a tool secret can be registered for it first. The
//! first apply that declares the project adopts the row (`commit_apply` updates a live row of
//! the name and keeps its id). The row, its `project_created` entry and the `request_id` record
//! are written by one store call, so a retry after a restart is answered, not created again.

use fort_core::ActorRef;
use fort_core::ProjectId;
use fort_core::ledger::payload::{EntryBody, ProjectCreated};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef, Via};
use fort_core::policy_ir::ProjectName;
use fort_proto::v1::{self as pb, CreateProjectRequest, CreateProjectResponse};
use fort_store::StoreError;
use fort_store::types::{NewProject, RequestKey};
use serde_json::Value;
use tonic::Request;
use ulid::Ulid;

use super::agent_keyed::{self as keyed, CREATE_PROJECT, Keyed, STORE_DEADLINE};
use super::apply::{actor_of, parse_request_id};
use super::project::ProjectServiceApi;
use super::state::Services;
use crate::authz::call_context;
use crate::error::ApiError;

/// The caller as an actor; a request that bypassed the layer has none, which fails closed.
fn actor<T>(r: &Request<T>) -> Result<ActorRef, ApiError> {
    let caller = call_context(r)?.caller.clone().ok_or(ApiError::Internal)?;
    Ok(actor_of(&caller))
}

/// A project name the caller may create: `ProjectName`'s rules, not the reserved `fort-` prefix
/// (`fort-probe` is `doctor --probe`'s; the compiler refuses the prefix in a bundle too, E0209),
/// and not `default`: that is OpenShell's built-in workspace (vendored `datamodel.proto`), which
/// Fort never adopts, so the project could never become ready (SPA-726; the compiler's E0210).
fn valid_name(raw: &str) -> Result<ProjectName, ApiError> {
    let name = ProjectName::new(raw)
        .map_err(|_| ApiError::invalid("name", "must match ^[a-z]([a-z0-9-]{0,17}[a-z0-9])?$"))?;
    if name.as_str().starts_with("fort-") {
        return Err(ApiError::invalid(
            "name",
            "names starting with fort- are reserved",
        ));
    }
    if name.as_str() == "default" {
        return Err(ApiError::invalid(
            "name",
            "default is OpenShell's built-in workspace; choose another name",
        ));
    }
    Ok(name)
}

/// The `project_created` entry of `p` on `system`, the caller as its actor.
pub(super) fn created_draft(p: &NewProject, by: &ActorRef) -> Result<LedgerDraft, ApiError> {
    let actor = if let Some(principal_id) = by.principal_id() {
        Actor::Principal {
            principal_id,
            via: Via::Api,
            display: None,
        }
    } else if by.is_system() {
        Actor::System {}
    } else {
        let uid = by
            .as_str()
            .strip_prefix("break-glass:")
            .and_then(|u| u.parse().ok())
            .ok_or(ApiError::Internal)?;
        Actor::BreakGlass { uid }
    };
    let body = EntryBody::ProjectCreated(ProjectCreated {
        project_id: p.id,
        name: p.name.clone(),
    });
    LedgerDraft::new(StreamRef::System.id(), p.now, actor, None, body)
        .map_err(|_| ApiError::Internal)
}

/// The project a recorded answer names, as the API shows it now.
async fn replay(s: &Services, answer: &Value) -> Result<pb::Project, ApiError> {
    let id = keyed::text(answer, "project_id")?;
    let found = s.deps.projects.resolve(&s.deps.org, &id).await?;
    let project = found.ok_or(ApiError::NotFound)?;
    ProjectServiceApi::show(s, &project).await
}

/// What a store refusal of the name or of the request id means (gate 2 round 1). The store
/// checks the name before it records the request, so a duplicate that arrives after the first
/// call committed meets the name first: the record is read again, and a record of the same
/// payload is that first call's answer. Another payload under the id is a mismatch. With no
/// record a taken name is `ALREADY_EXISTS`; anything the store cannot say is internal (fail
/// closed).
pub(super) async fn after_conflict(
    s: &Services,
    key: Option<&RequestKey>,
    e: StoreError,
) -> Result<pb::Project, ApiError> {
    if let Some(key) = key {
        match keyed::lookup(&s.deps.api_requests, key, s.clock.now(), STORE_DEADLINE).await {
            Ok(Some(answer)) => return replay(s, &answer).await,
            Ok(None) => {}
            Err(Keyed::Api(e)) => return Err(e),
            Err(Keyed::Down) => return Err(ApiError::Internal),
        }
    }
    match e {
        StoreError::Constraint("projects") => Err(ApiError::AlreadyExists {
            reason: "project_exists",
        }),
        _ => Err(ApiError::Internal),
    }
}

/// `CreateProject`.
pub(super) async fn create(
    s: &Services,
    r: Request<CreateProjectRequest>,
) -> Result<CreateProjectResponse, ApiError> {
    let by = actor(&r)?;
    let req = r.into_inner();
    let name = valid_name(&req.name)?;
    let key = parse_request_id(&req.request_id)?
        .map(|rid| keyed::key(rid, CREATE_PROJECT, &req, |m| m.request_id.clear()));
    if let Some(key) = &key {
        match keyed::lookup(&s.deps.api_requests, key, s.clock.now(), STORE_DEADLINE).await {
            Ok(Some(answer)) => return Ok(response(replay(s, &answer).await?)),
            Ok(None) => {}
            Err(Keyed::Api(e)) => return Err(e),
            Err(Keyed::Down) => return Err(ApiError::StoreBusy),
        }
    }
    let new = NewProject {
        org: s.deps.org.clone(),
        id: ProjectId::from_ulid(Ulid::generate()),
        name,
        now: s.clock.now(),
    };
    let rec = created_draft(&new, &by)?;
    match s.deps.projects.create(new, rec, key.as_ref()).await {
        Ok(p) => {
            // A name that was cached for a project since removed now means this one.
            s.scopes.invalidate();
            // Global holders reach the project only once the authorisation set has it.
            s.deps.project_set.project_set_changed().await;
            // The reconciler ensures the workspace now, not at its next resync.
            s.deps.reconcile.enqueue_all();
            Ok(response(ProjectServiceApi::show(s, &p).await?))
        }
        Err(StoreError::Conflict) => Err(ApiError::Precondition {
            reason: "project_removal_unfinished",
            message: "a project of this name is still being removed; try again when it is gone",
        }),
        Err(e @ StoreError::Constraint("projects" | "api_requests")) => {
            Ok(response(after_conflict(s, key.as_ref(), e).await?))
        }
        Err(e) => Err(e.into()),
    }
}

fn response(project: pb::Project) -> CreateProjectResponse {
    CreateProjectResponse {
        project: Some(project),
    }
}
