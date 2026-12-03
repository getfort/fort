//! `ProjectService`: projects (design/06 §2.3). A list is filtered to the caller's projects
//! before paging (API-004) and stops only at a store page boundary, so no row is skipped; a
//! project's counts are of its present agents and tool servers, read from the store.

use std::sync::Arc;

use fort_core::ProjectId;
use fort_core::identity::AuthzTarget;
use fort_core::runtime::ProjectState;
use fort_proto::v1 as pb;
use fort_proto::v1::project_service_server::ProjectService;
use fort_proto::v1::{
    CreateProjectRequest, CreateProjectResponse, GetProjectRequest, GetProjectResponse,
    ListProjectsRequest, ListProjectsResponse,
};
use fort_store::StoreError;
use fort_store::types::{
    AgentQuery, Desired, Page, PageOf, PageToken, Project, ProjectQuery, ToolServerQuery,
};
use prost::Message as _;
use tonic::{Request, Response, Status};

use super::not_implemented;
use super::state::Services;
use crate::authz::{ResolvedScope, call_context, decode::fingerprint};
use crate::convert::common::ts;
use crate::error::ApiError;
use crate::pagination::{PageCursor, page_size};

const LIST: &str = "/fort.v1.ProjectService/ListProjects";
/// The store page the counts read.
const COUNT_PAGE: u32 = 500;

/// The `ProjectService` handlers.
#[derive(Clone, Debug, Default)]
pub struct ProjectServiceApi {
    services: Option<Arc<Services>>,
}

/// A store error of a paged read: an altered inner token is the client's error.
pub(crate) fn page_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Constraint("page_token") => ApiError::PageTokenInvalid,
        e => e.into(),
    }
}

/// The store token inside a cursor of `method` and `fp`; `None` for the first page.
pub(crate) fn resume_at(
    token: &str,
    method: &str,
    fp: [u8; 16],
) -> Result<Option<PageToken>, ApiError> {
    match PageCursor::decode(token, method, fp)? {
        None => Ok(None),
        Some(k) if k.is_empty() => Err(ApiError::PageTokenInvalid),
        Some(k) => Ok(Some(PageToken::from_wire(k))),
    }
}

/// The client token for the store's `next`.
pub(crate) fn next_token(method: &str, fp: [u8; 16], next: Option<&PageToken>) -> String {
    next.map_or_else(String::new, |n| {
        PageCursor {
            method: method.to_owned(),
            fingerprint: fp,
            last_key: n.as_str().to_owned(),
        }
        .encode()
    })
}

const fn project_state(s: ProjectState) -> pb::ProjectState {
    match s {
        ProjectState::Pending => pb::ProjectState::Pending,
        ProjectState::Ready => pb::ProjectState::Ready,
        ProjectState::Deleting => pb::ProjectState::Deleting,
        ProjectState::Deleted => pb::ProjectState::Deleted,
    }
}

fn add(n: u32, rows: usize) -> u32 {
    n.saturating_add(u32::try_from(rows).unwrap_or(u32::MAX))
}

impl ProjectServiceApi {
    /// The handlers over `services` (`None`: every M08h RPC answers `UNIMPLEMENTED`, as before).
    pub(crate) fn new(services: Option<Arc<Services>>) -> Self {
        Self { services }
    }

    /// The project's present agents and tool servers, counted page by page.
    async fn counts(s: &Services, p: ProjectId) -> Result<(u32, u32), ApiError> {
        let org = &s.deps.org;
        let (mut agents, mut tools) = (0u32, 0u32);
        let mut after = None;
        loop {
            let q = AgentQuery {
                org: org.clone(),
                project: Some(p),
                status: None,
                include_deleted: false,
                page: Page {
                    limit: COUNT_PAGE,
                    after,
                },
            };
            let PageOf { items, next } = s.deps.agents.list(q).await?;
            agents = add(
                agents,
                items
                    .iter()
                    .filter(|a| a.desired == Desired::Present)
                    .count(),
            );
            match next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        let mut after = None;
        loop {
            let q = ToolServerQuery {
                org: org.clone(),
                project: Some(p),
                include_deleted: false,
                page: Page {
                    limit: COUNT_PAGE,
                    after,
                },
            };
            let PageOf { items, next } = s.deps.tool_servers.list(q).await?;
            tools = add(
                tools,
                items
                    .iter()
                    .filter(|t| t.desired == Desired::Present)
                    .count(),
            );
            match next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
        Ok((agents, tools))
    }

    pub(super) async fn show(s: &Services, p: &Project) -> Result<pb::Project, ApiError> {
        let (agent_count, tool_server_count) = Self::counts(s, p.id).await?;
        Ok(pb::Project {
            id: p.id.to_string(),
            name: p.name.as_str().to_owned(),
            workspace: p.workspace.as_str().to_owned(),
            state: project_state(p.state).into(),
            state_reason: p.state_reason.clone(),
            agent_count,
            tool_server_count,
            created_time: Some(ts(p.created_at)),
        })
    }

    async fn list(
        s: &Services,
        r: Request<ListProjectsRequest>,
    ) -> Result<ListProjectsResponse, ApiError> {
        let ResolvedScope::List(set) = &call_context(&r)?.scope else {
            return Err(ApiError::Internal);
        };
        let req = r.get_ref();
        let size = page_size(req.page_size)?;
        let fp = fingerprint("fort.v1.ListProjectsRequest", &req.encode_to_vec())?;
        let mut after = resume_at(&req.page_token, LIST, fp)?;
        let mut rows = Vec::new();
        // Each store page asks only for what is still missing, so the page ends on a store page
        // boundary and the next token skips no row the filter would have kept.
        let next = loop {
            let need = size.saturating_sub(u32::try_from(rows.len()).unwrap_or(u32::MAX));
            let q = ProjectQuery {
                org: s.deps.org.clone(),
                include_deleted: req.include_deleted,
                page: Page { limit: need, after },
            };
            let page = s.deps.projects.list(q).await.map_err(page_error)?;
            rows.extend(page.items.into_iter().filter(|p| set.contains(&p.id)));
            match page.next {
                Some(n) if rows.len() < usize::try_from(size).unwrap_or(usize::MAX) => {
                    after = Some(n);
                }
                next => break next,
            }
        };
        let mut projects = Vec::with_capacity(rows.len());
        for p in &rows {
            projects.push(Self::show(s, p).await?);
        }
        Ok(ListProjectsResponse {
            projects,
            next_page_token: next_token(LIST, fp, next.as_ref()),
        })
    }

    async fn get(
        s: &Services,
        r: Request<GetProjectRequest>,
    ) -> Result<GetProjectResponse, ApiError> {
        // PROJECT-scoped: the layer checked exactly this project; nothing else is served.
        let ResolvedScope::Target(AuthzTarget::Project(id)) = call_context(&r)?.scope else {
            return Err(ApiError::Internal);
        };
        let found = s
            .deps
            .projects
            .resolve(&s.deps.org, &id.to_string())
            .await?;
        let p = found.ok_or(ApiError::NotFound)?;
        if p.id != id {
            return Err(ApiError::NotFound);
        }
        let project = Some(Self::show(s, &p).await?);
        Ok(GetProjectResponse { project })
    }
}

#[tonic::async_trait]
impl ProjectService for ProjectServiceApi {
    async fn create_project(
        &self,
        request: Request<CreateProjectRequest>,
    ) -> Result<Response<CreateProjectResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("ProjectService.CreateProject");
        };
        // On the drain, as every mutation is: refused once shutdown's drain started, and waited
        // for while it runs (gate 3 round 3).
        let (drain, s) = (s.drain.clone(), Arc::clone(s));
        let create = drain.spawned(async move { super::project_create::create(&s, request).await });
        Ok(Response::new(create.await?))
    }

    async fn list_projects(
        &self,
        request: Request<ListProjectsRequest>,
    ) -> Result<Response<ListProjectsResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("ProjectService.ListProjects");
        };
        Ok(Response::new(Self::list(s, request).await?))
    }

    async fn get_project(
        &self,
        request: Request<GetProjectRequest>,
    ) -> Result<Response<GetProjectResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("ProjectService.GetProject");
        };
        Ok(Response::new(Self::get(s, request).await?))
    }
}
