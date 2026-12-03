//! `ToolService`: tool servers and tool secrets (design/10 §2.4; bodies M12a, M12d). Lists are
//! filtered to the caller's projects before paging (API-004); nothing of a spec, credential or
//! relay token is returned (API-002); logs are in `tool_logs`.

use std::sync::Arc;

use async_trait::async_trait;
use fort_core::identity::{AuthzTarget, ProjectSet};
use fort_core::policy_ir::ProjectName;
use fort_core::runtime::OpId;
use fort_core::toolhost::{ToolServerId, ToolServerStatus};
use fort_core::{Clock, OrgId, ProjectId};
use fort_proto::v1::tool_service_server::ToolService;
use fort_proto::v1::{
    DeleteToolSecretRequest, DeleteToolSecretResponse, GetToolLogsRequest, GetToolLogsResponse,
    GetToolServerRequest, GetToolServerResponse, ListToolSecretsRequest, ListToolSecretsResponse,
    ListToolServersRequest, ListToolServersResponse, PutToolSecretRequest, PutToolSecretResponse,
    RestartToolRequest, RestartToolResponse,
};
use fort_store::StoreError;
use fort_store::repos::{ProjectRepo, ToolServerRepo};
use fort_store::types::{Page, PageToken, ToolServerQuery, ToolServerRecord};
use fort_toolhost::container::{LogLine, LogsQuery};
use fort_toolhost::logs::{FailedStartupLogs, LogsOutcome, RedactedLogs, ToolView};
use fort_toolhost::relay::ActiveIr;
use fort_toolhost::{DockerToolHost, ToolHost, ToolHostError};
use prost::Message as _;
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status, Streaming};

use super::state::Services;
use super::tool_requests::{Requests, Reserved};
use super::tool_secrets::ToolSecretApi;
use crate::authz::{ResolvedScope, ScopeLookup, call_context, decode::fingerprint};
use crate::convert::common::parse_id;
use crate::convert::tool::{tool_server, used_by};
use crate::drain::Drain;
use crate::error::ApiError;
use crate::pagination::{PageCursor, page_size};

const LIST: &str = "/fort.v1.ToolService/ListToolServers";

/// What the tool host does for the API; implemented for [`DockerToolHost`].
#[async_trait]
pub trait ToolOps: Send + Sync {
    /// The host's live status, if it knows the server.
    async fn status(&self, id: &ToolServerId) -> Option<ToolServerStatus>;
    /// Atomic live state with a matching transient startup exit overlay.
    async fn view(&self, id: &ToolServerId) -> Option<ToolView>;
    /// Explicit failed-startup diagnostic, never ordinary live logs.
    async fn failed_startup_logs(
        &self,
        id: &ToolServerId,
        q: LogsQuery,
    ) -> Result<FailedStartupLogs, ToolHostError>;
    /// The current container's redacted logs, or why there are none.
    async fn logs(&self, id: &ToolServerId, q: LogsQuery) -> Result<ToolLogs, ToolHostError>;
    /// A rolling replace of the serving spec; `None` when there is nothing to restart.
    async fn restart(&self, id: &ToolServerId) -> Result<Option<ToolServerStatus>, ToolHostError>;
}

/// [`ToolOps::logs`]: lines, or why none are read.
pub enum ToolLogs {
    /// The lines, already redacted.
    Lines(Box<dyn LineSource>),
    /// No container serves or starts.
    NoContainer,
    /// A credential changed since the container started.
    CredentialsChanged,
    /// The container predates fortd's restart.
    CredentialsUnknown,
}

/// One container's redacted lines.
#[async_trait]
pub trait LineSource: Send {
    /// The next line; `None` once the stream ends.
    async fn next(&mut self) -> Option<Result<LogLine, ToolHostError>>;
}

#[async_trait]
impl LineSource for RedactedLogs {
    async fn next(&mut self) -> Option<Result<LogLine, ToolHostError>> {
        Self::next(self).await
    }
}

#[async_trait]
impl ToolOps for DockerToolHost {
    async fn view(&self, id: &ToolServerId) -> Option<ToolView> {
        Self::view(self, id).await
    }
    async fn failed_startup_logs(
        &self,
        id: &ToolServerId,
        q: LogsQuery,
    ) -> Result<FailedStartupLogs, ToolHostError> {
        Self::failed_startup_logs(self, id, q).await
    }

    async fn status(&self, id: &ToolServerId) -> Option<ToolServerStatus> {
        ToolHost::status(self, id).await
    }

    async fn logs(&self, id: &ToolServerId, q: LogsQuery) -> Result<ToolLogs, ToolHostError> {
        Ok(match Self::logs(self, id, q).await? {
            LogsOutcome::Lines(l) => ToolLogs::Lines(Box::new(l)),
            LogsOutcome::NoContainer => ToolLogs::NoContainer,
            LogsOutcome::CredentialsChanged => ToolLogs::CredentialsChanged,
            LogsOutcome::CredentialsUnknown => ToolLogs::CredentialsUnknown,
        })
    }

    async fn restart(&self, id: &ToolServerId) -> Result<Option<ToolServerStatus>, ToolHostError> {
        Self::restart(self, id).await
    }
}

/// What `ToolService` runs against; fortd's `wiring::api` (M08i) builds it.
#[derive(Clone)]
pub struct ToolApi {
    /// The org (single in v0).
    pub org: OrgId,
    /// The tool-server rows.
    pub tool_servers: Arc<dyn ToolServerRepo>,
    /// Project names, for the order of a scoped list and the IR lookup.
    pub projects: Arc<dyn ProjectRepo>,
    /// The active bundle, for `used_by_agents`.
    pub ir: Arc<dyn ActiveIr>,
    /// The tool host.
    pub ops: Arc<dyn ToolOps>,
    /// `GetToolLogs`'s `since` and heartbeats.
    pub clock: Arc<dyn Clock>,
    /// `RestartTool`'s `request_id`s, shared by every router (the TCP listener and the admin
    /// socket) built from these deps.
    requests: Arc<Requests<ToolServerId, ()>>,
}

impl ToolApi {
    /// The deps, with an empty `request_id` record.
    pub fn new(
        org: OrgId,
        tool_servers: Arc<dyn ToolServerRepo>,
        projects: Arc<dyn ProjectRepo>,
        ir: Arc<dyn ActiveIr>,
        ops: Arc<dyn ToolOps>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            org,
            tool_servers,
            projects,
            ir,
            ops,
            clock,
            requests: Arc::default(),
        }
    }
}

impl std::fmt::Debug for ToolApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolApi")
            .field("org", &self.org)
            .finish_non_exhaustive()
    }
}

/// The `ToolService` handlers.
#[derive(Clone, Default)]
pub struct ToolServiceApi {
    tools: Option<ToolApi>,
    secrets: Option<ToolSecretApi>,
    scopes: Option<Arc<dyn ScopeLookup>>,
    /// M08h's services, for the spec-hash refresh after a secret rotation (SPA-377).
    services: Option<Arc<Services>>,
    /// The router's drain (M08i2).
    drain: Drain,
}

impl std::fmt::Debug for ToolServiceApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolServiceApi")
            .field("tools", &self.tools)
            .finish_non_exhaustive()
    }
}

/// The project a TOOL_SERVER-scoped call was checked on.
fn target_project<T>(r: &Request<T>) -> Result<ProjectId, ApiError> {
    match call_context(r)?.scope {
        ResolvedScope::Target(AuthzTarget::Project(p)) => Ok(p),
        _ => Err(ApiError::Internal),
    }
}

impl ToolServiceApi {
    /// The handlers over `tools` (`None`: every tool-server RPC answers `UNAVAILABLE`).
    pub(crate) fn new(
        tools: Option<ToolApi>,
        secrets: Option<ToolSecretApi>,
        scopes: Arc<dyn ScopeLookup>,
        services: Option<Arc<Services>>,
        drain: Drain,
    ) -> Self {
        Self {
            tools,
            secrets,
            scopes: Some(scopes),
            services,
            drain,
        }
    }

    fn api(&self) -> Result<&ToolApi, ApiError> {
        self.tools.as_ref().ok_or(ApiError::RuntimeUnavailable)
    }

    async fn name_of(&self, p: ProjectId) -> Result<Option<ProjectName>, ApiError> {
        let api = self.api()?;
        let found = api.projects.resolve(&api.org, &p.to_string()).await?;
        Ok(found.map(|project| project.name))
    }

    /// `r` as the API shows it, with the host's live status and the agents that use it.
    async fn show(&self, r: &ToolServerRecord) -> Result<fort_proto::v1::ToolServer, ApiError> {
        let api = self.api()?;
        let view = api.ops.view(&r.id).await;
        let live = view.as_ref().map(|v| &v.status);
        let ir = api.ir.active_ir();
        let agents = match self.name_of(r.project_id).await? {
            Some(name) => used_by(ir.as_deref(), &name, r.name.as_str()),
            None => Vec::new(),
        };
        let mut shown = tool_server(r, live, agents);
        if shown.state == i32::from(fort_proto::v1::ToolServerState::Failed)
            && view.as_ref().is_some_and(|v| v.initial_startup_exit)
        {
            shown.state_reason = "startup_exited".into();
        }
        Ok(shown)
    }

    /// One live tool server of `project`.
    async fn find(
        &self,
        project: ProjectId,
        id: ToolServerId,
    ) -> Result<ToolServerRecord, ApiError> {
        let api = self.api()?;
        let mut page = Page::first(500);
        loop {
            let q = ToolServerQuery {
                org: api.org.clone(),
                project: Some(project),
                include_deleted: false,
                page: page.clone(),
            };
            let rows = api.tool_servers.list(q).await?;
            if let Some(r) = rows.items.into_iter().find(|r| r.id == id) {
                return Ok(r);
            }
            match rows.next {
                Some(next) => page.after = Some(next),
                None => return Err(ApiError::NotFound),
            }
        }
    }

    /// What a list walks, in the store's order: every project (`None`), or these, by name.
    async fn targets(
        &self,
        set: &ProjectSet,
        filter: &str,
    ) -> Result<Vec<Option<ProjectId>>, ApiError> {
        if !filter.is_empty() {
            let scopes = self.scopes.as_ref().ok_or(ApiError::Internal)?;
            let p = scopes.project(filter).await?.ok_or(ApiError::NotFound)?;
            // The name may name another project since the layer checked it (removed and
            // re-created): only a project in the caller's set is listed.
            if !set.contains(&p) {
                return Err(ApiError::Forbidden(Vec::new()));
            }
            return Ok(vec![Some(p)]);
        }
        let ProjectSet::Some(ids) = set else {
            return Ok(vec![None]);
        };
        let mut named = Vec::with_capacity(ids.len());
        for p in ids {
            if let Some(name) = self.name_of(*p).await? {
                named.push((name, *p));
            }
        }
        named.sort();
        Ok(named.into_iter().map(|(_, p)| Some(p)).collect())
    }

    async fn page(
        &self,
        target: Option<ProjectId>,
        limit: u32,
        after: Option<PageToken>,
    ) -> Result<fort_store::types::PageOf<ToolServerRecord>, ApiError> {
        let api = self.api()?;
        let q = ToolServerQuery {
            org: api.org.clone(),
            project: target,
            include_deleted: false,
            page: Page { limit, after },
        };
        // A store token the client altered inside a well-formed cursor is the client's error.
        api.tool_servers.list(q).await.map_err(|e| match e {
            StoreError::Constraint("page_token") => ApiError::PageTokenInvalid,
            e => e.into(),
        })
    }

    /// Up to `size` rows from `targets`, resuming at `(index, token)`; the next position only
    /// when another row exists (a later target is probed), so no page is ever empty.
    async fn walk(
        &self,
        targets: &[Option<ProjectId>],
        mut at: (usize, Option<PageToken>),
        size: u32,
    ) -> Result<(Vec<ToolServerRecord>, Option<(usize, Option<PageToken>)>), ApiError> {
        let mut out = Vec::new();
        while let Some(target) = targets.get(at.0).copied() {
            let need = size.saturating_sub(u32::try_from(out.len()).unwrap_or(u32::MAX));
            if need == 0 {
                break;
            }
            let page = self.page(target, need, at.1.take()).await?;
            out.extend(page.items);
            match page.next {
                Some(next) => at.1 = Some(next),
                None => at.0 += 1,
            }
        }
        if at.1.is_some() {
            return Ok((out, Some(at)));
        }
        while let Some(target) = targets.get(at.0).copied() {
            if !self.page(target, 1, None).await?.items.is_empty() {
                return Ok((out, Some(at)));
            }
            at.0 += 1;
        }
        Ok((out, None))
    }

    async fn list(
        &self,
        r: Request<ListToolServersRequest>,
    ) -> Result<ListToolServersResponse, ApiError> {
        self.api()?;
        let ResolvedScope::List(set) = &call_context(&r)?.scope else {
            return Err(ApiError::Internal);
        };
        let req = r.get_ref();
        let size = page_size(req.page_size)?;
        let fp = fingerprint("fort.v1.ListToolServersRequest", &req.encode_to_vec())?;
        let targets = self.targets(set, &req.project).await?;
        let key = |t: Option<ProjectId>| t.map_or_else(|| "*".to_owned(), |p| p.to_string());
        let at = match PageCursor::decode(&req.page_token, LIST, fp)? {
            None => (0, None),
            Some(last) => {
                let (target, token) = last.split_once('|').ok_or(ApiError::PageTokenInvalid)?;
                let i = targets.iter().position(|t| key(*t) == target);
                let i = i.ok_or(ApiError::PageTokenInvalid)?;
                (i, (!token.is_empty()).then(|| PageToken::from_wire(token)))
            }
        };
        let (rows, next) = self.walk(&targets, at, size).await?;
        let mut tool_servers = Vec::with_capacity(rows.len());
        for row in &rows {
            tool_servers.push(self.show(row).await?);
        }
        let next_page_token = next.map_or_else(String::new, |(i, token)| {
            let target = targets.get(i).copied().flatten();
            let token = token.as_ref().map_or("", PageToken::as_str);
            let last_key = format!("{}|{token}", key(target));
            let method = LIST.to_owned();
            PageCursor {
                method,
                fingerprint: fp,
                last_key,
            }
            .encode()
        });
        Ok(ListToolServersResponse {
            tool_servers,
            next_page_token,
        })
    }

    async fn restart(
        &self,
        r: Request<RestartToolRequest>,
    ) -> Result<RestartToolResponse, ApiError> {
        let api = self.api()?;
        let project = target_project(&r)?;
        let req = r.get_ref();
        let id: ToolServerId = parse_id("tool_server_id", &req.tool_server_id)?;
        let request: OpId = req
            .request_id
            .parse()
            .map_err(|_| ApiError::invalid("request_id", "must be a UUID"))?;
        let row = self.find(project, id).await?;
        // Admitted before anything is reserved: once the drain started, nothing is (M08i2).
        let admitted = self.drain.admit()?;
        let done = match api.requests.reserve(request, id) {
            Reserved::New(done) => done,
            Reserved::Repeat(outcome) => {
                // Answered only once the first call's restart was accepted (or with its error).
                outcome.settled().await?;
                let tool_server = Some(self.show(&row).await?);
                return Ok(RestartToolResponse { tool_server });
            }
            Reserved::Mismatch => return Err(ApiError::IdempotencyMismatch),
            Reserved::Full => {
                return Err(ApiError::Precondition {
                    reason: "restart_requests_full",
                    message: "too many restart requests in the last 24 hours; try again later",
                });
            }
        };
        // Its own task: a client that goes away mid-call neither stops an accepted restart nor
        // leaves its id held for one that never happened; duplicates wait for what it settles.
        let (ops, requests) = (api.ops.clone(), api.requests.clone());
        let restart = admitted.run(async move {
            let status = match ops.restart(&id).await {
                Ok(Some(s)) => Ok(s),
                Ok(None) => Err(ApiError::Precondition {
                    reason: "not_serving",
                    message: "the tool server is not serving, or a replace is already running",
                }),
                Err(_) => Err(ApiError::RuntimeUnavailable),
            };
            if status.is_err() {
                requests.forget(&request);
            }
            done.settle(status.as_ref().map(|_| ()).map_err(Clone::clone));
            status
        });
        let status = restart.await?;
        let ir = api.ir.active_ir();
        let agents = match self.name_of(project).await? {
            Some(name) => used_by(ir.as_deref(), &name, row.name.as_str()),
            None => Vec::new(),
        };
        let tool_server = Some(tool_server(&row, Some(&status), agents));
        Ok(RestartToolResponse { tool_server })
    }
}

#[tonic::async_trait]
impl ToolService for ToolServiceApi {
    async fn list_tool_servers(
        &self,
        request: Request<ListToolServersRequest>,
    ) -> Result<Response<ListToolServersResponse>, Status> {
        Ok(Response::new(self.list(request).await?))
    }

    async fn get_tool_server(
        &self,
        request: Request<GetToolServerRequest>,
    ) -> Result<Response<GetToolServerResponse>, Status> {
        self.api()?;
        let project = target_project(&request)?;
        let id = parse_id("tool_server_id", &request.get_ref().tool_server_id)?;
        let row = self.find(project, id).await?;
        let tool_server = Some(self.show(&row).await?);
        Ok(Response::new(GetToolServerResponse { tool_server }))
    }

    async fn list_tool_secrets(
        &self,
        request: Request<ListToolSecretsRequest>,
    ) -> Result<Response<ListToolSecretsResponse>, Status> {
        let r = super::tool_secrets::list(self.secrets.as_ref(), request).await?;
        Ok(Response::new(r))
    }

    async fn put_tool_secret(
        &self,
        request: Request<Streaming<PutToolSecretRequest>>,
    ) -> Result<Response<PutToolSecretResponse>, Status> {
        let scopes = self.scopes.clone().ok_or(ApiError::RuntimeUnavailable)?;
        let (secrets, services) = (self.secrets.clone(), self.services.clone());
        // One task for the write and the refresh after it, so a request deadline or a dropped
        // client never leaves a committed new version without its spec-hash refresh (gate 3
        // round 7). A new version changes toolhost's hash of every server using the secret;
        // without the refresh the stored hashes stay old (SPA-377). The hashes are invalidated
        // once the write is done (a new generation), so a refresh that read the old version, or
        // one that cannot finish, never leaves them marked fresh; the next apply, replay or
        // start-up repairs them.
        let write = super::apply::spawned(&self.drain, async move {
            let r = super::tool_secrets::put(secrets.as_ref(), &*scopes, request).await;
            if let Some(s) = &services {
                s.invalidate_tools();
            }
            let r = r?;
            if let Some(s) = &services {
                super::apply_tools::refresh_after_rotation(s).await?;
            }
            Ok(r)
        });
        Ok(Response::new(write.await?))
    }

    async fn delete_tool_secret(
        &self,
        request: Request<DeleteToolSecretRequest>,
    ) -> Result<Response<DeleteToolSecretResponse>, Status> {
        // On the drain, as every mutation is: refused once shutdown's drain started, and
        // waited for while it runs, even if its caller goes away (gate 3 round 2).
        let secrets = self.secrets.clone();
        let delete = super::apply::spawned(&self.drain, async move {
            super::tool_secrets::delete(secrets.as_ref(), request).await
        });
        Ok(Response::new(delete.await?))
    }

    type GetToolLogsStream = BoxStream<GetToolLogsResponse>;

    async fn get_tool_logs(
        &self,
        request: Request<GetToolLogsRequest>,
    ) -> Result<Response<Self::GetToolLogsStream>, Status> {
        self.api()?;
        let project = target_project(&request)?;
        let req = request.into_inner();
        let id = parse_id("tool_server_id", &req.tool_server_id)?;
        self.find(project, id).await?;
        let stream = super::tool_logs::stream(self.api()?, self.drain.closing(), id, &req).await?;
        Ok(Response::new(stream))
    }

    async fn restart_tool(
        &self,
        request: Request<RestartToolRequest>,
    ) -> Result<Response<RestartToolResponse>, Status> {
        Ok(Response::new(self.restart(request).await?))
    }
}
