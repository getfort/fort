//! Fake Policy, Project, Agent and Tool services (M13b): each records its requests and answers
//! from the script in [`Ctl`]. `WatchAgents` streams one scripted batch per call; with
//! `watch_hold` the stream then stays open, else it ends.

use std::collections::HashMap;

use fort_proto::v1::agent_service_server::AgentService;
use fort_proto::v1::policy_service_server::PolicyService;
use fort_proto::v1::project_service_server::ProjectService;
use fort_proto::v1::tool_service_server::ToolService;
use fort_proto::v1::*;
use tonic::codegen::BoxStream;
use tonic::codegen::tokio_stream::{self, StreamExt as _};
use tonic::{Code, Request, Response, Status, Streaming};

use super::{FakeApi, api_status, status_with};

#[path = "control_step_up.rs"]
mod step_up;

pub use step_up::StepUpScript;
use step_up::step_up_refusal;

/// The script and what the fake saw.
#[derive(Default)]
pub struct Ctl {
    /// `GetActiveBundle`'s answer; `None` is `NOT_FOUND`.
    pub active: Option<GetActiveBundleResponse>,
    /// `ApplyBundle`'s answer (its `dry_run` and hash are echoed from the request).
    pub apply: ApplyBundleResponse,
    /// `DiffBundle`'s answer.
    pub diff: DiffBundleResponse,
    /// `DiffBundle` refuses with `BUNDLE_INVALID` and these diagnostics.
    pub diff_invalid: Option<Vec<Diagnostic>>,
    /// `ApplyBundle` and `BeginApplyStepUp` refuse with `BUNDLE_INVALID` and these diagnostics,
    /// before any step-up (as the server checks the bundle first).
    pub apply_invalid: Option<Vec<Diagnostic>>,
    /// `ValidateBundle`'s answer.
    pub validate: ValidateBundleResponse,
    /// `ExplainAgent`'s answer.
    pub explain: ExplainAgentResponse,
    /// Projects, agents and tool servers the reads list.
    pub projects: Vec<Project>,
    pub agents: Vec<Agent>,
    pub tool_servers: Vec<ToolServer>,
    pub secrets: Vec<ToolSecretMeta>,
    /// `GetToolLogs` sends these.
    pub logs: Vec<GetToolLogsResponse>,
    /// One batch of events per `WatchAgents` call, in order.
    pub watch: Vec<Vec<WatchAgentsResponse>>,
    /// `StopAgent` answers that the sandbox has yet to stop.
    pub stop_pending: bool,
    /// Keep each watch stream open after its batch.
    pub watch_hold: bool,
    /// RPC name → the code it fails with.
    pub fail: HashMap<&'static str, Code>,
    /// Every request, as `(rpc, debug text)`.
    pub seen: Vec<(String, String)>,
    /// Every `request_id` sent, in order.
    pub request_ids: Vec<String>,
    /// `ApplyBundle` requests.
    pub applies: Vec<ApplyBundleRequest>,
    /// `(field, description)` of each project an apply would remove: a real apply without
    /// `allow_removals` is refused with them (API-012).
    pub removals: Vec<(String, String)>,
    /// `RestartAgent` requests.
    pub restarts: Vec<RestartAgentRequest>,
    /// The parts of each `PutToolSecret` stream.
    pub puts: Vec<Vec<PutToolSecretRequest>>,
    /// `CreateProject` requests.
    pub created: Vec<CreateProjectRequest>,
    /// The state `CreateProject` answers with, and then the states `GetProject` answers in
    /// turn (the last one stays); empty means `PENDING`, then no change.
    pub create_state: Option<ProjectState>,
    pub get_states: Vec<ProjectState>,
    /// `GetProject` answers this long after it is asked.
    pub get_delay: Option<std::time::Duration>,
    /// O1: a real apply is refused (`STEP_UP_REQUIRED`) until its request names a challenge.
    pub step_up: Option<StepUpScript>,
    /// `BeginApplyStepUp`, `GetApplyStepUp` and `CancelApplyStepUp` requests.
    pub begins: Vec<BeginApplyStepUpRequest>,
    pub gets: Vec<GetApplyStepUpRequest>,
    pub cancels: Vec<CancelApplyStepUpRequest>,
}

impl FakeApi {
    /// Records `name`, then fails if the script says so.
    pub(super) fn ctl<T: std::fmt::Debug>(
        &self,
        name: &'static str,
        r: &Request<T>,
    ) -> Result<(), Status> {
        self.record(name, r);
        let mut s = self.0.lock().unwrap();
        s.ctl
            .seen
            .push((name.to_owned(), format!("{:?}", r.get_ref())));
        match s.ctl.fail.get(name) {
            Some(code) => Err(api_status(*code, error_code(*code), "scripted failure")),
            None => Ok(()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Ctl) -> R) -> R {
        f(&mut self.0.lock().unwrap().ctl)
    }

    fn id(&self, id: &str) {
        self.with(|c| c.request_ids.push(id.to_owned()));
    }
}

fn error_code(code: Code) -> ErrorCode {
    match code {
        Code::PermissionDenied => ErrorCode::PermissionDenied,
        Code::NotFound => ErrorCode::NotFound,
        _ => ErrorCode::Unspecified,
    }
}

#[allow(clippy::unnecessary_wraps, reason = "every handler returns this type")]
pub(super) fn ok<T>(t: T) -> Result<Response<T>, Status> {
    Ok(Response::new(t))
}

#[tonic::async_trait]
impl PolicyService for FakeApi {
    async fn validate_bundle(
        &self,
        r: Request<ValidateBundleRequest>,
    ) -> Result<Response<ValidateBundleResponse>, Status> {
        self.ctl("ValidateBundle", &r)?;
        ok(self.with(|c| c.validate.clone()))
    }
    async fn diff_bundle(
        &self,
        r: Request<DiffBundleRequest>,
    ) -> Result<Response<DiffBundleResponse>, Status> {
        self.ctl("DiffBundle", &r)?;
        if let Some(diagnostics) = self.with(|c| c.diff_invalid.clone()) {
            let detail = ErrorDetail {
                code: ErrorCode::BundleInvalid.into(),
                message: "bundle invalid".into(),
                diagnostics,
                ..ErrorDetail::default()
            };
            return Err(status_with(Code::InvalidArgument, &detail));
        }
        ok(self.with(|c| c.diff.clone()))
    }
    async fn get_active_bundle(
        &self,
        r: Request<GetActiveBundleRequest>,
    ) -> Result<Response<GetActiveBundleResponse>, Status> {
        self.ctl("GetActiveBundle", &r)?;
        match self.with(|c| c.active.clone()) {
            Some(a) => ok(a),
            None => Err(api_status(Code::NotFound, ErrorCode::NotFound, "no bundle")),
        }
    }
    async fn get_rule(
        &self,
        _: Request<GetRuleRequest>,
    ) -> Result<Response<GetRuleResponse>, Status> {
        Err(Status::unimplemented(""))
    }
    async fn explain_agent(
        &self,
        r: Request<ExplainAgentRequest>,
    ) -> Result<Response<ExplainAgentResponse>, Status> {
        self.ctl("ExplainAgent", &r)?;
        ok(self.with(|c| c.explain.clone()))
    }
    async fn begin_apply_step_up(
        &self,
        r: Request<BeginApplyStepUpRequest>,
    ) -> Result<Response<BeginApplyStepUpResponse>, Status> {
        self.begin_step_up(r)
    }
    async fn get_apply_step_up(
        &self,
        r: Request<GetApplyStepUpRequest>,
    ) -> Result<Response<GetApplyStepUpResponse>, Status> {
        self.get_step_up(r)
    }
    async fn cancel_apply_step_up(
        &self,
        r: Request<CancelApplyStepUpRequest>,
    ) -> Result<Response<CancelApplyStepUpResponse>, Status> {
        self.cancel_step_up(r)
    }
    async fn apply_bundle(
        &self,
        r: Request<ApplyBundleRequest>,
    ) -> Result<Response<ApplyBundleResponse>, Status> {
        self.ctl("ApplyBundle", &r)?;
        let req = r.into_inner();
        self.id(&req.request_id);
        let dry = req.dry_run;
        self.with(|c| {
            // O1: a real apply is refused until it names a challenge.
            if let Some(refusal) = step_up_refusal(c, &req) {
                c.applies.push(req);
                return Err(refusal);
            }
            let refused = !dry && !req.allow_removals && !c.removals.is_empty();
            let removals = c.removals.clone();
            c.applies.push(req);
            if refused {
                return Err(removal_refusal(&removals));
            }
            let mut a = c.apply.clone();
            if dry {
                a.apply_id.clear();
            }
            ok(a)
        })
    }
}

#[tonic::async_trait]
impl ProjectService for FakeApi {
    async fn create_project(
        &self,
        r: Request<CreateProjectRequest>,
    ) -> Result<Response<CreateProjectResponse>, Status> {
        self.ctl("CreateProject", &r)?;
        let req = r.into_inner();
        self.id(&req.request_id);
        let project = self.with(|c| {
            let state = c.create_state.unwrap_or(ProjectState::Pending);
            let p = Project {
                id: format!("id-{}", req.name),
                name: req.name.clone(),
                state: state.into(),
                ..Project::default()
            };
            c.projects.retain(|x| x.name != p.name);
            c.projects.push(p.clone());
            c.created.push(req);
            p
        });
        ok(CreateProjectResponse {
            project: Some(project),
        })
    }
    async fn list_projects(
        &self,
        r: Request<ListProjectsRequest>,
    ) -> Result<Response<ListProjectsResponse>, Status> {
        self.ctl("ListProjects", &r)?;
        let projects = self.with(|c| c.projects.clone());
        ok(ListProjectsResponse {
            projects,
            next_page_token: String::new(),
        })
    }
    async fn get_project(
        &self,
        r: Request<GetProjectRequest>,
    ) -> Result<Response<GetProjectResponse>, Status> {
        self.ctl("GetProject", &r)?;
        if let Some(delay) = self.with(|c| c.get_delay) {
            tokio::time::sleep(delay).await;
        }
        let want = r.into_inner().project;
        let found = self.with(|c| {
            let next = match c.get_states.len() {
                0 => None,
                1 => c.get_states.first().copied(),
                _ => Some(c.get_states.remove(0)),
            };
            let p = c
                .projects
                .iter_mut()
                .find(|p| p.id == want || p.name == want);
            p.map(|p| {
                if let Some(state) = next {
                    p.state = state.into();
                }
                p.clone()
            })
        });
        match found {
            Some(p) => ok(GetProjectResponse { project: Some(p) }),
            None => Err(api_status(Code::NotFound, ErrorCode::NotFound, "not found")),
        }
    }
}

#[tonic::async_trait]
impl AgentService for FakeApi {
    type WatchAgentsStream = BoxStream<WatchAgentsResponse>;

    async fn list_agents(
        &self,
        r: Request<ListAgentsRequest>,
    ) -> Result<Response<ListAgentsResponse>, Status> {
        self.ctl("ListAgents", &r)?;
        let project = r.into_inner().project;
        let agents = self.with(|c| {
            c.agents
                .iter()
                .filter(|a| project.is_empty() || a.project_name == project)
                .cloned()
                .collect()
        });
        ok(ListAgentsResponse {
            agents,
            next_page_token: String::new(),
        })
    }
    async fn get_agent(
        &self,
        r: Request<GetAgentRequest>,
    ) -> Result<Response<GetAgentResponse>, Status> {
        self.ctl("GetAgent", &r)?;
        let id = r.into_inner().agent_id;
        match self.with(|c| c.agents.iter().find(|a| a.id == id).cloned()) {
            Some(a) => ok(GetAgentResponse { agent: Some(a) }),
            None => Err(api_status(Code::NotFound, ErrorCode::NotFound, "not found")),
        }
    }
    async fn watch_agents(
        &self,
        r: Request<WatchAgentsRequest>,
    ) -> Result<Response<Self::WatchAgentsStream>, Status> {
        self.ctl("WatchAgents", &r)?;
        let (batch, hold) = self.with(|c| {
            let batch = if c.watch.is_empty() {
                Vec::new()
            } else {
                c.watch.remove(0)
            };
            (batch, c.watch_hold)
        });
        let events = tokio_stream::iter(batch.into_iter().map(Ok));
        let stream: Self::WatchAgentsStream = if hold {
            Box::pin(events.chain(tokio_stream::pending()))
        } else {
            Box::pin(events)
        };
        Ok(Response::new(stream))
    }
    async fn restart_agent(
        &self,
        r: Request<RestartAgentRequest>,
    ) -> Result<Response<RestartAgentResponse>, Status> {
        self.ctl("RestartAgent", &r)?;
        let req = r.into_inner();
        self.id(&req.request_id);
        let agent = self.with(|c| {
            let a = c.agents.iter().find(|a| a.id == req.agent_id).cloned();
            c.restarts.push(req);
            a
        });
        ok(RestartAgentResponse { agent })
    }
    async fn stop_agent(
        &self,
        r: Request<StopAgentRequest>,
    ) -> Result<Response<StopAgentResponse>, Status> {
        self.ctl("StopAgent", &r)?;
        self.id(&r.get_ref().request_id);
        let id = r.into_inner().agent_id;
        let agent = self.with(|c| c.agents.iter().find(|a| a.id == id).cloned());
        let runtime_stop_pending = self.with(|c| c.stop_pending);
        ok(StopAgentResponse {
            agent,
            runtime_stop_pending,
        })
    }
    async fn stop_all(
        &self,
        r: Request<StopAllRequest>,
    ) -> Result<Response<StopAllResponse>, Status> {
        self.ctl("StopAll", &r)?;
        self.id(&r.get_ref().request_id);
        ok(StopAllResponse {
            stop_id: "stop-1".into(),
            affected_agents: 2,
            approvals_refused: 0,
            persisted: true,
        })
    }
    async fn release_agent(
        &self,
        r: Request<ReleaseAgentRequest>,
    ) -> Result<Response<ReleaseAgentResponse>, Status> {
        self.ctl("ReleaseAgent", &r)?;
        self.id(&r.get_ref().request_id);
        ok(ReleaseAgentResponse { released: 1 })
    }
    async fn release_all(
        &self,
        r: Request<ReleaseAllRequest>,
    ) -> Result<Response<ReleaseAllResponse>, Status> {
        self.ctl("ReleaseAll", &r)?;
        self.id(&r.get_ref().request_id);
        ok(ReleaseAllResponse { released: 1 })
    }
}

#[tonic::async_trait]
impl ToolService for FakeApi {
    type GetToolLogsStream = BoxStream<GetToolLogsResponse>;

    async fn list_tool_servers(
        &self,
        r: Request<ListToolServersRequest>,
    ) -> Result<Response<ListToolServersResponse>, Status> {
        self.ctl("ListToolServers", &r)?;
        let tool_servers = self.with(|c| c.tool_servers.clone());
        ok(ListToolServersResponse {
            tool_servers,
            next_page_token: String::new(),
        })
    }
    async fn get_tool_server(
        &self,
        r: Request<GetToolServerRequest>,
    ) -> Result<Response<GetToolServerResponse>, Status> {
        self.ctl("GetToolServer", &r)?;
        let id = r.into_inner().tool_server_id;
        match self.with(|c| c.tool_servers.iter().find(|t| t.id == id).cloned()) {
            Some(t) => ok(GetToolServerResponse {
                tool_server: Some(t),
            }),
            None => Err(api_status(Code::NotFound, ErrorCode::NotFound, "not found")),
        }
    }
    async fn list_tool_secrets(
        &self,
        r: Request<ListToolSecretsRequest>,
    ) -> Result<Response<ListToolSecretsResponse>, Status> {
        self.ctl("ListToolSecrets", &r)?;
        let secrets = self.with(|c| c.secrets.clone());
        ok(ListToolSecretsResponse { secrets })
    }
    async fn put_tool_secret(
        &self,
        r: Request<Streaming<PutToolSecretRequest>>,
    ) -> Result<Response<PutToolSecretResponse>, Status> {
        self.record("PutToolSecret", &r);
        let mut stream = r.into_inner();
        let mut parts = Vec::new();
        while let Some(p) = stream.message().await? {
            parts.push(p);
        }
        let Some(put_tool_secret_request::Part::Header(header)) =
            parts.first().and_then(|p| p.part.clone())
        else {
            return Err(Status::invalid_argument("no header"));
        };
        self.id(&header.request_id);
        self.with(|c| c.puts.push(parts));
        ok(PutToolSecretResponse {
            secret: Some(ToolSecretMeta {
                name: header.name,
                kind: header.kind,
                version: 1,
                ..ToolSecretMeta::default()
            }),
        })
    }
    async fn delete_tool_secret(
        &self,
        r: Request<DeleteToolSecretRequest>,
    ) -> Result<Response<DeleteToolSecretResponse>, Status> {
        self.ctl("DeleteToolSecret", &r)?;
        ok(DeleteToolSecretResponse {})
    }
    async fn get_tool_logs(
        &self,
        r: Request<GetToolLogsRequest>,
    ) -> Result<Response<Self::GetToolLogsStream>, Status> {
        self.ctl("GetToolLogs", &r)?;
        let logs = self.with(|c| c.logs.clone());
        Ok(Response::new(Box::pin(tokio_stream::iter(
            logs.into_iter().map(Ok),
        ))))
    }
    async fn restart_tool(
        &self,
        r: Request<RestartToolRequest>,
    ) -> Result<Response<RestartToolResponse>, Status> {
        self.ctl("RestartTool", &r)?;
        self.id(&r.get_ref().request_id);
        let id = r.into_inner().tool_server_id;
        let tool_server = self.with(|c| c.tool_servers.iter().find(|t| t.id == id).cloned());
        ok(RestartToolResponse { tool_server })
    }
}

/// An agent `p/name` with `id`, in `state` at `generation`.
pub fn agent(id: &str, name: &str, state: AgentState, generation: u64) -> Agent {
    Agent {
        id: id.into(),
        project_name: "p".into(),
        name: name.into(),
        state: state.into(),
        generation,
        ..Agent::default()
    }
}

/// A watch upsert.
pub fn upsert(a: &Agent) -> WatchAgentsResponse {
    WatchAgentsResponse {
        resume_token: String::new(),
        event: Some(watch_agents_response::Event::Upsert(a.clone())),
    }
}

/// The end of a watch snapshot.
pub fn snapshot_end() -> WatchAgentsResponse {
    WatchAgentsResponse {
        resume_token: String::new(),
        event: Some(watch_agents_response::Event::SnapshotEnd(SnapshotEnd {})),
    }
}

/// A watch removal.
pub fn removed(id: &str) -> WatchAgentsResponse {
    WatchAgentsResponse {
        resume_token: String::new(),
        event: Some(watch_agents_response::Event::RemovedAgentId(id.into())),
    }
}

/// The refusal fort-api gives an apply that removes projects without `allow_removals`.
fn removal_refusal(removals: &[(String, String)]) -> Status {
    let detail = ErrorDetail {
        code: ErrorCode::Unspecified.into(),
        message: "this apply removes projects; confirm it with allow_removals".to_owned(),
        reason: "project_removal_not_confirmed".to_owned(),
        field_violations: removals
            .iter()
            .map(|(field, description)| FieldViolation {
                field: field.clone(),
                description: description.clone(),
            })
            .collect(),
        ..ErrorDetail::default()
    };
    status_with(Code::FailedPrecondition, &detail)
}
