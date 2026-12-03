//! `ProjectService` through `router()`, and the agent fixtures `agent_tests` shares: store
//! applies with real `AgentIr` specs, sandbox links, state changes and a `WatchAgents` reader.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fort_core::identity::{Permission, Scope};
use fort_core::ledger::payload::AgentChange;
use fort_core::policy_ir::{
    AgentIr, AgentKey, AgentName, CompilerVersion, IrHash, ProjectName, ServerName, ToolAccessIr,
};
use fort_core::provider::ProviderProfiles as _;
use fort_core::runtime::{ApplyId, IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::{
    ActorRef, AgentId, BundleHash, EngineId, OrgId, ProjectId, SandboxId, TimestampMs,
};
use fort_proto::v1::{
    GetProjectRequest, GetProjectResponse, ListProjectsRequest, ListProjectsResponse,
    WatchAgentsRequest, WatchAgentsResponse,
};
use fort_store::repos::{AgentRepo, BundleRepo, ProjectRepo, SandboxMapRepo};
use fort_store::types::{
    AgentQuery, AgentStatus, AgentTransition, BeginGeneration, CommitApply, Desired, DesiredAgent,
    DesiredProject, LinkSandbox, Page, StageApply, StoredBundle,
};
use fort_testkit::repos::FakeStore;
use fort_warden_policy::source::layout::BundleSource;
use fort_warden_policy::{CompileEnv, ReferenceEngine, compile};
use hyper::body::Body as _;
use prost::Message;
use tonic::body::Body;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::test_world::{FakeProfiles, World, projects, tar, with_agent, world};
use crate::authz::layer_tests::grpc;
use crate::router;

pub(super) const NOW: TimestampMs = TimestampMs::from_millis(1_700_000_000_000);
pub(super) const HASHES: IntentHashes = IntentHashes {
    static_hash: [1; 32],
    network_hash: [2; 32],
    intent_hash: [0xab; 32],
};

/// A real `AgentIr` of `project/name` as JSON: compiled once, re-keyed, with one provider and
/// one tool server.
pub(super) fn spec(project: &str, name: &str) -> String {
    static IR: OnceLock<AgentIr> = OnceLock::new();
    let base = IR.get_or_init(|| {
        let env = CompileEnv {
            engine: Arc::new(ReferenceEngine),
            provider_hosts: FakeProfiles.shipped_hosts(),
            provider_env_names: FakeProfiles.shipped_env_names(),
            server: None,
            allow_reserved_projects: false,
        };
        let files = with_agent(projects(&["p"]), "p", "a", "");
        let ir = compile(&BundleSource::Tar(tar(&files)), &env).unwrap().ir;
        ir.projects
            .values()
            .next()
            .unwrap()
            .agents
            .values()
            .next()
            .unwrap()
            .clone()
    });
    let mut ir = base.clone();
    ir.key = AgentKey {
        project: ProjectName::new(project).unwrap(),
        agent: AgentName::new(name).unwrap(),
    };
    ir.runtime.agent = ir.key.clone();
    ir.runtime.providers.insert("anthropic".parse().unwrap());
    let server = ServerName::new("search").unwrap();
    let access = ToolAccessIr {
        server: server.clone(),
        methods: BTreeSet::new(),
        rules: Vec::new(),
    };
    ir.tool_access.insert(server, access);
    serde_json::to_string(&ir).unwrap()
}

/// Applies a bundle through the store: these projects and these new agents; its hash.
#[allow(
    clippy::too_many_lines,
    reason = "one stage and one commit, spelled out"
)]
pub(super) async fn apply(store: &FakeStore, ps: &[&str], agents: &[(&str, &str)]) -> BundleHash {
    let org = OrgId::default();
    let mut raw = [0u8; 32];
    raw[..16].copy_from_slice(&ulid::Ulid::generate().to_bytes());
    let hash = BundleHash::from_bytes(raw);
    let bundle = StoredBundle {
        hash,
        ir_hash: IrHash::from_bytes(raw),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![1],
        ir_json: "{}".into(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: NOW,
        created_by: ActorRef::system(),
    };
    let apply_id = ApplyId::from_ulid(ulid::Ulid::generate());
    let expected_active = store.active(&org).await.unwrap().map(|a| a.bundle_hash);
    let stage = StageApply {
        apply_id,
        org_id: org.clone(),
        bundle,
        expected_active,
        applied_by: ActorRef::system(),
        request_id: None,
        diff_json: "{}".into(),
        diff_version: 1,
        now: NOW,
        step_up_use: None,
    };
    store.stage_apply(stage).await.unwrap();
    let projects = ps.iter().map(|p| DesiredProject {
        name: ProjectName::new(*p).unwrap(),
        desired: Desired::Present,
    });
    let agents = agents.iter().map(|(p, a)| DesiredAgent {
        key: AgentKey {
            project: ProjectName::new(*p).unwrap(),
            agent: AgentName::new(*a).unwrap(),
        },
        image: format!("ghcr.io/acme/{a}@sha256:{}", "2".repeat(64))
            .parse()
            .unwrap(),
        spec_json: spec(p, a),
        spec_version: 1,
        hashes: HASHES,
        change: Some(AgentChange::Added),
        sections: Vec::new(),
    });
    let record = super::test_world::system_draft(NOW);
    let commit = CommitApply {
        apply_id,
        org_id: org,
        projects: projects.collect(),
        agents: agents.collect(),
        tool_servers: Vec::new(),
        labels: Vec::new(),
        record,
        now: NOW,
    };
    store.commit_apply(commit).await.unwrap();
    hash
}

pub(super) async fn project_id(store: &FakeStore, name: &str) -> ProjectId {
    store
        .resolve(&OrgId::default(), name)
        .await
        .unwrap()
        .unwrap()
        .id
}

pub(super) async fn agent_id(store: &FakeStore, project: &str, name: &str) -> AgentId {
    let mut page = Page::first(500);
    loop {
        let q = AgentQuery {
            org: OrgId::default(),
            project: Some(project_id(store, project).await),
            status: None,
            include_deleted: false,
            page: page.clone(),
        };
        let rows = AgentRepo::list(store, q).await.unwrap();
        if let Some(r) = rows.items.iter().find(|r| r.agent.name.as_str() == name) {
            return r.agent.id;
        }
        page.after = Some(rows.next.unwrap());
    }
}

/// Grants caller 1 `perm` on each named project.
pub(super) async fn grant(w: &World, perm: Permission, ps: &[&str]) {
    for p in ps {
        w.authz
            .grant(1, perm, Scope::Project(project_id(&w.store, p).await));
    }
}

/// Moves agent `id` to `status` with `restarts`, as the reconciler does.
pub(super) async fn set_status(store: &FakeStore, id: AgentId, status: AgentStatus, restarts: u32) {
    let rec = AgentRepo::get(store, id).await.unwrap().unwrap();
    let t = AgentTransition {
        id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        status,
        status_reason: String::new(),
        failure_count: 0,
        failure_window_start: None,
        next_attempt_at: None,
        restart_request: None,
        last_restart_count: restarts,
        stable_restart_count: None,
        stable_since: None,
        read_restart: rec.restart_request.as_ref().map(|r| r.request_id),
        read_deployment: None,
        now: TimestampMs::from_millis(NOW.as_millis() + 1_000),
    };
    store.transition(t).await.unwrap();
}

/// Creates and links a running sandbox `sid` (also its name: lowercase letters and digits) for
/// agent `id`.
pub(super) async fn run_sandbox(store: &FakeStore, id: AgentId, bundle: BundleHash, sid: &str) {
    let rec = AgentRepo::get(store, id).await.unwrap().unwrap();
    let name = SandboxName::new(sid).unwrap();
    let begin = BeginGeneration {
        id,
        expected_status: rec.status,
        expected_generation: rec.generation,
        op: OpId::from_random(ulid::Ulid::generate().to_bytes()),
        target: name.clone(),
        payload_digest: [0; 32],
        now: NOW,
    };
    let (rec, op) = store.begin_generation(begin).await.unwrap();
    let link = LinkSandbox {
        sandbox_id: SandboxId::new(sid).unwrap(),
        agent_id: id,
        generation: rec.generation.unwrap(),
        name,
        workspace: WorkspaceRef::new(rec.agent.project_name.as_str()).unwrap(),
        bundle_hash: bundle,
        hashes: HASHES,
        op: op.id,
        adopted: false,
        agent_status: AgentStatus::Running,
        now: NOW,
    };
    store.link(link).await.unwrap();
}

/// An open `WatchAgents` stream, read one message at a time.
pub(super) struct Watch {
    body: Body,
    buf: Vec<u8>,
}

impl Watch {
    /// Opens a watch as caller 1.
    pub(super) async fn open(w: &World, req: &WatchAgentsRequest) -> Result<Self, Status> {
        let path = "/fort.v1.AgentService/WatchAgents";
        let resp = router(&w.deps)
            .oneshot(grpc(path, req, Some("Bearer 1")))
            .await
            .unwrap();
        if let Some(st) = Status::from_header_map(resp.headers()).filter(|s| s.code() != Code::Ok) {
            return Err(st);
        }
        Ok(Self {
            body: resp.into_body(),
            buf: Vec::new(),
        })
    }

    /// The next message within `wait`, skipping heartbeats; `None` when nothing came.
    pub(super) async fn within(&mut self, wait: Duration) -> Option<WatchAgentsResponse> {
        tokio::time::timeout(wait, async {
            loop {
                if let Some((head, tail)) = self.buf.split_at_checked(5) {
                    let len = u32::from_be_bytes(head[1..5].try_into().unwrap()) as usize;
                    if tail.len() >= len {
                        let m = WatchAgentsResponse::decode(&tail[..len]).unwrap();
                        self.buf.drain(..5 + len);
                        if !matches!(m.event, Some(Event::Heartbeat(_))) {
                            return m;
                        }
                        continue;
                    }
                }
                let body = &mut self.body;
                match std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
                    Some(Ok(f)) => match f.into_data() {
                        Ok(d) => self.buf.extend_from_slice(&d),
                        Err(t) => panic!("stream ended: {:?}", t.into_trailers().ok()),
                    },
                    other => panic!("stream ended: {}", other.is_some()),
                }
            }
        })
        .await
        .ok()
    }

    /// The next message (a short wait).
    pub(super) async fn next(&mut self) -> WatchAgentsResponse {
        self.within(Duration::from_secs(3))
            .await
            .expect("a message")
    }

    /// The stream's closing status, skipping any messages before it.
    pub(super) async fn ended(&mut self) -> Status {
        let body = &mut self.body;
        loop {
            let f = std::future::poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await;
            if let Ok(t) = f.expect("trailers").unwrap().into_trailers() {
                return Status::from_header_map(&t).expect("a status");
            }
        }
    }

    /// Nothing arrives for a while.
    pub(super) async fn quiet(&mut self) -> bool {
        self.within(Duration::from_millis(300)).await.is_none()
    }
}

pub(super) use fort_proto::v1::watch_agents_response::Event;

/// Three projects (`alpha`, `beta`, `gamma`), two agents in `alpha`, one in `beta`.
async fn three(w: &World) {
    let ps = ["alpha", "beta", "gamma"];
    apply(
        &w.store,
        &ps,
        &[("alpha", "a1"), ("alpha", "a2"), ("beta", "b1")],
    )
    .await;
}

// GetProject is PROJECT-scoped: the layer's target is served exactly, with its counts.
#[tokio::test]
async fn get_project_authorised_by_target_scope() {
    let w = world();
    three(&w).await;
    grant(&w, Permission::ProjectsRead, &["alpha"]).await;
    let path = "/fort.v1.ProjectService/GetProject";
    let req = GetProjectRequest {
        project: "alpha".into(),
    };
    let got: GetProjectResponse = w.unary(path, &req).await.unwrap();
    let p = got.project.unwrap();
    assert_eq!((p.name.as_str(), p.workspace.as_str()), ("alpha", "alpha"));
    assert_eq!((p.agent_count, p.tool_server_count), (2, 0));
    assert_eq!(p.id, project_id(&w.store, "alpha").await.to_string());
    let req = GetProjectRequest {
        project: "beta".into(),
    };
    let denied = w.unary::<GetProjectResponse>(path, &req).await.unwrap_err();
    assert_eq!(denied.code(), Code::PermissionDenied);
}

// API-004: a list shows only the caller's projects.
// contract: API-004
#[tokio::test]
async fn list_projects_scoped() {
    let w = world();
    three(&w).await;
    grant(&w, Permission::ProjectsRead, &["alpha", "gamma"]).await;
    let path = "/fort.v1.ProjectService/ListProjects";
    let got: ListProjectsResponse = w
        .unary(path, &ListProjectsRequest::default())
        .await
        .unwrap();
    let names: Vec<_> = got.projects.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(names, ["alpha", "gamma"]);
    assert_eq!(got.projects[0].agent_count, 2);
    assert!(got.next_page_token.is_empty());
}

// A page ends only on a store page boundary, so a filtered row is never skipped; a token from
// another filter is refused.
#[tokio::test]
async fn list_projects_page_boundary_skips_nothing() {
    let w = world();
    apply(&w.store, &["p1", "p2", "p3", "p4", "p5"], &[]).await;
    grant(&w, Permission::ProjectsRead, &["p1", "p3", "p4", "p5"]).await;
    let path = "/fort.v1.ProjectService/ListProjects";
    let mut req = ListProjectsRequest {
        page_size: 2,
        ..ListProjectsRequest::default()
    };
    let mut names = Vec::new();
    loop {
        let got: ListProjectsResponse = w.unary(path, &req).await.unwrap();
        assert!(got.projects.len() <= 2);
        names.extend(got.projects.into_iter().map(|p| p.name));
        if got.next_page_token.is_empty() {
            break;
        }
        req.page_token = got.next_page_token;
    }
    assert_eq!(names, ["p1", "p3", "p4", "p5"]);
    let first: ListProjectsResponse = w
        .unary(
            path,
            &ListProjectsRequest {
                page_size: 2,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let other = ListProjectsRequest {
        page_size: 2,
        page_token: first.next_page_token,
        include_deleted: true,
    };
    let err = w
        .unary::<ListProjectsResponse>(path, &other)
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);
}

/// `SandboxMapRepo` ends a sandbox (re-exported for `agent_tests`).
pub(super) async fn end_sandbox(store: &FakeStore, sid: &str) {
    store.end(&SandboxId::new(sid).unwrap(), NOW).await.unwrap();
}
