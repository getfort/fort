//! `ToolService`'s tool-server RPCs through `router()`: the authz layer, then the handlers over
//! `FakeStore` and a scripted tool host.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_config::DaemonConfig;
use fort_core::identity::{Permission, Scope};
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::policy_ir::{CompilerVersion, IrHash, PolicyIr, ProjectName, ServerName};
use fort_core::runtime::ApplyId;
use fort_core::toolhost::{SpecHash, ToolServerId, ToolServerState, ToolServerStatus};
use fort_core::{ActorRef, BundleHash, EngineId, OrgId, ProjectId, SystemClock, TimestampMs};
use fort_proto::v1::get_tool_logs_response::Part;
use fort_proto::v1::{
    GetToolLogsRequest, GetToolLogsResponse, GetToolServerRequest, GetToolServerResponse,
    ListToolServersRequest, ListToolServersResponse, RestartToolRequest, RestartToolResponse,
};
use fort_store::repos::{BundleRepo, ProjectRepo, ToolServerRepo};
use fort_store::types::{
    CommitApply, Desired, DesiredProject, DesiredToolServer, Page, SealedBlob, StageApply,
    StoredBundle, ToolServerQuery,
};
use fort_testkit::repos::FakeStore;
use fort_toolhost::ToolHostError;
use fort_toolhost::container::{LogLine, LogsQuery};
use fort_toolhost::relay::ActiveIr;
use hyper::body::Body as _;
use prost::Message;
use tonic::body::Body;
use tonic::codegen::http;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::tool::{LineSource, ToolApi, ToolLogs, ToolOps};
use super::tool_logs::{MAX_LINE, chunk, query};
use crate::authz::layer_tests::grpc;
use crate::authz::test_support::{FakeAuthn, FakeAuthz, RecordingSink};
use crate::authz::{RepoScopeLookup, ScopeRepos};
use crate::error::tests::detail_of;
use crate::{ApiDeps, router};

const SECRET: &str = "hunter2-credential";

/// Lines handed out once.
struct Lines(VecDeque<LogLine>);

#[async_trait]
impl LineSource for Lines {
    async fn next(&mut self) -> Option<Result<LogLine, ToolHostError>> {
        self.0.pop_front().map(Ok)
    }
}

/// A scripted tool host.
#[derive(Default)]
struct Ops {
    lines: Mutex<Option<Vec<LogLine>>>,
    restart: Mutex<Option<ToolServerStatus>>,
    restarts: Mutex<Vec<ToolServerId>>,
    /// When set, a restart waits for it.
    hold: Mutex<Option<Arc<tokio::sync::Notify>>>,
}

#[async_trait]
impl ToolOps for Ops {
    async fn view(&self, _: &ToolServerId) -> Option<fort_toolhost::logs::ToolView> {
        None
    }
    async fn failed_startup_logs(
        &self,
        _: &ToolServerId,
        _: LogsQuery,
    ) -> Result<fort_toolhost::logs::FailedStartupLogs, ToolHostError> {
        Ok(fort_toolhost::logs::FailedStartupLogs::Refused(
            fort_toolhost::logs::StartupLogsRefusal::Unavailable,
        ))
    }

    async fn status(&self, _: &ToolServerId) -> Option<ToolServerStatus> {
        None
    }

    async fn logs(&self, _: &ToolServerId, _: LogsQuery) -> Result<ToolLogs, ToolHostError> {
        Ok(match self.lines.lock().unwrap().take() {
            Some(l) => ToolLogs::Lines(Box::new(Lines(l.into()))),
            None => ToolLogs::CredentialsChanged,
        })
    }

    async fn restart(&self, id: &ToolServerId) -> Result<Option<ToolServerStatus>, ToolHostError> {
        self.restarts.lock().unwrap().push(*id);
        let hold = self.hold.lock().unwrap().clone();
        if let Some(h) = hold {
            h.notified().await;
        }
        Ok(self.restart.lock().unwrap().clone())
    }
}

struct NoIr;

impl ActiveIr for NoIr {
    fn active_ir(&self) -> Option<Arc<PolicyIr>> {
        None
    }
}

struct World {
    deps: ApiDeps,
    authz: Arc<FakeAuthz>,
    store: Arc<FakeStore>,
    ops: Arc<Ops>,
}

fn server(project: &str, name: &str, spec_json: &str) -> DesiredToolServer {
    DesiredToolServer {
        project: ProjectName::new(project).unwrap(),
        name: ServerName::new(name).unwrap(),
        image: format!("ghcr.io/acme/ops@sha256:{}", "a".repeat(64))
            .parse()
            .unwrap(),
        spec_json: spec_json.to_owned(),
        spec_version: 1,
        spec_hash: SpecHash::from_bytes([7; 32]),
        desired: Desired::Present,
    }
}

/// Projects `alpha` and `gamma` (callers get `tools:read` there) between `beta` and `zeta`.
#[allow(clippy::too_many_lines, reason = "one apply, then the deps over it")]
async fn world() -> World {
    let store = Arc::new(FakeStore::new());
    let now = TimestampMs::from_millis(1_700_000_000_000);
    let bundle = StoredBundle {
        hash: BundleHash::from_bytes([3; 32]),
        ir_hash: IrHash::from_bytes([3; 32]),
        schema_version: 1,
        ir_version: 1,
        compiler_version: CompilerVersion::new("0.1.0").unwrap(),
        engine_id: EngineId::new("cedar@4.14.0").unwrap(),
        source_tar: vec![3],
        ir_json: "{}".into(),
        cedar_schema: String::new(),
        cedar_policies: String::new(),
        created_at: now,
        created_by: ActorRef::system(),
    };
    let apply_id = ApplyId::from_ulid(ulid::Ulid::from_parts(1, 1));
    let stage = StageApply {
        apply_id,
        org_id: OrgId::default(),
        bundle,
        expected_active: None,
        applied_by: ActorRef::system(),
        request_id: None,
        diff_json: "{}".into(),
        diff_version: 1,
        now,
        step_up_use: None,
    };
    store.stage_apply(stage).await.unwrap();
    let secret_spec = format!(r#"{{"env":{{"TOKEN":"{SECRET}"}}}}"#);
    let servers = vec![
        server("alpha", "a-pager", &secret_spec),
        server("alpha", "a-search", "{}"),
        server("beta", "b-hidden", "{}"),
        server("gamma", "g-logs", "{}"),
        server("zeta", "z-hidden", "{}"),
    ];
    let projects = ["alpha", "beta", "gamma", "zeta"].map(|p| DesiredProject {
        name: ProjectName::new(p).unwrap(),
        desired: Desired::Present,
    });
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let system = StreamId::new("system").unwrap();
    let record = LedgerDraft::new(system, now, Actor::System {}, None, body).unwrap();
    let commit = CommitApply {
        apply_id,
        org_id: OrgId::default(),
        projects: projects.to_vec(),
        agents: Vec::new(),
        tool_servers: servers,
        labels: Vec::new(),
        record,
        now,
    };
    store.commit_apply(commit).await.unwrap();
    let scopes = RepoScopeLookup::new(
        OrgId::default(),
        ScopeRepos {
            projects: store.clone(),
            agents: store.clone(),
            tool_servers: store.clone(),
            approvals: store.clone(),
            step_ups: store.clone(),
            identity: store.clone(),
        },
    );
    let authz = Arc::new(FakeAuthz::default());
    let mut deps = ApiDeps::new(
        Arc::new(DaemonConfig::default()),
        Arc::new(FakeAuthn::default()),
        authz.clone(),
        Arc::new(scopes),
        Arc::new(RecordingSink::default()),
        Arc::new(SystemClock),
    );
    let ops = Arc::new(Ops::default());
    deps.tools = Some(ToolApi::new(
        OrgId::default(),
        store.clone(),
        store.clone(),
        Arc::new(NoIr),
        ops.clone(),
        Arc::new(SystemClock),
    ));
    World {
        deps,
        authz,
        store,
        ops,
    }
}

impl World {
    async fn project(&self, name: &str) -> ProjectId {
        let p = self.store.resolve(&OrgId::default(), name).await.unwrap();
        p.unwrap().id
    }

    async fn id(&self, name: &str) -> ToolServerId {
        let q = ToolServerQuery {
            org: OrgId::default(),
            project: None,
            include_deleted: false,
            page: Page::first(100),
        };
        let rows = ToolServerRepo::list(&*self.store, q).await.unwrap().items;
        rows.into_iter()
            .find(|r| r.name.as_str() == name)
            .unwrap()
            .id
    }

    async fn grant(&self, p: Permission, projects: &[&str]) {
        for name in projects {
            self.authz
                .grant(1, p, Scope::Project(self.project(name).await));
        }
    }

    /// Every message of the response, or its status.
    async fn call<M: Message + Default>(
        &self,
        path: &str,
        req: &impl Message,
    ) -> Result<Vec<M>, Status> {
        let resp = router(&self.deps)
            .oneshot(grpc(path, req, Some("Bearer 1")))
            .await
            .unwrap();
        messages(resp).await
    }

    async fn list(&self, req: ListToolServersRequest) -> Result<ListToolServersResponse, Status> {
        let mut got = self
            .call("/fort.v1.ToolService/ListToolServers", &req)
            .await?;
        Ok(got.remove(0))
    }
}

async fn messages<M: Message + Default>(resp: http::Response<Body>) -> Result<Vec<M>, Status> {
    if let Some(st) = Status::from_header_map(resp.headers()).filter(|s| s.code() != Code::Ok) {
        return Err(st);
    }
    let mut body = resp.into_body();
    let mut bytes = Vec::new();
    let status = loop {
        match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(Ok(f)) => match f.into_trailers() {
                Ok(t) => break Status::from_header_map(&t).unwrap(),
                Err(f) => bytes.extend_from_slice(&f.into_data().unwrap()),
            },
            other => panic!("body ended without trailers: {}", other.is_some()),
        }
    };
    if status.code() != Code::Ok {
        return Err(status);
    }
    let mut out = Vec::new();
    let mut unread = bytes.as_slice();
    while let Some((head, tail)) = unread.split_at_checked(5) {
        let len = u32::from_be_bytes(head[1..5].try_into().unwrap()) as usize;
        let (msg, tail) = tail.split_at(len);
        out.push(M::decode(msg).unwrap());
        unread = tail;
    }
    Ok(out)
}

fn names(r: &ListToolServersResponse) -> Vec<&str> {
    r.tool_servers.iter().map(|t| t.name.as_str()).collect()
}

// contract: API-004 (a list returns only the caller's projects' tool servers, filtered before
// paging: pages of one walk them with no empty page, and the last carries no token)
#[tokio::test]
async fn api_004_list_tool_servers_scoped() {
    let w = world().await;
    w.grant(Permission::ToolsRead, &["alpha", "gamma"]).await;
    let all = w.list(ListToolServersRequest::default()).await.unwrap();
    assert_eq!(names(&all), ["a-pager", "a-search", "g-logs"]);
    assert!(all.next_page_token.is_empty());
    let mut paged = Vec::new();
    let mut req = ListToolServersRequest {
        page_size: 1,
        ..ListToolServersRequest::default()
    };
    loop {
        let page = w.list(req.clone()).await.unwrap();
        assert_eq!(page.tool_servers.len(), 1, "no empty page");
        paged.push(page.tool_servers[0].name.clone());
        if page.next_page_token.is_empty() {
            break;
        }
        req.page_token = page.next_page_token;
    }
    assert_eq!(paged, ["a-pager", "a-search", "g-logs"]);
    let gamma = w.list(ListToolServersRequest {
        project: "gamma".into(),
        ..ListToolServersRequest::default()
    });
    assert_eq!(names(&gamma.await.unwrap()), ["g-logs"]);
    w.authz.grant(1, Permission::ToolsRead, Scope::Global);
    let every = w.list(ListToolServersRequest::default()).await.unwrap();
    assert_eq!(
        names(&every),
        ["a-pager", "a-search", "b-hidden", "g-logs", "z-hidden"]
    );
}

// contract: API-002 (no ToolServer field and no error carries a spec's values, a relay token or
// a credential)
#[tokio::test]
async fn api_002_tool_server_fields_have_no_secrets() {
    let w = world().await;
    w.grant(Permission::ToolsRead, &["alpha"]).await;
    w.grant(Permission::ToolsManage, &["alpha"]).await;
    let id = w.id("a-pager").await;
    let token = SealedBlob {
        nonce: vec![9; 12],
        ciphertext: b"relay-token-bytes".to_vec(),
        kek_id: "k".into(),
    };
    w.store
        .set_relay_token(&id, &token, TimestampMs::from_millis(1))
        .await
        .unwrap();
    let got: Vec<GetToolServerResponse> = w
        .call(
            "/fort.v1.ToolService/GetToolServer",
            &GetToolServerRequest {
                tool_server_id: id.to_string(),
            },
        )
        .await
        .unwrap();
    let t = got[0].tool_server.clone().unwrap();
    assert_eq!(
        (t.relay_path.as_str(), t.state_reason.as_str()),
        ("/tools/a-pager/mcp", "")
    );
    let listed = w.list(ListToolServersRequest::default()).await.unwrap();
    let logs = GetToolLogsRequest {
        tool_server_id: id.to_string(),
        ..GetToolLogsRequest::default()
    };
    let refused = w
        .call::<GetToolLogsResponse>("/fort.v1.ToolService/GetToolLogs", &logs)
        .await
        .unwrap_err();
    assert_eq!(refused.code(), Code::FailedPrecondition);
    assert_eq!(detail_of(&refused).reason, "credentials_changed");
    let shown = format!(
        "{got:?} {listed:?} {} {:?}",
        refused.message(),
        detail_of(&refused)
    );
    for leak in [SECRET, "relay-token-bytes", "TOKEN", "env"] {
        assert!(!shown.contains(leak), "{leak} leaked");
    }
}

fn text(m: &GetToolLogsResponse) -> String {
    match &m.part {
        Some(Part::Chunk(c)) => String::from_utf8(c.clone()).unwrap(),
        other => panic!("not a chunk: {other:?}"),
    }
}

// GetToolLogs: one chunk per line with its stream, a long line cut on a character boundary, the
// default tail, and a call that does not follow stops at 4 MiB.
#[tokio::test]
async fn get_tool_logs_truncates_and_tails() {
    let long = "é".repeat(MAX_LINE); // two bytes each: the cut falls inside one
    let cut = chunk(&LogLine {
        stderr: true,
        line: long.clone(),
    });
    let cut = String::from_utf8(cut).unwrap();
    assert!(cut.starts_with("stderr: é") && cut.ends_with("…[truncated]\n"));
    assert!(cut.len() <= "stderr: ".len() + MAX_LINE + "…[truncated]\n".len());
    let q = query(&GetToolLogsRequest::default(), &SystemClock);
    assert_eq!((q.tail, q.follow), (Some(1_000), false));
    let q = query(
        &GetToolLogsRequest {
            tail_lines: 50_000,
            ..GetToolLogsRequest::default()
        },
        &SystemClock,
    );
    assert_eq!(q.tail, Some(10_000));
    let w = world().await;
    w.grant(Permission::ToolsManage, &["alpha"]).await;
    let id = w.id("a-pager").await;
    let line = |s: &str| LogLine {
        stderr: false,
        line: s.to_owned(),
    };
    let many: Vec<LogLine> = std::iter::once(line("first"))
        .chain(std::iter::repeat_with(|| line(&"x".repeat(MAX_LINE))).take(300))
        .collect();
    *w.ops.lines.lock().unwrap() = Some(many);
    let req = GetToolLogsRequest {
        tool_server_id: id.to_string(),
        ..GetToolLogsRequest::default()
    };
    let got: Vec<GetToolLogsResponse> = w
        .call("/fort.v1.ToolService/GetToolLogs", &req)
        .await
        .unwrap();
    assert_eq!(text(&got[0]), "stdout: first\n");
    let sent: usize = got.iter().map(|m| text(m).len()).sum();
    assert!(
        sent <= crate::RESPONSE_LIMIT && got.len() < 301,
        "stopped at 4 MiB: {sent}"
    );
}

// A filter the layer allowed but that now names a project outside the caller's set (removed
// and re-created under the same name) is refused by the handler too.
#[tokio::test]
async fn list_filter_rechecked_against_the_callers_set() {
    use fort_core::identity::ProjectSet;
    use fort_proto::v1::tool_service_server::ToolService as _;

    use crate::authz::{CallContext, METHOD_RULES, ResolvedScope, Transport};
    let w = world().await;
    let rule = METHOD_RULES
        .iter()
        .find(|r| r.path == "/fort.v1.ToolService/ListToolServers")
        .unwrap();
    let mut req = tonic::Request::new(ListToolServersRequest {
        project: "alpha".into(),
        ..ListToolServersRequest::default()
    });
    req.extensions_mut().insert(CallContext {
        caller: None,
        rule,
        scope: ResolvedScope::List(ProjectSet::Some([w.project("gamma").await].into())),
        trace_id: ulid::Ulid::nil(),
        transport: Transport::Tcp {
            peer: "127.0.0.1:40000".parse().unwrap(),
        },
    });
    let api = super::tool::ToolServiceApi::new(
        w.deps.tools.clone(),
        None,
        w.deps.scopes.clone(),
        None,
        crate::Drain::default(),
    );
    let refused = api.list_tool_servers(req).await.unwrap_err();
    assert_eq!(refused.code(), Code::PermissionDenied);
}

// A cursor with a valid envelope but a store token the client altered is PAGE_TOKEN_INVALID,
// not INTERNAL.
#[tokio::test]
async fn list_altered_store_token_is_page_token_invalid() {
    use crate::authz::decode::fingerprint;
    use crate::pagination::PageCursor;
    let w = world().await;
    w.authz.grant(1, Permission::ToolsRead, Scope::Global);
    let req = ListToolServersRequest::default();
    let fp = fingerprint("fort.v1.ListToolServersRequest", &req.encode_to_vec()).unwrap();
    let cursor = PageCursor {
        method: "/fort.v1.ToolService/ListToolServers".into(),
        fingerprint: fp,
        last_key: "*|not-a-store-token".into(),
    };
    let req = ListToolServersRequest {
        page_token: cursor.encode(),
        ..req
    };
    let st = w.list(req).await.unwrap_err();
    assert_eq!(st.code(), Code::InvalidArgument);
    assert_eq!(
        detail_of(&st).code,
        fort_proto::v1::ErrorCode::PageTokenInvalid as i32
    );
}

#[path = "tool_restart_tests.rs"]
mod restart;

#[path = "tool_secrets_tests.rs"]
mod secrets;

#[path = "tool_tests/startup.rs"]
mod startup;
#[path = "tool_tests/startup_host.rs"]
mod startup_host;
