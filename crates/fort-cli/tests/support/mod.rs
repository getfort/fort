//! A fake Fort API over TLS (leaf + CA chain, as fortd serves it) and a CLI runner with an
//! injected context. The testkit's fake API is M11a's; these tests need System, M13b's Policy,
//! Project, Agent and Tool fakes in `control`, and M13c's Approval, Ledger, Provider and
//! Identity fakes in `admin`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, dead_code)]

use std::io::Cursor;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

pub mod admin;
pub mod control;

use fort_cli::{Ctx, Sink};
use fort_core::SystemClock;
use fort_proto::v1::agent_service_server::AgentServiceServer;
use fort_proto::v1::approval_service_server::ApprovalServiceServer;
use fort_proto::v1::identity_service_server::IdentityServiceServer;
use fort_proto::v1::ledger_service_server::LedgerServiceServer;
use fort_proto::v1::policy_service_server::PolicyServiceServer;
use fort_proto::v1::project_service_server::ProjectServiceServer;
use fort_proto::v1::provider_service_server::ProviderServiceServer;
use fort_proto::v1::system_service_server::{SystemService, SystemServiceServer};
use fort_proto::v1::tool_service_server::ToolServiceServer;
use fort_proto::v1::*;
use prost::Message as _;
use tonic::transport::{Identity, Server, ServerTlsConfig};
use tonic::{Code, Request, Response, Status};

pub const PRINCIPAL: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH";
pub const TOKEN: &str = "arc_pat_abcdefghij_abcdefghijklmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyz";

/// What the fake answers and what it saw.
#[derive(Default)]
pub struct State {
    /// RPC names in call order.
    pub calls: Vec<String>,
    /// `authorization` values seen, per call.
    pub bearers: Vec<String>,
    /// `GetAuthConfig`'s issuers.
    pub issuers: Vec<AuthIssuer>,
    /// `WhoAmI` answers `PERMISSION_DENIED`.
    pub whoami_fails: bool,
    /// How many `WhoAmI` calls answer `TOKEN_EXPIRED` before succeeding (`u32::MAX`: always).
    pub expire: u32,
    /// `WhoAmI` waits this long before answering.
    pub whoami_delay: Option<std::time::Duration>,
    /// `WhoAmI`'s effective permissions.
    pub whoami_permissions: Vec<fort_proto::v1::EffectivePermission>,
    /// M13b's script.
    pub ctl: control::Ctl,
    /// M13c's script.
    pub adm: admin::Adm,
}

#[derive(Clone)]
pub struct FakeApi(pub Arc<Mutex<State>>);

impl FakeApi {
    fn record<T>(&self, name: &str, req: &Request<T>) {
        let mut s = self.0.lock().unwrap();
        s.calls.push(name.to_owned());
        let auth = req
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        s.bearers.push(auth);
    }
}

/// fort-api's error envelope: `google.rpc.Status` with an `Any(fort.v1.ErrorDetail)`.
pub fn api_status(code: Code, ec: ErrorCode, message: &str) -> Status {
    let detail = ErrorDetail {
        code: ec.into(),
        message: message.to_owned(),
        ..ErrorDetail::default()
    };
    status_with(code, &detail)
}

/// A status carrying `detail` as fort-api packs it.
pub fn status_with(code: Code, detail: &ErrorDetail) -> Status {
    let message = detail.message.as_str();
    let rpc = tonic_types::pb::Status {
        code: code as i32,
        message: message.to_owned(),
        details: vec![prost_types::Any {
            type_url: "type.googleapis.com/fort.v1.ErrorDetail".to_owned(),
            value: detail.encode_to_vec(),
        }],
    };
    Status::with_details(code, message, rpc.encode_to_vec().into())
}

#[tonic::async_trait]
impl SystemService for FakeApi {
    async fn health(&self, r: Request<HealthRequest>) -> Result<Response<HealthResponse>, Status> {
        self.record("Health", &r);
        Ok(Response::new(HealthResponse {
            status: ServingStatus::Serving.into(),
            version: "0.1.0".into(),
            boot_id: String::new(),
        }))
    }
    async fn get_auth_config(
        &self,
        r: Request<GetAuthConfigRequest>,
    ) -> Result<Response<GetAuthConfigResponse>, Status> {
        self.record("GetAuthConfig", &r);
        let issuers = self.0.lock().unwrap().issuers.clone();
        Ok(Response::new(GetAuthConfigResponse { issuers }))
    }
    async fn get_runtime_info(
        &self,
        r: Request<GetRuntimeInfoRequest>,
    ) -> Result<Response<GetRuntimeInfoResponse>, Status> {
        self.record("GetRuntimeInfo", &r);
        Ok(Response::new(GetRuntimeInfoResponse {
            connected: true,
            governed: true,
            ..GetRuntimeInfoResponse::default()
        }))
    }
    async fn get_stats(
        &self,
        r: Request<GetStatsRequest>,
    ) -> Result<Response<GetStatsResponse>, Status> {
        self.record("GetStats", &r);
        Ok(Response::new(GetStatsResponse {
            approvals_pending: 2,
            ..GetStatsResponse::default()
        }))
    }
    async fn run_probe(
        &self,
        _: Request<RunProbeRequest>,
    ) -> Result<Response<RunProbeResponse>, Status> {
        Err(Status::unimplemented(""))
    }
}

impl FakeApi {
    fn who_am_i_scripted(
        &self,
        r: &Request<WhoAmIRequest>,
    ) -> Result<Response<WhoAmIResponse>, Status> {
        self.record("WhoAmI", r);
        let mut s = self.0.lock().unwrap();
        if s.whoami_fails {
            return Err(api_status(
                Code::PermissionDenied,
                ErrorCode::PermissionDenied,
                "permission denied",
            ));
        }
        if s.expire > 0 {
            s.expire = s.expire.saturating_sub(u32::from(s.expire != u32::MAX));
            return Err(api_status(
                Code::Unauthenticated,
                ErrorCode::TokenExpired,
                "token expired",
            ));
        }
        Ok(Response::new(WhoAmIResponse {
            principal: Some(Principal {
                id: PRINCIPAL.into(),
                display: "Ada".into(),
                ..Principal::default()
            }),
            effective_permissions: s.whoami_permissions.clone(),
            ..WhoAmIResponse::default()
        }))
    }
}

/// A running fake with its own CA.
pub struct Fake {
    pub addr: SocketAddr,
    pub ca_der: Vec<u8>,
    pub api: FakeApi,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fake {
    /// Starts a fake whose TLS chain is `[leaf, ca]` (or the leaf alone with `leaf_only`).
    pub async fn start(leaf_only: bool) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
            .and_then(|p| p.signed_by(&leaf_key, &ca))
            .unwrap();
        let chain = if leaf_only {
            leaf.pem()
        } else {
            format!("{}{}", leaf.pem(), ca.pem())
        };
        let identity = Identity::from_pem(chain, leaf_key.serialize_pem());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let api = FakeApi(Arc::new(Mutex::new(State::default())));
        let router = Server::builder()
            .tls_config(ServerTlsConfig::new().identity(identity))
            .unwrap()
            .add_service(SystemServiceServer::new(api.clone()))
            .add_service(IdentityServiceServer::new(api.clone()))
            .add_service(PolicyServiceServer::new(api.clone()))
            .add_service(ProjectServiceServer::new(api.clone()))
            .add_service(AgentServiceServer::new(api.clone()))
            .add_service(ToolServiceServer::new(api.clone()))
            .add_service(ApprovalServiceServer::new(api.clone()))
            .add_service(LedgerServiceServer::new(api.clone()))
            .add_service(ProviderServiceServer::new(api.clone()));
        let incoming = tonic::transport::server::TcpIncoming::from(listener);
        let task = tokio::spawn(async move {
            let _ = router.serve_with_incoming(incoming).await;
        });
        Self {
            addr,
            ca_der: ca.der().to_vec(),
            api,
            task,
        }
    }

    pub fn server(&self) -> String {
        self.addr.to_string()
    }

    pub fn calls(&self) -> Vec<String> {
        self.api.0.lock().unwrap().calls.clone()
    }

    pub fn bearers(&self) -> Vec<String> {
        self.api.0.lock().unwrap().bearers.clone()
    }

    /// Edits or reads the M13b script.
    pub fn ctl<R>(&self, f: impl FnOnce(&mut control::Ctl) -> R) -> R {
        f(&mut self.api.0.lock().unwrap().ctl)
    }

    /// Edits or reads the M13c script.
    pub fn adm<R>(&self, f: impl FnOnce(&mut admin::Adm) -> R) -> R {
        f(&mut self.api.0.lock().unwrap().adm)
    }

    /// A fake with a signed-in context in `dir` (`--server` given once at login).
    pub async fn signed_in(dir: &std::path::Path) -> Self {
        let fake = Self::start(false).await;
        let login = format!("--server {} login --token-stdin", fake.server());
        let r = run(dir, &login, TOKEN, None).await;
        assert_eq!(r.code, 0, "{}", r.err);
        fake.api.0.lock().unwrap().calls.clear();
        fake
    }
}

/// Sets `project` as the default of the signed-in context in `dir`.
pub fn set_context_project(dir: &std::path::Path, project: &str) {
    let file = dir.join("config.toml");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("[contexts.default]"), "{text}");
    let text = text.replace(
        "[contexts.default]",
        &format!("[contexts.default]\nproject = \"{project}\""),
    );
    std::fs::write(&file, text).unwrap();
}

/// A schema example policy repository of `fort-warden-policy` (`a`: project `sre`; `b`:
/// project `support`).
pub fn example(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fort-warden-policy/tests/vectors/schema/examples")
        .join(name)
}

/// A fresh directory next to a fresh config directory.
pub fn scratch(name: &str) -> PathBuf {
    config_dir().with_file_name(name)
}

pub fn copy(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

/// A copy of example `name` with `find` replaced by `to` in `file`.
pub fn edited(name: &str, file: &str, find: &str, to: &str) -> PathBuf {
    let dir = scratch("repo");
    copy(&example(name), &dir);
    let path = dir.join(file);
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.matches(find).count(), 1, "`{find}` in {file}");
    std::fs::write(&path, text.replace(find, to)).unwrap();
    dir
}

pub const AGENT: &str = "projects/sre/agents/sre-agent.yaml";

/// A fresh, not yet created CLI config directory.
pub fn config_dir() -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let base = std::env::temp_dir().join(format!(
        "fort-cli-test-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    base.join("fort")
}

/// One CLI run's result.
pub struct Run {
    pub code: u8,
    pub out: String,
    pub err: String,
}

/// Runs `fort <line>` against `dir`, with `stdin` and `FORT_TOKEN`.
pub async fn run(dir: &std::path::Path, line: &str, stdin: &str, fort_token: Option<&str>) -> Run {
    run_with(dir, line, stdin, fort_token, false).await
}

/// A stdout that fails every write (a closed pipe, a full disk).
struct Broken;

impl std::io::Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("broken"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("broken"))
    }
}

/// [`run`] with a stdout that fails every write.
pub async fn run_broken_stdout(dir: &std::path::Path, line: &str) -> Run {
    let err = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (o, e): (Sink, Sink) = (Arc::new(Mutex::new(Broken)), err.clone());
    let ctx = ctx(dir, "", None, o, e);
    let args = std::iter::once("fort").chain(line.split_whitespace());
    let code = fort_cli::run_args(args, &ctx).await;
    let err = String::from_utf8(err.lock().unwrap().clone()).unwrap();
    Run {
        code,
        out: String::new(),
        err,
    }
}

/// [`run`] with stdout taken for a terminal.
pub async fn run_tty(dir: &std::path::Path, line: &str) -> Run {
    run_with(dir, line, "", None, true).await
}

async fn run_with(
    dir: &std::path::Path,
    line: &str,
    stdin: &str,
    fort_token: Option<&str>,
    is_tty: bool,
) -> Run {
    let out = Arc::new(Mutex::new(Vec::<u8>::new()));
    let err = Arc::new(Mutex::new(Vec::<u8>::new()));
    let (o, e): (Sink, Sink) = (out.clone(), err.clone());
    let mut ctx = ctx(dir, stdin, fort_token, o, e);
    ctx.is_tty = is_tty;
    let args = std::iter::once("fort").chain(line.split_whitespace());
    let code = fort_cli::run_args(args, &ctx).await;
    let text = |b: &Arc<Mutex<Vec<u8>>>| String::from_utf8(b.lock().unwrap().clone()).unwrap();
    Run {
        code,
        out: text(&out),
        err: text(&err),
    }
}

/// A context for `dir` writing to `out` and `err`.
pub fn ctx(
    dir: &std::path::Path,
    stdin: &str,
    fort_token: Option<&str>,
    out: Sink,
    err: Sink,
) -> Ctx {
    Ctx {
        config_dir: Some(dir.to_path_buf()),
        fort_token: fort_token.map(str::to_owned),
        stdin: Mutex::new(Box::new(Cursor::new(stdin.as_bytes().to_vec()))),
        out,
        err,
        is_tty: false,
        stdin_tty: false,
        clock: Arc::new(SystemClock),
        admin_socket: dir.join("admin.sock"),
        browser: false,
    }
}
