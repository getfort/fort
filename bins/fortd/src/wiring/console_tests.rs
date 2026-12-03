// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::time::Duration;

use async_trait::async_trait;
use fort_api::ApiError;
use fort_api::authz::ScopeLookup;
use fort_authn::{AuthnError, RequestCredentials};
use fort_config::auth::AuthConfig;
use fort_core::clock::SystemClock;
use fort_core::identity::{
    AuthVia, AuthzTarget, BindingId, Caller, CallerPrincipal, IssuerName, Permission,
    PermissionCheck, PrincipalId, PrincipalKind, ProjectSet, Scope,
};
use fort_core::ledger::LedgerError;
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentId, ApprovalId, ChallengeId, ProjectId};
use fort_proto::v1::WhoAmIRequest;
use fort_testkit::{FakeLedger, TestClock};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tonic::codegen::http;
use tower::ServiceExt as _;

use super::*;

/// "Bearer good" is a principal; "Bearer slow" takes 3 s; anything else is refused.
struct Authn;

#[async_trait]
impl Authenticator for Authn {
    async fn authenticate(&self, req: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        let RequestCredentials::Bearer { header, .. } = req else {
            return Err(AuthnError::Missing);
        };
        if *header == "Bearer slow" {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        if *header != "Bearer good" && *header != "Bearer slow" {
            return Err(AuthnError::Missing);
        }
        Ok(Caller {
            principal: CallerPrincipal::Principal {
                id: PrincipalId::from_ulid(ulid::Ulid::nil()),
                kind: PrincipalKind::User,
            },
            via: AuthVia::Oidc {
                issuer: IssuerName::new("corp").unwrap(),
            },
            groups: Vec::new(),
            credential_expires_at: None,
        })
    }
}

struct AllowAll;

impl PermissionCheck for AllowAll {
    fn check(&self, _: &Caller, _: Permission, _: AuthzTarget) -> bool {
        true
    }

    fn allowed_projects(&self, _: &Caller, _: Permission) -> ProjectSet {
        ProjectSet::Some(std::collections::BTreeSet::new())
    }
}

struct NoScopes;

#[async_trait]
impl ScopeLookup for NoScopes {
    async fn project(&self, _: &str) -> Result<Option<ProjectId>, ApiError> {
        Ok(None)
    }
    async fn agent(&self, _: AgentId) -> Result<Option<ProjectId>, ApiError> {
        Ok(None)
    }
    async fn tool_server(&self, _: ToolServerId) -> Result<Option<ProjectId>, ApiError> {
        Ok(None)
    }
    async fn approval(&self, _: ApprovalId) -> Result<Option<ProjectId>, ApiError> {
        Ok(None)
    }
    async fn challenge(&self, _: ChallengeId) -> Result<Option<ProjectId>, ApiError> {
        Ok(None)
    }
    async fn binding(&self, _: BindingId) -> Result<Option<Scope>, ApiError> {
        Ok(None)
    }
    fn invalidate(&self) {}
}

fn daemon(listen: SocketAddr, timeout: &str) -> DaemonConfig {
    let mut c: DaemonConfig = toml::from_str(&format!(
        "[api]\nrequest_timeout = \"{timeout}\"\n[console]\nenabled = true\nlisten = \"{listen}\"\n"
    ))
    .unwrap();
    let issuer = serde_json::json!({
        "name": "corp", "issuer": "https://idp.example.test", "client_id": "fort", "default": true,
    });
    c.auth = AuthConfig::default();
    c.auth
        .oidc
        .issuers
        .push(serde_json::from_value(issuer).unwrap());
    c
}

fn wiring(config: &DaemonConfig, ledger: Arc<FakeLedger>) -> ConsoleWiring {
    let clock = Arc::new(TestClock::new(SystemClock.now()));
    let api = ApiDeps::new(
        Arc::new(config.clone()),
        Arc::new(Authn),
        Arc::new(AllowAll),
        Arc::new(NoScopes),
        ledger.clone(),
        clock.clone(),
    );
    let mut oidc = OidcSettings::from_config(&config.auth).unwrap();
    fort_console::console_audience(&config.console, &config.auth, &mut oidc);
    ConsoleWiring {
        api,
        verifier: Arc::new(Authn),
        oidc,
        ledger,
        clock,
        metrics: Arc::new(ConsoleMetrics::default()),
        local: None,
        confirm: None,
        apply_confirm: None,
        shutdown: CancellationToken::new(),
        serve: tokio::sync::watch::channel(true).1,
    }
}

/// The API as `api.listen` serves it: `api_routes` in the same deadline layer.
fn listen_api(api: &fort_api::ApiDeps) -> fort_console::ApiService {
    use tower::Layer as _;
    let deadline = fort_api::server::DeadlineLayer::new(
        api.config.api.clone(),
        api.probe_run_timeout,
        api.metrics.clone(),
    );
    tower::util::BoxCloneService::new(deadline.layer(fort_api::server::api_routes(api)))
}

fn listener_entries(ledger: &FakeLedger) -> Vec<String> {
    ledger
        .records()
        .iter()
        .map(|r| format!("{:?}", r.body()))
        .filter(|b| b.contains("ConsoleListener"))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn console_launch_waits_for_durable_start() {
    // design/17 §6: an unrecorded start is a start-up error, and no port stays open.
    let port = crate::test_ports::lease();
    let addr = port.addr();
    let config = daemon(addr, "30s");
    let ledger = Arc::new(FakeLedger::new());
    ledger.fail_next_durable(&LedgerError::Invalid("down"), 1);
    let tasks = TaskTracker::new();
    let err = launch(&wiring(&config, ledger.clone()), &config, &tasks).unwrap_err();
    assert!(
        matches!(&err, WiringError::Failed { component: "console", reason } if reason.contains("not recorded")),
        "{err}"
    );
    assert!(
        tokio::net::TcpStream::connect(addr).await.is_err(),
        "no console port"
    );
    assert_eq!(tasks.len(), 0);

    // Recorded: it returns once `started` is durable, and the port answers.
    let w = wiring(&config, ledger.clone());
    launch(&w, &config, &tasks).unwrap();
    assert!(
        listener_entries(&ledger)
            .last()
            .unwrap()
            .contains("Started")
    );
    let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
    tcp.write_all(b"GET / HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    tcp.read_to_end(&mut out).await.unwrap();
    assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200"));
    w.shutdown.cancel();
    tasks.close();
    tasks.wait().await;
    // `stopped` is best effort and spawned, so it lands shortly after the task ends.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !listener_entries(&ledger)
            .last()
            .unwrap()
            .contains("Stopped")
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("console_listener stopped is recorded");
}

#[tokio::test(flavor = "current_thread")]
async fn console_launch_refuses_current_thread_runtime() {
    // Blocking on the start needs the multi-threaded runtime; elsewhere it fails closed, no panic.
    let port = crate::test_ports::lease();
    let addr = port.addr();
    let config = daemon(addr, "30s");
    let err = launch(
        &wiring(&config, Arc::new(FakeLedger::new())),
        &config,
        &TaskTracker::new(),
    )
    .unwrap_err();
    assert!(
        matches!(&err, WiringError::Failed { reason, .. } if reason.contains("multi-threaded runtime")),
        "{err}"
    );
}

fn whoami(auth: Option<&str>, cookie: Option<&str>) -> http::Request<tonic::body::Body> {
    let msg = prost::Message::encode_to_vec(&WhoAmIRequest::default());
    let mut body = vec![0u8];
    body.extend_from_slice(&u32::try_from(msg.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&msg);
    let mut b = http::Request::builder()
        .method("POST")
        .uri("/fort.v1.IdentityService/WhoAmI")
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    if let Some(c) = cookie {
        b = b.header("cookie", c);
    }
    let mut req = b
        .body(tonic::body::Body::new(http_body_util::Full::new(
            prost::bytes::Bytes::from(body),
        )))
        .unwrap();
    req.extensions_mut()
        .insert(tonic::transport::server::TcpConnectInfo {
            local_addr: None,
            remote_addr: Some("127.0.0.1:50000".parse().unwrap()),
        });
    req
}

async fn grpc_code(resp: http::Response<tonic::body::Body>) -> tonic::Code {
    use http_body_util::BodyExt as _;
    if let Some(s) = tonic::Status::from_header_map(resp.headers()) {
        return s.code();
    }
    let trailers = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .trailers()
        .cloned()
        .unwrap_or_default();
    tonic::Status::from_header_map(&trailers).map_or(tonic::Code::Ok, |s| s.code())
}

#[tokio::test]
async fn con_004_api_listener_ignores_cookie() {
    // contract: CON-004 (C-09: the API that `api.listen` serves, `api_routes` in the same
    // deadline layer, reads no cookie: a console session cookie without a bearer is UNAUTHENTICATED)
    let port = crate::test_ports::lease();
    let config = daemon(port.addr(), "30s");
    let api = listen_api(&wiring(&config, Arc::new(FakeLedger::new())).api);
    let cookie = "__Host-fort_session=Ny1vLjdBqYzQh0p3x8mT2kL9wR4sV6uJ5cE1fG0aZbI";
    let resp = api
        .clone()
        .oneshot(whoami(None, Some(cookie)))
        .await
        .unwrap();
    assert_eq!(grpc_code(resp).await, tonic::Code::Unauthenticated);
    let resp = api
        .oneshot(whoami(Some("Bearer good"), Some(cookie)))
        .await
        .unwrap();
    assert_ne!(
        grpc_code(resp).await,
        tonic::Code::Unauthenticated,
        "the bearer, not the cookie, authenticates"
    );
}

#[tokio::test(start_paused = true)]
async fn api_009_console_same_deadlines() {
    // contract: API-009 (C-22: the console's API is its entry inside the same DeadlineLayer as
    // `api.listen`: a call slower than `api.request_timeout` ends DEADLINE_EXCEEDED at it)
    let port = crate::test_ports::lease();
    let config = daemon(port.addr(), "1s");
    let api = console_api(&wiring(&config, Arc::new(FakeLedger::new())).api);
    let started = tokio::time::Instant::now();
    let resp = api
        .oneshot(whoami(Some("Bearer slow"), None))
        .await
        .unwrap();
    assert_eq!(grpc_code(resp).await, tonic::Code::DeadlineExceeded);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
}

// contract: CON-001
#[test]
fn con_001_no_confirmation_backend_exists_without_local_sign_in() {
    // With `auth.local` off neither confirmation backend is built, so the console serves neither
    // `/auth/local/confirm/<id>` nor `/auth/local/apply/<id>`.
    let w = wiring(&DaemonConfig::default(), Arc::new(FakeLedger::new()));
    let b = crate::wiring::local_confirm::build(&w.api, None, w.clock.clone());
    assert!(b.confirm.is_none() && b.apply.is_none());
}
