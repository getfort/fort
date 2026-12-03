//! Shared opm fixtures: the fake API, users with a pinned context, and the server over a pipe
//! with test-only probe tools.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tracing_subscriber::layer::SubscriberExt as _;

use fort_authn::client::{BearerKind, Credential, CredentialStore, DeviceLogin, LoginIssuer};
use fort_config::CliContext;
use fort_config::cli::{McpLimits, StepUpFallback};
use fort_core::{BundleHash, Clock, SystemClock, TimestampMs};
use fort_testkit::api::{FakeApi, FakeApiServer};
use fort_testkit::idp::FakeIdp;
use fort_testkit::mcp_client::{ClientOptions, FrameLog, McpTestClient, tap};
use prost::bytes::Bytes;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::{tool, tool_router};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::auth::select_source;
use crate::client::{ClientInfoSlot, DiffBase, TonicDaemonClient};
use crate::errors::ToolError;
use crate::server::OperatorMcp;
use crate::{McpConfig, McpError, Settings, serve_transport};

pub(crate) const PRINCIPAL: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH";
pub(crate) const ALICE_ACCESS: &str = "MARKER_ALICE_ACCESS_0001";
pub(crate) const ALICE_ID: &str = "MARKER_ALICE_ID_0001";
pub(crate) const ALICE_REFRESH: &str = "MARKER_ALICE_REFRESH_0001";
pub(crate) const BOB_TOKEN: &str = "arc_pat_bobprefix0_MARKERBOBSECRETabcdefghijklmnopqrstuv";

/// A temp directory of mode 0700.
pub(crate) fn fresh_root() -> PathBuf {
    let root = std::env::temp_dir().join(format!("fort-mcp-{}", ulid::Ulid::generate()));
    fs::create_dir_all(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    root
}

/// One operator: a CLI config dir with a pinned `default` context, maybe a token file.
pub(crate) struct User {
    pub(crate) root: PathBuf,
    pub(crate) dir: PathBuf,
    pub(crate) token_file: Option<OsString>,
}

impl User {
    pub(crate) fn store(&self) -> CredentialStore {
        CredentialStore::new(&self.dir)
    }

    pub(crate) fn credentials(&self) -> PathBuf {
        self.dir.join("credentials").join("default.json")
    }

    /// Writes `content` to `<root>/token` with `mode` and points `FORT_TOKEN_FILE` at it.
    pub(crate) fn token_file(&mut self, content: &str, mode: u32) -> PathBuf {
        let path = self.root.join("token");
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        self.token_file = Some(path.clone().into());
        path
    }
}

/// A device-flow login of `sub` (M07f's `DeviceLogin`, bearer = access token), saved for `u`.
pub(crate) async fn oidc_login(idp: &FakeIdp, u: &User, sub: &str) -> Credential {
    let issuer = LoginIssuer {
        name: "corp".into(),
        issuer: idp.issuer(),
        client_id: "fort".into(),
        scopes: vec!["openid".into(), "offline_access".into()],
        bearer: BearerKind::AccessToken,
    };
    let pending = DeviceLogin::new(issuer.clone())
        .unwrap()
        .start()
        .await
        .unwrap();
    assert!(idp.approve(&pending.user_code, sub));
    let tokens = pending.wait().await.unwrap();
    let cred = tokens
        .into_credential(&issuer, PRINCIPAL.parse().unwrap(), TimestampMs(0))
        .unwrap();
    u.store().save("default", &cred).unwrap();
    cred
}

/// The fake API and its TLS server.
pub(crate) struct World {
    pub(crate) api: FakeApi,
    pub(crate) server: Option<FakeApiServer>,
    pub(crate) addr: String,
    pub(crate) fingerprint: String,
}

impl World {
    pub(crate) fn new() -> Self {
        let api = FakeApi::new();
        let server = api.serve().unwrap();
        api.reply(
            "IdentityService.WhoAmI",
            &fort_proto::v1::WhoAmIResponse::default(),
        );
        Self {
            addr: server.addr.to_string(),
            fingerprint: server.ca_fingerprint.clone(),
            api,
            server: Some(server),
        }
    }

    /// A user whose `default` context pins `pin` (the fake's CA when `None`).
    pub(crate) fn user_pinning(&self, pin: Option<&str>) -> User {
        let root = fresh_root();
        let (dir, token_file) = (root.join("fort"), None);
        let user = User {
            root,
            dir,
            token_file,
        };
        let ctx = CliContext {
            server: self.addr.clone(),
            ca_fingerprint: Some(pin.unwrap_or(&self.fingerprint).to_owned()),
            ..CliContext::default()
        };
        user.store()
            .update_config(|c| {
                c.contexts.insert("default".into(), ctx);
                Ok(())
            })
            .unwrap();
        user
    }

    pub(crate) fn user(&self) -> User {
        self.user_pinning(None)
    }

    /// Alice on the OIDC cache (far from expiry) and Bob on a token file.
    pub(crate) fn two_users(&self) -> (User, User) {
        let alice = self.user();
        let cred = Credential::Oidc {
            issuer: "https://idp.invalid".into(),
            issuer_name: "corp".into(),
            bearer: "access_token".into(),
            id_token: zeroize::Zeroizing::new(ALICE_ID.into()),
            access_token: Some(zeroize::Zeroizing::new(ALICE_ACCESS.into())),
            refresh_token: Some(zeroize::Zeroizing::new(ALICE_REFRESH.into())),
            expires_at: TimestampMs(i64::MAX / 2),
            principal_id: PRINCIPAL.parse().unwrap(),
        };
        alice.store().save("default", &cred).unwrap();
        let mut bob = self.user();
        bob.token_file(BOB_TOKEN, 0o600);
        (alice, bob)
    }

    pub(crate) fn config(&self, u: &User) -> McpConfig {
        base_config(&self.addr, u.credentials())
    }

    /// `u`'s server with the default config and client.
    pub(crate) async fn session(&self, u: &User) -> Session {
        start(&self.config(u), u, None, ClientOptions::default()).await
    }
}

/// The design/09 §5 defaults with a 1 s RPC deadline.
pub(crate) fn base_config(server: &str, credentials: PathBuf) -> McpConfig {
    let server = server.into();
    McpConfig {
        context: CliContext {
            server,
            ..CliContext::default()
        },
        credentials,
        default_project: None,
        read_only: false,
        limits: McpLimits::default(),
        step_up_fallback: StepUpFallback::ShowCode,
        policy_roots: Vec::new(),
        export_roots: Vec::new(),
        rpc_timeout: Duration::from_secs(1),
        confirm_ttl: Duration::from_mins(1),
    }
}

/// A running server and the client connected to it.
pub(crate) struct Session {
    pub(crate) client: McpTestClient,
    pub(crate) frames: FrameLog,
    pub(crate) _t: JoinHandle<Result<(), McpError>>,
}

/// The server for `cfg` with the probe tools; returns the client's end of the pipe. With
/// `break_after_first_frame`, writes after the first frame fail (`BrokenPipe`).
pub(crate) fn spawn_server(
    cfg: &McpConfig,
    u: &User,
    clock: Option<Arc<dyn Clock>>,
    break_after_first_frame: bool,
) -> (DuplexStream, FrameLog, JoinHandle<Result<(), McpError>>) {
    let clock = clock.unwrap_or_else(|| Arc::new(SystemClock));
    let settings = Settings::from_config(cfg, &u.root, clock.clone()).unwrap();
    let auth = Arc::new(select_source(u.token_file.clone(), &cfg.credentials, clock).unwrap());
    let slot = Arc::new(ClientInfoSlot::default());
    let daemon =
        TonicDaemonClient::new(&cfg.context.server, cfg.rpc_timeout, auth, slot.clone()).unwrap();
    let (daemon, settings) = (Arc::new(daemon), Arc::new(settings));
    let mcp = OperatorMcp::new(daemon, settings, slot, OperatorMcp::probe_router());
    let (client_end, server_end) = tokio::io::duplex(1 << 21);
    let (r, w) = tokio::io::split(server_end);
    let (w, frames) = tap(Breaker(w, break_after_first_frame, false));
    (client_end, frames, tokio::spawn(serve_transport(mcp, r, w)))
}

/// Starts the server for `cfg` with the probe tools and connects a client.
pub(crate) async fn start(
    cfg: &McpConfig,
    u: &User,
    clock: Option<Arc<dyn Clock>>,
    opts: ClientOptions,
) -> Session {
    let (client_end, frames, task) = spawn_server(cfg, u, clock, false);
    let client = McpTestClient::connect(client_end, opts).await.unwrap();
    Session {
        client,
        frames,
        _t: task,
    }
}

/// A writer that, when armed, fails every write after the first newline.
pub(crate) struct Breaker<W>(W, bool, bool);

impl<W: AsyncWrite + Unpin> AsyncWrite for Breaker<W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.2 {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let polled = Pin::new(&mut self.0).poll_write(cx, buf);
        if self.1 && matches!(&polled, Poll::Ready(Ok(n)) if buf[..*n].contains(&b'\n')) {
            self.2 = true;
        }
        polled
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

/// Raw frames, for tests below the rmcp client.
pub(crate) const INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"raw","version":"1"}}}"#;
pub(crate) const INITIALIZED: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

/// Writes one frame.
pub(crate) async fn send(end: &mut DuplexStream, frame: &str) {
    let line = format!("{frame}\n");
    end.write_all(line.as_bytes()).await.unwrap();
}

/// Reads until a newline.
pub(crate) async fn read_frame(end: &mut DuplexStream) -> String {
    let mut out = Vec::new();
    let mut b = [0u8; 1];
    while end.read(&mut b).await.unwrap() == 1 && b[0] != b'\n' {
        out.push(b[0]);
    }
    String::from_utf8(out).unwrap()
}

/// Logs through the production filter at `FORT_LOG=trace`, on the current thread.
pub(crate) fn capture_logs() -> (tracing::subscriber::DefaultGuard, LogBuf) {
    let buf = LogBuf(fresh_root().join("log"));
    let sub = tracing_subscriber::fmt()
        .with_writer(Arc::new(fs::File::create(&buf.0).unwrap()))
        .with_ansi(false)
        .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
        .finish()
        .with(crate::log_filter(Some("trace")));
    (tracing::subscriber::set_default(sub), buf)
}

pub(crate) struct LogBuf(PathBuf);

impl LogBuf {
    pub(crate) fn text(&self) -> String {
        fs::read_to_string(&self.0).unwrap()
    }
}

/// `fort_probe` (a `WhoAmI` unless `args` say otherwise).
pub(crate) async fn probe(s: &Session, args: Value) -> CallToolResult {
    s.client.call("fort_probe", args).await.unwrap()
}

/// `fort_probe` succeeds.
pub(crate) async fn probe_ok(s: &Session, args: Value) {
    let r = probe(s, args).await;
    assert_eq!(r.structured_content.as_ref().unwrap()["ok"], true, "{r:?}");
}

/// `fort_probe` fails with `code` and `hint`.
pub(crate) async fn probe_err(s: &Session, args: Value, code: &str, hint: Option<&str>) {
    assert_tool_error(&probe(s, args).await, code, None, hint);
}

type Opt<'a> = Option<&'a str>;

/// Checks a tool error's shape, fields (design/09 §3.6 `retryable`) and text copy.
pub(crate) fn assert_tool_error(r: &CallToolResult, code: &str, perm: Opt, hint: Opt) {
    assert_eq!(r.is_error, Some(true), "{r:?}");
    let sc = r.structured_content.as_ref().unwrap();
    let e = &sc["error"];
    let retryable = matches!(code, "conflict" | "rate_limited" | "daemon_unavailable");
    assert_eq!(e["code"], code, "{sc}");
    assert_eq!(e["retryable"], retryable, "{sc}");
    assert_eq!(e["required_permission"].as_str(), perm, "{sc}");
    assert_eq!(e["hint"].as_str(), hint, "{sc}");
    let text = &r.content[0].as_text().unwrap().text;
    assert_eq!(serde_json::from_str::<Value>(text).unwrap(), *sc);
}

/// Starts and guard drops of `fort_probe_hold`.
pub(crate) static HOLD_STARTS: AtomicUsize = AtomicUsize::new(0);
pub(crate) static HOLD_DROPS: AtomicUsize = AtomicUsize::new(0);

struct HoldGuard;

impl Drop for HoldGuard {
    fn drop(&mut self) {
        HOLD_DROPS.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct Probe {
    echo: Option<String>,
    count: Option<u32>,
    hash: Option<String>,
    bytes: Option<usize>,
    fill: Option<String>,
}

#[tool_router(router = probe_router, vis = "pub(crate)")]
impl OperatorMcp {
    #[tool(name = "fort_probe", description = "test probe")]
    async fn fort_probe(&self, Parameters(p): Parameters<Probe>) -> CallToolResult {
        tracing::debug!("probe called");
        let _ = (p.echo, p.count);
        let result = match (p.hash, p.bytes) {
            (_, Some(n)) => {
                let blob = p.fill.unwrap_or_else(|| "x".into()).repeat(n);
                return CallToolResult::structured(json!({ "blob": blob }));
            }
            (Some(h), _) => {
                let h: BundleHash = h.parse().unwrap();
                let diff = self.daemon.policy_diff(Bytes::new(), DiffBase::Expected(h));
                diff.await.map(|_| ())
            }
            (None, None) => self.daemon.who_am_i().await.map(|_| ()),
        };
        match result {
            Ok(()) => CallToolResult::structured(json!({"ok": true})),
            Err(e) => ToolError::from(e).into_result(),
        }
    }

    #[tool(name = "fort_probe_hold", description = "never completes")]
    async fn fort_probe_hold(&self) -> CallToolResult {
        let _guard = HoldGuard;
        HOLD_STARTS.fetch_add(1, Ordering::SeqCst);
        std::future::pending().await
    }

    #[tool(name = "approve", description = "a mutating tool")]
    async fn approve(&self) -> CallToolResult {
        CallToolResult::structured(json!({"ok": true}))
    }

    #[tool(name = "stop_all", description = "a mutating tool")]
    async fn stop_all(&self) -> CallToolResult {
        self.approve().await
    }
}
