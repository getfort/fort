//! A fake model API over HTTPS for provider tests (design/08 §7.3; PRV-002 infrastructure for
//! M18b). One TLS listener on `127.0.0.1:0`, with a certificate from a test CA naming every
//! configured host, serves the five provider APIs plus the fake STS and Google token endpoint
//! ([`crate::fake_sts`]). Every request is recorded, so a test can prove which secret reached
//! the provider.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::{Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

use crate::fake_sts::{self, Credentials, Minted, ServiceAccountKey};

#[path = "model_server_claude.rs"]
mod claude;
pub use claude::{ECHO_TOOL, Responder, SETTINGS_PATHS};

/// Which secrets the fake accepts. `Debug` never shows the keys.
#[derive(Clone)]
pub struct ModelServerConfig {
    /// Names in the certificate besides `127.0.0.1` (e.g. `api.anthropic.com`).
    pub hosts: Vec<String>,
    /// Where to listen: `127.0.0.1:0` for self-tests. A real-OpenShell e2e harness binds an
    /// address the sandbox can reach (OpenShell blocks loopback) at port 443, since provider
    /// profiles use 443 (design/08 §7.3). A specific IP is also named in the certificate.
    pub bind: SocketAddr,
    /// Anthropic `x-api-key`.
    pub anthropic_key: String,
    /// `OpenAI` and `OpenAI`-compatible bearer.
    pub openai_key: String,
    /// Azure `api-key`.
    pub azure_key: String,
    /// Azure deployments that exist.
    pub azure_deployments: Vec<String>,
    /// The base AWS credentials allowed to call `AssumeRole`.
    pub aws_base: Credentials,
    /// Google service accounts allowed to get Vertex tokens.
    pub google_accounts: Vec<ServiceAccountKey>,
}

impl std::fmt::Debug for ModelServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ModelServerConfig")
            .field("hosts", &self.hosts)
            .field("bind", &self.bind)
            .field("azure_deployments", &self.azure_deployments)
            .field("aws_base", &self.aws_base)
            .field("google_accounts", &self.google_accounts)
            .finish_non_exhaustive()
    }
}

/// Which API a request was for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `/v1/messages`.
    Anthropic,
    /// `/v1/chat/completions`.
    OpenAi,
    /// `/openai/deployments/<d>/chat/completions`.
    Azure,
    /// `/model/<id>/invoke`.
    Bedrock,
    /// `…/models/<model>:rawPredict`.
    Vertex,
    /// STS `AssumeRole`.
    Sts,
    /// Google `jwt-bearer` token exchange.
    GoogleToken,
    /// Anything else (404).
    Unknown,
}

/// One request the fake answered. `Debug` never shows header values.
#[derive(Clone)]
pub struct SeenRequest {
    /// The API.
    pub kind: Kind,
    /// The `Host` header.
    pub host: Option<String>,
    /// The path.
    pub path: String,
    /// The status answered.
    pub status: u16,
    /// The names in a Messages request's `tools` (none for another request).
    pub tools: Vec<String>,
    header_values: Vec<String>,
}

impl std::fmt::Debug for SeenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeenRequest")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("path", &self.path)
            .field("status", &self.status)
            .field("tools", &self.tools)
            .finish_non_exhaustive()
    }
}

/// Why the fake could not start.
#[derive(thiserror::Error, Debug)]
pub enum FakeServerError {
    /// Binding the listener.
    #[error("fake model server listener: {0}")]
    Io(#[from] std::io::Error),
    /// Making the test CA, the certificate or the TLS config.
    #[error("fake model server TLS: {0}")]
    Tls(String),
}

struct Inner {
    cfg: ModelServerConfig,
    seen: Mutex<Vec<SeenRequest>>,
    minted: Mutex<Minted>,
    responder: Mutex<Responder>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A running fake model server. Dropping it stops the server.
pub struct FakeModelServer {
    addr: SocketAddr,
    ca_der: Vec<u8>,
    ca_pem: String,
    inner: Arc<Inner>,
    task: JoinHandle<()>,
}

impl Drop for FakeModelServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl FakeModelServer {
    /// Makes a test CA and a leaf for `cfg.hosts` and `127.0.0.1`, and starts serving.
    pub async fn start(cfg: ModelServerConfig) -> Result<Self, FakeServerError> {
        Self::serve(cfg, None).await
    }

    /// [`start`](Self::start) with a CA the caller made (certificate and private key, PEM)
    /// instead of a fresh one, so a client that already trusts that certificate trusts the server.
    pub async fn start_with_ca(
        cfg: ModelServerConfig,
        ca_cert_pem: &str,
        ca_key_pem: &str,
    ) -> Result<Self, FakeServerError> {
        Self::serve(cfg, Some((ca_cert_pem, ca_key_pem))).await
    }

    async fn serve(
        cfg: ModelServerConfig,
        ca: Option<(&str, &str)>,
    ) -> Result<Self, FakeServerError> {
        let mut names = cfg.hosts.clone();
        names.push("127.0.0.1".into());
        if !cfg.bind.ip().is_unspecified() && !cfg.bind.ip().is_loopback() {
            names.push(cfg.bind.ip().to_string());
        }
        let material = crate::model_tls::build(names, ca)?;
        let tcp = TcpListener::bind(cfg.bind).await?;
        let addr = tcp.local_addr()?;
        let inner = Arc::new(Inner {
            cfg,
            seen: Mutex::new(Vec::new()),
            minted: Mutex::new(Minted::default()),
            responder: Mutex::new(Responder::default()),
        });
        let app = Router::new().fallback(handle).with_state(inner.clone());
        let listener = TlsListener {
            tcp,
            acceptor: TlsAcceptor::from(Arc::new(material.tls)),
        };
        let task = tokio::spawn(async move {
            // The server ends only when the task is aborted.
            let _ = axum::serve(listener, app).await;
        });
        Ok(Self {
            addr,
            ca_der: material.ca_der,
            ca_pem: material.ca_pem,
            inner,
            task,
        })
    }

    /// The listening address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The test CA, PEM.
    pub fn ca_pem(&self) -> &str {
        &self.ca_pem
    }

    /// The test CA, DER.
    pub fn ca_der(&self) -> &[u8] {
        &self.ca_der
    }

    /// Every request answered so far, in order.
    pub fn requests(&self) -> Vec<SeenRequest> {
        lock(&self.inner.seen).clone()
    }

    /// How Anthropic Messages requests are answered from now on (M18b: Claude Code).
    pub fn set_anthropic_responder(&self, responder: Responder) {
        *lock(&self.inner.responder) = responder;
    }

    /// Whether any header of any request had exactly this value.
    pub fn saw(&self, secret: &str) -> bool {
        lock(&self.inner.seen)
            .iter()
            .any(|r| r.header_values.iter().any(|v| v == secret))
    }
}

/// Accepts TCP connections and completes the TLS handshake; a failed handshake is skipped.
pub(crate) struct TlsListener {
    pub(crate) tcp: TcpListener,
    pub(crate) acceptor: TlsAcceptor,
}

impl axum::serve::Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let Ok((tcp, peer)) = self.tcp.accept().await else {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            };
            let handshake = self.acceptor.accept(tcp);
            if let Ok(Ok(tls)) = tokio::time::timeout(Duration::from_secs(5), handshake).await {
                return (tls, peer);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

fn bearer(h: &HeaderMap) -> Option<&str> {
    header(h, "authorization")?.strip_prefix("Bearer ")
}

fn form(body: &[u8]) -> Vec<(String, String)> {
    body.split(|b| *b == b'&')
        .filter_map(|kv| {
            let kv = std::str::from_utf8(kv).ok()?;
            let (k, v) = kv.split_once('=')?;
            Some((k.to_owned(), percent_decode(v)))
        })
        .collect()
}

fn percent_decode(v: &str) -> String {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        let hex = b
            .get(i + 1..i + 3)
            .and_then(|h| std::str::from_utf8(h).ok());
        match (c, hex.and_then(|h| u8::from_str_radix(h, 16).ok())) {
            (b'%', Some(x)) => {
                out.push(x);
                i += 3;
            }
            (b'+', _) => {
                out.push(b' ');
                i += 1;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn reply(status: StatusCode, body: Value) -> Response {
    (status, axum::Json(body)).into_response()
}

fn error(status: StatusCode, kind: Kind) -> Response {
    let body = match kind {
        Kind::Anthropic => {
            json!({"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
        }
        Kind::Bedrock | Kind::Sts => {
            json!({"message": "The request signature we calculated does not match"})
        }
        Kind::GoogleToken => json!({"error": "invalid_grant"}),
        _ => json!({"error": {"code": status.as_u16(), "message": "invalid credentials"}}),
    };
    reply(status, body)
}

/// Answers one request and records it.
async fn handle(State(inner): State<Arc<Inner>>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    let kind = classify(&parts);
    let mut tools = Vec::new();
    // A body over 1 MiB, or one that fails to read, is refused, never checked as empty.
    let resp = match to_bytes(body, 1 << 20).await {
        Ok(body) => {
            tools = claude::tool_names(&body);
            let (m, p, h) = (&parts.method, parts.uri.path(), &parts.headers);
            let key = inner.cfg.anthropic_key.as_str();
            match claude::answer(*lock(&inner.responder), m, p, h, &body, key) {
                Some((status, ctype, text)) => {
                    (status, [(axum::http::header::CONTENT_TYPE, ctype)], text).into_response()
                }
                None => route(&inner, kind, &parts, &body),
            }
        }
        Err(_) => reply(
            StatusCode::PAYLOAD_TOO_LARGE,
            json!({"error": "body unreadable"}),
        ),
    };
    let h = &parts.headers;
    lock(&inner.seen).push(SeenRequest {
        kind,
        host: header(h, "host").map(str::to_owned),
        path: parts.uri.path().to_owned(),
        status: resp.status().as_u16(),
        tools,
        header_values: h
            .values()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect(),
    });
    resp
}

/// Which API a request is for, by method and path. Vertex's model segment must be
/// `<model>:rawPredict` (axum cannot route a parameter with that suffix).
fn classify(parts: &Parts) -> Kind {
    if parts.method != Method::POST {
        return Kind::Unknown;
    }
    let segs: Vec<&str> = parts
        .uri
        .path()
        .trim_start_matches('/')
        .split('/')
        .collect();
    let raw_predict = |m: &str| {
        m.strip_suffix(":rawPredict")
            .is_some_and(|m| !m.is_empty() && !m.contains(':'))
    };
    match segs.as_slice() {
        ["v1", "messages"] => Kind::Anthropic,
        ["v1", "chat", "completions"] => Kind::OpenAi,
        ["openai", "deployments", _, "chat", "completions"] => Kind::Azure,
        ["model", _, "invoke"] => Kind::Bedrock,
        [
            "v1",
            "projects",
            _,
            "locations",
            _,
            "publishers",
            _,
            "models",
            m,
        ] if raw_predict(m) => Kind::Vertex,
        [""] => Kind::Sts,
        ["token"] => Kind::GoogleToken,
        _ => Kind::Unknown,
    }
}

/// Checks the credential each API expects.
fn route(inner: &Inner, kind: Kind, parts: &Parts, body: &[u8]) -> Response {
    let (h, cfg) = (&parts.headers, &inner.cfg);
    let check = |good: bool, b: Value| {
        if good {
            reply(StatusCode::OK, b)
        } else {
            error(StatusCode::UNAUTHORIZED, kind)
        }
    };
    let chat = json!({"object": "chat.completion", "choices": [{"message": {"role": "assistant", "content": "ok"}}]});
    match kind {
        Kind::Anthropic => check(
            header(h, "x-api-key") == Some(cfg.anthropic_key.as_str()),
            json!({"type": "message", "role": "assistant", "content": [{"type": "text", "text": "ok"}]}),
        ),
        Kind::OpenAi => check(bearer(h) == Some(cfg.openai_key.as_str()), chat),
        Kind::Azure => {
            let deployment = parts.uri.path().split('/').nth(3).unwrap_or_default();
            if cfg.azure_deployments.iter().any(|d| d == deployment) {
                check(header(h, "api-key") == Some(cfg.azure_key.as_str()), chat)
            } else {
                error(StatusCode::NOT_FOUND, kind)
            }
        }
        Kind::Bedrock => {
            let minted = |k: &str| lock(&inner.minted).aws.get(k).cloned();
            let signed = fake_sts::check_request(parts, body, "bedrock", minted);
            // Minted credentials only, with their session token.
            if signed.is_ok_and(|c| {
                c.session_token.is_some()
                    && header(h, "x-amz-security-token") == c.session_token.as_deref()
            }) {
                reply(StatusCode::OK, json!({"completion": "ok"}))
            } else {
                error(StatusCode::FORBIDDEN, kind)
            }
        }
        Kind::Vertex => {
            let tok = bearer(h).unwrap_or_default();
            let good = lock(&inner.minted).google.iter().any(|t| t == tok);
            check(good, json!({"content": [{"type": "text", "text": "ok"}]}))
        }
        Kind::Sts => assume_role(inner, parts, body),
        Kind::GoogleToken => google_token(inner, body),
        Kind::Unknown => reply(StatusCode::NOT_FOUND, json!({"error": "not found"})),
    }
}

/// STS `AssumeRole`, signed by the base credentials: mints `ASIA…` temporary credentials.
fn assume_role(inner: &Inner, parts: &axum::http::request::Parts, body: &[u8]) -> Response {
    let base = &inner.cfg.aws_base;
    let lookup = |k: &str| (k == base.access_key).then(|| base.clone());
    let assume = form(body)
        .iter()
        .any(|(k, v)| k == "Action" && v == "AssumeRole");
    // Temporary base credentials (an instance profile) must send their session token.
    let token_ok = base
        .session_token
        .as_deref()
        .is_none_or(|t| header(&parts.headers, "x-amz-security-token") == Some(t));
    if !assume || !token_ok || fake_sts::check_request(parts, body, "sts", lookup).is_err() {
        return error(StatusCode::FORBIDDEN, Kind::Sts);
    }
    let id = ulid::Ulid::generate().to_string();
    let creds = Credentials {
        access_key: format!("ASIA{}", id.get(10..).unwrap_or_default()),
        secret: format!("fake-secret-{id}"),
        session_token: Some(format!("fake-session-{id}")),
    };
    let xml = fake_sts::assume_role_xml(&creds);
    lock(&inner.minted)
        .aws
        .insert(creds.access_key.clone(), creds);
    let xml_type = [(axum::http::header::CONTENT_TYPE, "text/xml")];
    (StatusCode::OK, xml_type, xml).into_response()
}

/// Google's token endpoint, `jwt-bearer` grant only: mints a `ya29.fake-…` token.
fn google_token(inner: &Inner, body: &[u8]) -> Response {
    let f = form(body);
    let get = |n: &str| f.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str());
    let grant_ok = get("grant_type") == Some("urn:ietf:params:oauth:grant-type:jwt-bearer");
    let account =
        get("assertion").and_then(|a| fake_sts::check_assertion(a, &inner.cfg.google_accounts));
    match (grant_ok, account) {
        (true, Some(_)) => {
            let token = format!("ya29.fake-{}", ulid::Ulid::generate());
            lock(&inner.minted).google.push(token.clone());
            let out = json!({"access_token": token, "expires_in": 3600, "token_type": "Bearer"});
            reply(StatusCode::OK, out)
        }
        _ => error(StatusCode::BAD_REQUEST, Kind::GoogleToken),
    }
}

#[cfg(test)]
#[path = "model_server_tests.rs"]
mod tests;
