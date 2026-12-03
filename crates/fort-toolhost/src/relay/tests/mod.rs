//! The relay's contract tests: `handle` driven with in-memory requests; only the upstream (a fake
//! tool server on 127.0.0.1) uses sockets. The ids are the design/02 §7.3 vector's, so the shared
//! attestation vectors run through the same harness.

mod attest;
mod checks;
mod cut;
mod deny;
mod forward;
mod ledger;
mod listener;
mod replay_clock;
mod stop;
mod stopped;

pub(super) use stop::Stop;

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::gate::AttestConfig;
use fort_config::toolhost::RelayConfig;
use fort_core::approval::StopScope;
use fort_core::attest::{AttestKey, AttestKeys, ClaimVerdict, Claims, JsonRpcIds, sign};
use fort_core::ids::{AgentId, AgentRef, DecisionId, Generation, SandboxId};
use fort_core::policy_ir::{PolicyIr, Sha256Digest};
use fort_core::{Clock as _, ProjectId, ReasonCode, TimestampMs};
use fort_testkit::{FakeLedger, TestClock};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Bytes, Frame, Incoming};
use hyper::header::HeaderMap;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::RelayError;
use super::admit::{SandboxIndex, SandboxView};
use super::grants::{ActiveIr, ProbeGrants};
use super::handler::{Counters, Relay};
use super::marks::TempDir;
use super::server::{Core, HostAddrs, Parts, RelayBind, build};
use crate::endpoints::{EndpointTable, Serving, UpstreamRoute};

pub(super) const AID: &str = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH";
pub(super) const SID: &str = "5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90";
pub(super) const TS: i64 = 1_792_656_000;
/// Distinguishes the marks files of the listeners one world builds.
static SERVERS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// design/02 §7.3's body.
pub(super) const BODY: &str = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"restart_deployment","arguments":{"namespace":"payments","deployment":"api","env":"staging"}}}"#;
pub(super) const TOKEN: &str = "relay-token";

pub(super) fn key(b: [u8; 32]) -> AttestKey {
    AttestKey::new(Zeroizing::new(b))
}

pub(super) fn k() -> [u8; 32] {
    std::array::from_fn(|i| u8::try_from(i).unwrap())
}

pub(super) fn ir() -> PolicyIr {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fort-warden-policy/tests/vectors/decisions/example-a.ir.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

pub(super) fn agent() -> AgentRef {
    AgentRef {
        id: AID.parse().unwrap(),
        project_id: ProjectId::from_ulid(ulid::Ulid(77)),
        project_name: "sre".parse().unwrap(),
        name: "sre-agent".parse().unwrap(),
    }
}

#[derive(Default)]
pub(super) struct Index(pub Mutex<HashMap<SandboxId, SandboxView>>);

#[async_trait]
impl SandboxIndex for Index {
    async fn view(&self, sid: &SandboxId) -> Result<Option<SandboxView>, RelayError> {
        Ok(self.0.lock().unwrap().get(sid).cloned())
    }
}

#[derive(Default)]
pub(super) struct Active(pub RwLock<Option<Arc<PolicyIr>>>);

impl ActiveIr for Active {
    fn active_ir(&self) -> Option<Arc<PolicyIr>> {
        self.0.read().unwrap().clone()
    }
}

struct NoAddrs;

impl HostAddrs for NoAddrs {
    fn interface_v4(&self, _: &str) -> Option<Ipv4Addr> {
        None
    }
    fn local_ips(&self) -> HashSet<IpAddr> {
        HashSet::new()
    }
}

/// What the fake tool server answers.
#[derive(Clone)]
pub(super) enum Reply {
    Json(&'static str),
    Session(&'static str),
    /// A 200 with two `mcp-session-id` headers, in this order.
    TwoSessions(&'static str, &'static str),
    Sse(Vec<(u64, &'static str)>),
    Hang,
    Bytes(usize),
    /// 202 with an empty body (`content-length: 0`), as for a notification.
    Accepted,
    /// The inner reply, after this many milliseconds without response headers.
    Delayed(u64, Box<Reply>),
}

/// One request the fake tool server saw.
pub(super) struct Seen {
    pub method: String,
    pub path: String,
    pub headers: HeaderMap,
    pub body: Bytes,
}

type ToolBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

/// `r` with one `mcp-session-id` header per id.
fn sessions(mut r: Response<ToolBody>, ids: &[&str]) -> Response<ToolBody> {
    for id in ids {
        r.headers_mut()
            .append("mcp-session-id", id.parse().unwrap());
    }
    r
}

async fn answer(reply: Reply) -> Response<ToolBody> {
    let json = |s: String| {
        Response::builder()
            .header("content-type", "application/json")
            .header("set-cookie", "a=b")
            .header("server", "tool")
            .body(Full::new(Bytes::from(s)).boxed())
            .unwrap()
    };
    match reply {
        Reply::Json(s) => json(s.to_owned()),
        Reply::Session(id) => sessions(json("{}".to_owned()), &[id]),
        Reply::TwoSessions(first, second) => sessions(json("{}".to_owned()), &[first, second]),
        Reply::Bytes(n) => json("x".repeat(n)),
        Reply::Delayed(ms, inner) => {
            tokio::time::sleep(Duration::from_millis(ms)).await;
            Box::pin(answer(*inner)).await
        }
        Reply::Accepted => {
            let mut r = json(String::new());
            *r.status_mut() = StatusCode::ACCEPTED;
            r
        }
        Reply::Hang => {
            tokio::time::sleep(Duration::from_hours(1)).await;
            json(String::new())
        }
        Reply::Sse(events) => {
            let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(4);
            tokio::spawn(async move {
                for (delay_ms, e) in events {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                    if tx
                        .send(Ok(Frame::data(Bytes::from_static(e.as_bytes()))))
                        .await
                        .is_err()
                    {
                        return;
                    }
                }
                // Hold the stream open until the relay closes it.
                tx.closed().await;
            });
            let stream = futures_util_shim::Rx(rx);
            Response::builder()
                .header("content-type", "text/event-stream")
                .body(StreamBody::new(stream).boxed())
                .unwrap()
        }
    }
}

mod futures_util_shim {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    pub(crate) struct Rx<T>(pub tokio::sync::mpsc::Receiver<T>);

    impl<T> futures_core::Stream for Rx<T> {
        type Item = T;
        fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<T>> {
            self.0.poll_recv(cx)
        }
    }
}

pub(super) struct Tool {
    pub addr: SocketAddr,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    pub reply: Arc<Mutex<Reply>>,
}

impl Tool {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let reply = Arc::new(Mutex::new(Reply::Json(
            r#"{"jsonrpc":"2.0","id":7,"result":{}}"#,
        )));
        let (log, replies) = (seen.clone(), reply.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (log, replies) = (log.clone(), replies.clone());
                tokio::spawn(async move {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let (log, replies) = (log.clone(), replies.clone());
                        async move {
                            let (p, b) = req.into_parts();
                            let body = b
                                .collect()
                                .await
                                .map(http_body_util::Collected::to_bytes)
                                .unwrap_or_default();
                            log.lock().unwrap().push(Seen {
                                method: p.method.to_string(),
                                path: p.uri.path().to_owned(),
                                headers: p.headers,
                                body,
                            });
                            let reply = replies.lock().unwrap().clone();
                            Ok::<_, Infallible>(answer(reply).await)
                        }
                    });
                    let _ = http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), svc)
                        .await;
                });
            }
        });
        Self { addr, seen, reply }
    }

    pub fn hits(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    pub fn set(&self, r: Reply) {
        *self.reply.lock().unwrap() = r;
    }
}

pub(super) struct World {
    pub relay: Relay,
    pub tool: Tool,
    pub ledger: FakeLedger,
    pub clock: Arc<TestClock>,
    pub stop: Arc<Stop>,
    pub active: Arc<Active>,
    pub probe: Arc<ProbeGrants>,
    pub index: Arc<Index>,
    pub endpoints: Arc<EndpointTable>,
    pub counters: Arc<Counters>,
    pub key: AttestKey,
    /// The relay's clock marks live here; a restart is a second world over the same directory.
    pub state: Arc<TempDir>,
}

pub(super) struct Opts {
    pub previous: Option<[u8; 32]>,
    pub relay: RelayConfig,
    pub replay_capacity: u64,
    /// The wall clock when requests are sent.
    pub now_ms: i64,
    /// The wall clock when the relay starts (its start guard is derived from it), before
    /// `now_ms` so ordinary stamps dated `now_ms` are past the guard.
    pub start_ms: i64,
    /// `attest.max_skew_future`, seconds.
    pub future_secs: u64,
    /// The state directory of a relay that restarts; a new one when `None`.
    pub state: Option<Arc<TempDir>>,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            previous: None,
            relay: RelayConfig::default(),
            replay_capacity: 100_000,
            now_ms: TS * 1000,
            start_ms: (TS - 60) * 1000,
            future_secs: 5,
            state: None,
        }
    }
}

impl World {
    pub async fn new() -> Self {
        Self::with(Opts::default()).await
    }

    /// The design vector's world: sandbox `SID` of agent `AID` at generation 3, project `sre`
    /// active with server `ops` granted and serving.
    #[allow(clippy::too_many_lines, reason = "one world, built in order")]
    pub async fn with(o: Opts) -> Self {
        let tool = Tool::start().await;
        let ledger = FakeLedger::new();
        let clock = Arc::new(TestClock::new(TimestampMs::from_millis(o.start_ms)));
        let state = o.state.unwrap_or_else(|| Arc::new(TempDir::new()));
        let (stop, active, probe) = (
            Arc::new(Stop::default()),
            Arc::new(Active::default()),
            Arc::new(ProbeGrants::default()),
        );
        *active.0.write().unwrap() = Some(Arc::new(ir()));
        let index = Arc::new(Index::default());
        let view = SandboxView {
            agent: agent(),
            generation: Generation::new(3).unwrap(),
        };
        index
            .0
            .lock()
            .unwrap()
            .insert(SandboxId::new(SID).unwrap(), view);
        let endpoints = Arc::new(EndpointTable::default());
        let route = UpstreamRoute {
            path: Arc::from("/mcp"),
            max_body_bytes: 1_048_576,
            response_headers: Duration::from_secs(2),
        };
        let token = Arc::new(Zeroizing::new(TOKEN.to_owned()));
        endpoints.set(
            agent().project_id,
            "ops".parse().unwrap(),
            Some(Serving::new(tool.addr, 1, token, route)),
        );
        let keys = AttestKeys {
            current: key(k()),
            previous: o.previous.map(key),
        };
        let attest = AttestConfig {
            replay_cache_capacity: o.replay_capacity,
            max_skew_future: fort_config::ConfigDuration::from_secs(o.future_secs),
            high_water_file: state.file(),
            ..AttestConfig::default()
        };
        let core = Core {
            keys: Arc::new(keys),
            relay: o.relay,
            attest,
            bind: RelayBind {
                ifname: "docker0".into(),
                port: 7450,
            },
            expected: Ipv4Addr::new(172, 17, 0, 1),
            stop: stop.clone(),
            registry: active.clone(),
            probe: probe.clone(),
            sink: Arc::new(ledger.clone()),
            clock: clock.clone(),
            addrs: Arc::new(NoAddrs),
        };
        let peers = Arc::new(RwLock::new(HashSet::from([IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        )])));
        let counters = Arc::new(Counters::default());
        let parts = Parts {
            core,
            index: index.clone(),
            endpoints: endpoints.clone(),
        };
        let relay = build(parts, peers, counters.clone());
        // The relay started at `start_ms`; requests arrive at `now_ms`.
        clock.set_wall(TimestampMs::from_millis(o.now_ms));
        Self {
            relay,
            tool,
            ledger,
            clock,
            stop,
            active,
            probe,
            index,
            endpoints,
            counters,
            key: key(k()),
            state,
        }
    }

    /// Starts the relay's stop watcher, as `run` does; cancel the token to end it.
    pub fn watch(&self) -> tokio_util::sync::CancellationToken {
        let done = tokio_util::sync::CancellationToken::new();
        tokio::spawn(self.relay.checks.cuts.clone().watch(done.clone()));
        done
    }

    /// Signed claims for an allow of `body` on `method path?query`, decision `did`.
    pub fn allow(&self, did: u128, method: &str, path: &str, body: &[u8]) -> String {
        sign(&self.key, &claims(&self.key, did, method, path, body))
            .unwrap()
            .header_value
    }

    /// A deny stamp; `agent` adds `aid`/`gen`.
    pub fn deny(&self, did: u128, rc: &str, ids: JsonRpcIds, sid: &str, agent: bool) -> String {
        let mut c = claims(&self.key, did, "POST", "/tools/ops/mcp", BODY.as_bytes());
        c.vd = ClaimVerdict::Deny;
        c.rc = Some(ReasonCode::new(rc).unwrap());
        c.ids = Some(ids);
        c.sid = SandboxId::new(sid).unwrap();
        if !agent {
            (c.aid, c.generation) = (None, None);
        }
        sign(&self.key, &c).unwrap().header_value
    }

    pub async fn send(&self, req: Request<Full<Bytes>>) -> (StatusCode, HeaderMap, Bytes) {
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let r = self.relay.handle(req, peer).await;
        let (p, b) = r.into_parts();
        let body = b
            .collect()
            .await
            .map(http_body_util::Collected::to_bytes)
            .unwrap_or_default();
        (p.status, p.headers, body)
    }

    /// An allow header for `BODY` on `/tools/ops/mcp`, decision `did`, stamped at `ts`.
    pub fn stamp(&self, did: u128, ts: i64) -> String {
        let mut c = claims(&self.key, did, "POST", "/tools/ops/mcp", BODY.as_bytes());
        c.ts = ts;
        sign(&self.key, &c).unwrap().header_value
    }

    /// POSTs `BODY` to `/tools/ops/mcp` with a fresh allow `did`.
    pub async fn call(&self, did: u128) -> (StatusCode, HeaderMap, Bytes) {
        let h = self.allow(did, "POST", "/tools/ops/mcp", BODY.as_bytes());
        self.send(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()))
            .await
    }
}

pub(super) fn claims(key: &AttestKey, did: u128, method: &str, path: &str, body: &[u8]) -> Claims {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    Claims {
        v: 1,
        kid: key.kid().to_owned(),
        ts: TS,
        did: DecisionId::from_ulid(ulid::Ulid(did)),
        sid: SandboxId::new(SID).unwrap(),
        aid: Some(AID.parse().unwrap()),
        generation: Some(Generation::new(3).unwrap()),
        m: method.to_owned(),
        p: path.to_owned(),
        q: query.to_owned(),
        bh: Sha256Digest::from_bytes(Sha256::digest(body).into()),
        vd: ClaimVerdict::Allow,
        rc: None,
        ids: None,
        x: None,
    }
}

pub(super) fn request(
    method: &str,
    uri: &str,
    attest: &[&str],
    body: &[u8],
) -> Request<Full<Bytes>> {
    let mut b = Request::builder().method(method).uri(uri);
    for a in attest {
        b = b.header("x-fort-attest", *a);
    }
    b.body(Full::new(Bytes::copy_from_slice(body))).unwrap()
}

pub(super) fn post(uri: &str, attest: Option<&str>, body: &[u8]) -> Request<Full<Bytes>> {
    request("POST", uri, attest.as_slice(), body)
}

/// The relay error body for `e`.
pub(super) fn err(e: RelayError) -> (StatusCode, Bytes) {
    (
        StatusCode::from_u16(e.http_status()).unwrap(),
        Bytes::from(e.body()),
    )
}
