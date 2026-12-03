#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::convert::Infallible;
use std::os::unix::fs::MetadataExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use fort_config::DaemonConfig;
use fort_core::TimestampMs;
use fort_core::identity::{Permission, Scope};
use fort_proto::v1::agent_service_client::AgentServiceClient;
use fort_proto::v1::system_service_client::SystemServiceClient;
use fort_proto::v1::{GetAgentRequest, HealthRequest};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tonic::Code;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};
use tower::{ServiceExt as _, service_fn};

use super::*;
use crate::authz::test_support::{SRE_AGENT, fixture};
use crate::error::tests::detail_of;

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A temporary directory removed on drop.
struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!("fort-api-{}", ulid::Ulid::generate()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A Fort CA and a leaf for 127.0.0.1/localhost under `dir`: `(api config, ca path, ca der)`.
fn pki(dir: &Dir, leaf_with_ca: bool) -> (ApiConfig, PathBuf, Vec<u8>) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
        .and_then(|p| p.signed_by(&leaf_key, &ca))
        .unwrap();
    let pem = if leaf_with_ca {
        format!("{}{}", leaf.pem(), ca.pem())
    } else {
        leaf.pem()
    };
    std::fs::write(dir.0.join("api.pem"), pem).unwrap();
    std::fs::write(dir.0.join("api.key"), leaf_key.serialize_pem()).unwrap();
    std::fs::write(dir.0.join("ca.pem"), ca.pem()).unwrap();
    let api = ApiConfig {
        tls_cert: dir.0.join("api.pem"),
        tls_key: dir.0.join("api.key"),
        ..ApiConfig::default()
    };
    (api, dir.0.join("ca.pem"), ca.der().to_vec())
}

/// A raw TLS client offering `alpn`; returns the negotiated protocol and the presented chain.
async fn handshake(
    addr: SocketAddr,
    ca: &[u8],
    alpn: &[u8],
) -> (
    tokio_rustls::client::TlsStream<TcpStream>,
    Option<Vec<u8>>,
    usize,
    Vec<u8>,
) {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca.to_vec())).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("localhost").unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .unwrap();
    let (_, conn) = tls.get_ref();
    let chain = conn.peer_certificates().unwrap();
    let (proto, n, last) = (
        conn.alpn_protocol().map(<[u8]>::to_vec),
        chain.len(),
        chain.last().unwrap().to_vec(),
    );
    (tls, proto, n, last)
}

async fn start(
    f: &crate::authz::test_support::Fixture,
    api: &ApiConfig,
    ca: &Path,
) -> (SocketAddr, CancellationToken) {
    let acceptor = load_tls(api, ca).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = CancellationToken::new();
    let (deps, t) = (f.deps.clone(), token.clone());
    tokio::spawn(async move { serve_api(&deps, listener, acceptor, t).await.unwrap() });
    (addr, token)
}

async fn tls_channel(addr: SocketAddr, ca: &[u8]) -> Channel {
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, ca)
    );
    let tls = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(pem))
        .domain_name("localhost");
    Endpoint::from_shared(format!("https://{addr}"))
        .unwrap()
        .tls_config(tls)
        .unwrap()
        .connect()
        .await
        .unwrap()
}

pub(super) fn bearer<T>(m: T, token: &str) -> tonic::Request<T> {
    let mut r = tonic::Request::new(m);
    r.metadata_mut()
        .insert("authorization", token.parse().unwrap());
    r
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one listener walked through end to end"
)]
async fn api_001_tls_and_authn_required() {
    // contract: API-001 (TLS on the TCP listener; every RPC but Health/GetAuthConfig needs a
    // principal; the admin socket authenticates by peer credentials)
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let dir = Dir::new();
    let (api, ca_path, ca) = pki(&dir, false);
    let f = fixture();
    f.authz.grant(1, Permission::AgentsRead, Scope::Global);
    let (addr, token) = start(&f, &api, &ca_path).await;
    // http/1.1 only: /healthz answers over TLS.
    let (mut tls, proto, _, _) = handshake(addr, &ca, b"http/1.1").await;
    assert_eq!(proto.as_deref(), Some(&b"http/1.1"[..]));
    tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    tls.read_to_string(&mut resp).await.unwrap_or_default();
    assert!(
        resp.starts_with("HTTP/1.1 200") && resp.ends_with("ok"),
        "{resp}"
    );
    // h2 is negotiated for gRPC.
    assert_eq!(
        handshake(addr, &ca, b"h2").await.1.as_deref(),
        Some(&b"h2"[..])
    );
    // Plaintext gRPC to the TLS port fails.
    let plain = Endpoint::from_shared(format!("http://{addr}"))
        .unwrap()
        .connect()
        .await;
    if let Ok(ch) = plain {
        assert!(
            SystemServiceClient::new(ch)
                .health(HealthRequest::default())
                .await
                .is_err()
        );
    }
    let ch = tls_channel(addr, &ca).await;
    let health = SystemServiceClient::new(ch.clone())
        .health(HealthRequest::default())
        .await
        .unwrap_err();
    assert_eq!(
        detail_of(&health).reason,
        "not_implemented",
        "Health reaches its handler"
    );
    let get = || GetAgentRequest {
        agent_id: SRE_AGENT.into(),
    };
    let none = AgentServiceClient::new(ch.clone())
        .get_agent(get())
        .await
        .unwrap_err();
    assert_eq!(
        (none.code(), detail_of(&none).reason.as_str()),
        (Code::Unauthenticated, "credentials_missing")
    );
    let ok = AgentServiceClient::new(ch)
        .get_agent(bearer(get(), "Bearer 1"))
        .await
        .unwrap_err();
    assert_eq!(
        detail_of(&ok).reason,
        "not_implemented",
        "an authorised call reaches its handler"
    );
    token.cancel();

    // The admin socket hands the peer's uid to the authenticator.
    let sock = dir.0.join("admin.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let t = CancellationToken::new();
    let (deps, tt) = (f.deps.clone(), t.clone());
    let clock = Arc::new(fort_testkit::TestClock::new(TimestampMs::from_millis(1)));
    let gid = fort_authn::peercred::effective_gid().unwrap();
    let peers = Arc::new(fort_authn::AdminPeers::new(
        gid,
        Arc::new(fort_testkit::FakeLedger::new()),
        clock,
    ));
    tokio::spawn(async move { serve_admin(&deps, listener, peers, tt).await.unwrap() });
    let ch = Endpoint::from_shared(format!("unix:{}", sock.display()))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let st = AgentServiceClient::new(ch)
        .get_agent(get())
        .await
        .unwrap_err();
    assert_eq!(
        st.code(),
        Code::PermissionDenied,
        "break-glass holds nothing in the fake"
    );
    let uid = std::fs::metadata(&dir.0).unwrap().uid();
    let seen = f.authn.seen.lock().unwrap().last().cloned().unwrap();
    assert!(
        seen.starts_with("UnixPeer") && seen.contains(&format!("uid: {uid}")),
        "{seen}"
    );
    t.cancel();
}

#[tokio::test]
async fn tls_chain_carries_the_fort_ca() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for leaf_with_ca in [false, true] {
        let dir = Dir::new();
        let (api, ca_path, ca) = pki(&dir, leaf_with_ca);
        let f = fixture();
        let (addr, token) = start(&f, &api, &ca_path).await;
        let (_, _, n, last) = handshake(addr, &ca, b"h2").await;
        assert_eq!((n, last), (2, ca.clone()), "[leaf, CA], never doubled");
        token.cancel();
    }
    let dir = Dir::new();
    let (api, _, _) = pki(&dir, false);
    assert!(matches!(
        load_tls(&api, &dir.0.join("missing.pem")),
        Err(ServeError::Tls(_))
    ));
}

#[tokio::test]
async fn arc_007_default_bind_addresses() {
    // contract: ARC-007 (listeners bind their architecture §A address; never 0.0.0.0 by default)
    let cfg = DaemonConfig::default();
    assert_eq!(cfg.api.listen, SocketAddr::from(([127, 0, 0, 1], 7443)));
    assert_eq!(cfg.metrics.listen, SocketAddr::from(([127, 0, 0, 1], 7449)));
    assert!(!cfg.api.listen.ip().is_unspecified() && !cfg.metrics.listen.ip().is_unspecified());
    let f = fixture();
    let open = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let err = serve_metrics(&f.deps, open, CancellationToken::new())
        .await
        .unwrap_err();
    assert!(matches!(err, ServeError::NotLoopback(_)));
}

/// An inner service that answers OK after `x-sleep` seconds.
fn slow() -> tower::util::BoxCloneService<http::Request<Body>, http::Response<Body>, Infallible> {
    tower::util::BoxCloneService::new(service_fn(|req: http::Request<Body>| async move {
        let secs: u64 = req
            .headers()
            .get("x-sleep")
            .unwrap()
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        tokio::time::sleep(Duration::from_secs(secs)).await;
        Ok::<_, Infallible>(http::Response::new(Body::empty()))
    }))
}

fn timed(path: &str, sleep: u64, grpc_timeout: Option<&str>) -> http::Request<Body> {
    let mut b = http::Request::post(path).header("x-sleep", sleep.to_string());
    if let Some(t) = grpc_timeout {
        b = b.header("grpc-timeout", t);
    }
    b.body(Body::empty()).unwrap()
}

#[tokio::test(start_paused = true)]
#[allow(clippy::too_many_lines, reason = "one deadline table walked through")]
async fn api_deadline_overrides() {
    // R76: unary calls cut at api.request_timeout, RunProbe at probe.run_timeout_secs; a
    // client's grpc-timeout only shortens; streams get no server deadline, only the client's.
    let metrics = Arc::new(ApiMetrics::new(
        "0.0.0",
        "0.1.5",
        TimestampMs::from_millis(0),
    ));
    let svc = DeadlineLayer::new(
        ApiConfig::default(),
        Duration::from_mins(4),
        metrics.clone(),
    )
    .layer(slow());
    let run = |path: &'static str, sleep: u64, t: Option<&'static str>| {
        let svc = svc.clone();
        async move {
            let start = tokio::time::Instant::now();
            let resp = svc.oneshot(timed(path, sleep, t)).await.unwrap();
            (
                tonic::Status::from_header_map(resp.headers()),
                start.elapsed(),
            )
        }
    };
    let (st, took) = run("/fort.v1.AgentService/GetAgent", 31, None).await;
    let st = st.expect("cut");
    assert_eq!(
        (st.code(), took),
        (Code::DeadlineExceeded, Duration::from_secs(30))
    );
    assert_eq!(detail_of(&st).reason, "deadline_exceeded");
    assert!(
        run("/fort.v1.SystemService/RunProbe", 31, None)
            .await
            .0
            .is_none(),
        "not cut at 31 s"
    );
    let (st, took) = run("/fort.v1.SystemService/RunProbe", 241, None).await;
    assert_eq!(
        (st.unwrap().code(), took),
        (Code::DeadlineExceeded, Duration::from_mins(4))
    );
    // A client deadline is taken 100 ms early (a tenth, at most 100 ms), so this server answers
    // with an ErrorDetail before tonic's own grpc-timeout timer does.
    let (st, took) = run("/fort.v1.AgentService/GetAgent", 3, Some("2S")).await;
    assert_eq!(
        (st.unwrap().code(), took),
        (Code::DeadlineExceeded, Duration::from_millis(1_900))
    );
    let (st, _) = run("/fort.v1.AgentService/GetAgent", 3, Some("10M")).await;
    assert!(
        st.is_none(),
        "a longer client deadline does not extend the server's"
    );
    assert!(
        run("/fort.v1.AgentService/WatchAgents", 1_000, None)
            .await
            .0
            .is_none(),
        "streams have no server deadline"
    );
    // A stream with a client deadline is cut by this layer, with an ErrorDetail.
    let (st, took) = run("/fort.v1.ToolService/PutToolSecret", 5, Some("1S")).await;
    let st = st.expect("cut");
    assert_eq!(
        (st.code(), took),
        (Code::DeadlineExceeded, Duration::from_millis(900))
    );
    assert_eq!(detail_of(&st).reason, "deadline_exceeded");
    // Every call cut here is counted (the authz layer inside never sees it finish).
    let text = metrics.render();
    let cut = text
        .lines()
        .filter(|l| l.starts_with("fort_api_requests_total") && l.contains("DeadlineExceeded"))
        .count();
    assert!(cut >= 3, "{text}");
}

#[tokio::test]
async fn api_routes_typecheck() {
    let f = fixture();
    let routes = api_routes(&f.deps);
    let req = axum::http::Request::get("/healthz")
        .body(axum::body::Body::empty())
        .unwrap();
    assert_eq!(
        routes.clone().oneshot(req).await.unwrap().status(),
        http::StatusCode::OK
    );
    let req = axum::http::Request::post("/fort.v1.AgentService/GetAgent")
        .body(axum::body::Body::empty())
        .unwrap();
    let resp = routes.oneshot(req).await.unwrap();
    assert_eq!(
        tonic::Status::from_header_map(resp.headers())
            .unwrap()
            .code(),
        Code::Unauthenticated,
        "no transport: closed"
    );
}

/// A response that sends its headers after 5 ms of the paused clock, then streams forever. The
/// time to the headers must come off the stream's budget on that same clock, or the cut lands
/// off the deadline (SPA-473).
fn endless() -> tower::util::BoxCloneService<http::Request<Body>, http::Response<Body>, Infallible>
{
    tower::util::BoxCloneService::new(service_fn(|_req: http::Request<Body>| async move {
        tokio::time::advance(Duration::from_millis(5)).await;
        Ok::<_, Infallible>(http::Response::new(Body::new(
            crate::authz::layer_tests::Withheld,
        )))
    }))
}

#[tokio::test(start_paused = true)]
async fn a_client_deadline_also_ends_a_streaming_response() {
    // contract: API-005 (a watch that outlives its grpc-timeout ends with DEADLINE_EXCEEDED and
    // an ErrorDetail in its trailers; the cut is counted)
    use hyper::body::Body as _;
    let metrics = Arc::new(ApiMetrics::new(
        "0.0.0",
        "0.1.5",
        TimestampMs::from_millis(0),
    ));
    let svc = DeadlineLayer::new(
        ApiConfig::default(),
        Duration::from_mins(4),
        metrics.clone(),
    )
    .layer(endless());
    let start = tokio::time::Instant::now();
    let resp = svc
        .oneshot(timed("/fort.v1.AgentService/WatchAgents", 0, Some("1S")))
        .await
        .unwrap();
    assert!(
        tonic::Status::from_header_map(resp.headers()).is_none(),
        "headers first"
    );
    let mut body = resp.into_body();
    let frame = std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx))
        .await
        .unwrap()
        .unwrap();
    let trailers = frame.into_trailers().unwrap();
    let st = tonic::Status::from_header_map(&trailers).unwrap();
    assert_eq!(
        (st.code(), start.elapsed()),
        (Code::DeadlineExceeded, Duration::from_millis(900))
    );
    assert_eq!(detail_of(&st).reason, "deadline_exceeded");
    assert!(metrics.render().contains("DeadlineExceeded"));
}

/// A body that always has another data frame ready.
struct Flood;

impl hyper::body::Body for Flood {
    type Data = hyper::body::Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(
            hyper::body::Bytes::from_static(b"x"),
        ))))
    }
}

#[tokio::test(start_paused = true)]
async fn an_always_ready_stream_still_ends_at_its_deadline() {
    // contract: API-005 (the deadline is checked before buffered data: a body that is always
    // ready cannot outrun it)
    use hyper::body::Body as _;
    let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = cut.clone();
    let mut body = crate::authz::body::Deadlined::new(
        Flood,
        Duration::from_secs(1),
        Box::new(move || flag.store(true, std::sync::atomic::Ordering::SeqCst)),
    );
    macro_rules! next {
        () => {
            std::future::poll_fn(|cx| std::pin::Pin::new(&mut body).poll_frame(cx)).await
        };
    }
    assert!(
        next!().unwrap().unwrap().is_data(),
        "data before the deadline"
    );
    tokio::time::advance(Duration::from_secs(2)).await;
    let trailers = next!().unwrap().unwrap().into_trailers().unwrap();
    let st = tonic::Status::from_header_map(&trailers).unwrap();
    assert_eq!(st.code(), Code::DeadlineExceeded);
    assert!(cut.load(std::sync::atomic::Ordering::SeqCst));
    assert!(next!().is_none());
}
