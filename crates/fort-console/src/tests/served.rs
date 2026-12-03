//! The console as a browser reaches it (M22b): the route table, the security headers on every
//! answer, the listener's plain-HTTP and TLS rules, the API's size limits through gRPC-web, the
//! durable start before the first connection, and open streams ending at shutdown.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::LedgerError;
use fort_proto::v1::{ErrorCode, ErrorDetail};
use prost::Message as _;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio_util::sync::CancellationToken;
use tonic::codegen::http::{HeaderMap, Method, StatusCode, header};

use super::flow::{ORIGIN, Signed, WHOAMI};
use super::harness::{LIMITS, Opts, World, console_config, world};
use super::web::{Answer, request, send, web_trailers};
use crate::assets::{Assets, NOT_BUILT};
use crate::auth_routes::SESSION_COOKIE;
use crate::headers::{CSP, HSTS, PERMISSIONS};
use crate::{ConsoleError, ConsoleService, load_tls, start};

const INDEX: &[u8] = b"<!doctype html><title>Fort</title>";
const ASSET: &str = "/assets/app-1a2b3c.js";

fn built(w: &World) -> ConsoleService {
    w.console.clone().with_assets(Assets::from_files(&[
        ("index.html", INDEX),
        ("assets/app-1a2b3c.js", b"x()"),
    ]))
}

async fn plain(svc: &ConsoleService, method: Method, path: &str) -> Answer {
    send(svc, request(method, path, &[], vec![])).await
}

/// §3.8's set, exactly: these names with these values, HSTS only under TLS, no CORS.
fn assert_secure(h: &HeaderMap, tls: bool, what: &str) {
    for (name, value) in [
        ("content-security-policy", CSP),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        ("permissions-policy", PERMISSIONS),
    ] {
        assert_eq!(h.get_all(name).iter().count(), 1, "{what}: one {name}");
        assert_eq!(h[name], value, "{what}: {name}");
    }
    assert_eq!(
        h.get(header::STRICT_TRANSPORT_SECURITY)
            .map(|v| v.to_str().unwrap()),
        tls.then_some(HSTS),
        "{what}: HSTS"
    );
    assert!(
        !h.keys().any(|k| k.as_str().starts_with("access-control-")),
        "{what}: no CORS"
    );
}

#[tokio::test]
async fn con_001_route_table() {
    // contract: CON-001 (C-11: the routes are exactly §2.2; any other method is 405)
    let w = world(Opts::default()).await;
    let svc = built(&w);
    let get = |path: &'static str| plain(&svc, Method::GET, path);
    let page = get("/").await;
    assert_eq!((page.status, page.body.as_slice()), (StatusCode::OK, INDEX));
    assert_eq!(page.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(get("/agents/platform-ops/sre-agent").await.body, INDEX);
    // "GET /* (anything else)": the API path too, which only takes POST.
    assert_eq!(get(WHOAMI).await.body, INDEX);
    let asset = get(ASSET).await;
    assert_eq!(
        (
            asset.status,
            asset.headers[header::CACHE_CONTROL].to_str().unwrap()
        ),
        (StatusCode::OK, "public, max-age=31536000, immutable")
    );
    assert_eq!(
        get("/assets/missing-0000.js").await.status,
        StatusCode::NOT_FOUND
    );
    // The listed routes answer as their handlers do, never 405.
    assert_eq!(get("/auth/session").await.status, StatusCode::UNAUTHORIZED);
    assert!(get("/auth/login?return=/").await.status.is_redirection());
    assert_ne!(
        plain(&svc, Method::POST, "/auth/logout").await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    assert_ne!(
        plain(&svc, Method::POST, WHOAMI).await.status,
        StatusCode::METHOD_NOT_ALLOWED
    );
    // Everything else, HEAD included, is 405.
    for (method, path) in [
        (Method::HEAD, "/"),
        (Method::HEAD, ASSET),
        (Method::HEAD, "/agents/x"),
        (Method::HEAD, "/auth/session"),
        (Method::PUT, "/"),
        (Method::POST, "/"),
        (Method::DELETE, "/auth/session"),
        (Method::PATCH, ASSET),
        (Method::OPTIONS, WHOAMI),
    ] {
        let a = plain(&svc, method.clone(), path).await;
        assert_eq!(a.status, StatusCode::METHOD_NOT_ALLOWED, "{method} {path}");
        assert_secure(&a.headers, false, path);
    }
}

#[tokio::test]
async fn con_005_headers_every_response() {
    // contract: CON-005 (C-13: the exact §3.8 set on every answer; HSTS only under TLS)
    let w = world(Opts::default()).await;
    let s = w.sign_in().await;
    for tls in [false, true] {
        let svc = built(&w).with_tls(tls);
        let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
        let answers = [
            ("page", plain(&svc, Method::GET, "/").await),
            ("asset", plain(&svc, Method::GET, ASSET).await),
            ("404", plain(&svc, Method::GET, "/assets/nope.js").await),
            ("405", plain(&svc, Method::PUT, "/").await),
            (
                "session",
                send(
                    &svc,
                    request(Method::GET, "/auth/session", &[("cookie", &cookie)], vec![]),
                )
                .await,
            ),
            (
                "grpc-web",
                call(&svc, &s, WHOAMI, super::web::frame(&super::flow::whoami())).await,
            ),
            (
                "not built",
                plain(
                    &w.console
                        .clone()
                        .with_assets(Assets::from_files(&[]))
                        .with_tls(tls),
                    Method::GET,
                    "/",
                )
                .await,
            ),
        ];
        for (what, a) in &answers {
            assert_secure(&a.headers, tls, what);
        }
        assert_eq!(answers[6].1.body, NOT_BUILT.as_bytes());
    }
}

async fn call(svc: &ConsoleService, s: &Signed, path: &str, body: Vec<u8>) -> Answer {
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let headers = [
        ("content-type", "application/grpc-web+proto"),
        ("origin", ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", s.csrf.as_str()),
    ];
    send(svc, request(Method::POST, path, &headers, body)).await
}

#[tokio::test]
async fn api_009_console_request_size() {
    // contract: API-009 (C-28: over-limit requests through the console are RESOURCE_EXHAUSTED by
    // the API's own limits; the PAYLOAD_TOO_LARGE detail shows no handler answered)
    let w = world(Opts::default()).await;
    let s = w.sign_in().await;
    for (path, len) in [
        (WHOAMI, 4 * 1024 * 1024 + 1),
        ("/fort.v1.PolicyService/ApplyBundle", 16 * 1024 * 1024 + 1),
    ] {
        // A gRPC-web frame header declaring `len` bytes: the limit is checked on the prefix.
        let mut frame = vec![0u8];
        frame.extend_from_slice(&u32::try_from(len).unwrap().to_be_bytes());
        let a = call(&w.console, &s, path, frame).await;
        let trailers = web_trailers(&a.body).unwrap_or_else(|| a.headers.clone());
        let status = tonic::Status::from_header_map(&trailers).expect("a gRPC status");
        assert_eq!(status.code(), tonic::Code::ResourceExhausted, "{path}");
        let rpc = RpcStatus::decode(status.details()).unwrap();
        let detail = rpc.details.first().expect("one ErrorDetail");
        assert_eq!(
            ErrorDetail::decode(detail.value.as_slice()).unwrap().code,
            ErrorCode::PayloadTooLarge as i32,
            "{path}"
        );
    }
}

/// `google.rpc.Status`, as fort-api packs its `ErrorDetail` (fort-api `error::pack`).
#[derive(Clone, PartialEq, prost::Message)]
struct RpcStatus {
    #[prost(int32, tag = "1")]
    code: i32,
    #[prost(string, tag = "2")]
    message: String,
    #[prost(message, repeated, tag = "3")]
    details: Vec<AnyMsg>,
}

/// `google.protobuf.Any`.
#[derive(Clone, PartialEq, prost::Message)]
struct AnyMsg {
    #[prost(string, tag = "1")]
    type_url: String,
    #[prost(bytes = "vec", tag = "2")]
    value: Vec<u8>,
}

/// A raw HTTP/1.1 `GET /` over `io`: the status code and the headers.
async fn get_root<IO: AsyncRead + AsyncWrite + Unpin>(mut io: IO) -> (u16, String) {
    io.write_all(b"GET / HTTP/1.1\r\nhost: 127.0.0.1\r\nconnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), io.read_to_end(&mut out)).await;
    let text = String::from_utf8_lossy(&out).into_owned();
    let code = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, text.to_ascii_lowercase())
}

/// An operator CA and a leaf for 127.0.0.1, written as PEM files; the CA's DER for clients.
pub(super) fn operator_cert(
    dir: &std::path::Path,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    CertificateDer<'static>,
) {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = rcgen::CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf = rcgen::CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &ca)
        .unwrap();
    let (cert, key) = (dir.join("console.crt"), dir.join("console.key"));
    std::fs::write(&cert, leaf.pem()).unwrap();
    std::fs::write(&key, leaf_key.serialize_pem()).unwrap();
    (cert, key, ca.der().clone())
}

pub(super) async fn tls_client(
    addr: SocketAddr,
    ca: &CertificateDer<'static>,
    alpn: &[&[u8]],
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.clone()).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::try_from("127.0.0.1").unwrap();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, tcp)
        .await
        .unwrap()
}

#[tokio::test]
async fn api_001_console_plain_http_loopback_only() {
    // contract: API-001 (owner D10: plain HTTP only on a loopback console listener; TLS with the
    // operator's certificate, h2 offered, the served chain only the operator's)
    let w = world(Opts::default()).await;
    let svc = built(&w).with_assets(Assets::from_files(&[]));
    let stop = CancellationToken::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let running = start(svc.clone(), listener, None, LIMITS).await.unwrap();
    let addr = running.local_addr();
    let task = tokio::spawn(running.run(stop.clone()));
    let (code, text) = get_root(TcpStream::connect(addr).await.unwrap()).await;
    assert_eq!(code, 200);
    assert!(
        text.contains("console not built") && text.contains("content-security-policy"),
        "{text}"
    );
    stop.cancel();
    task.await.unwrap().unwrap();

    // TLS: the operator's certificate; HSTS on.
    let (cert, key, ca) = operator_cert(&w.dir);
    let mut config = console_config(&Opts::default(), None);
    config.tls_cert = Some(cert.clone());
    config.tls_key = Some(key);
    let acceptor = load_tls(&config).unwrap().expect("TLS is configured");
    let stop = CancellationToken::new();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let running = start(svc.clone().with_tls(true), listener, Some(acceptor), LIMITS)
        .await
        .unwrap();
    let addr = running.local_addr();
    let task = tokio::spawn(running.run(stop.clone()));
    let h2 = tls_client(addr, &ca, &[b"h2", b"http/1.1"]).await;
    assert_eq!(h2.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let chain = h2.get_ref().1.peer_certificates().unwrap().to_vec();
    let leaf = CertificateDer::pem_file_iter(&cert)
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    assert_eq!(chain, vec![leaf], "the operator's chain only, no Fort CA");
    let (code, text) = get_root(tls_client(addr, &ca, &[b"http/1.1"]).await).await;
    assert_eq!(code, 200);
    assert!(
        text.contains("strict-transport-security: max-age=31536000"),
        "{text}"
    );
    // A plain request to the TLS listener gets no HTTP answer.
    assert_eq!(get_root(TcpStream::connect(addr).await.unwrap()).await.0, 0);
    stop.cancel();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn con_006_plain_not_loopback_refused() {
    // contract: CON-006 (C-15: `serve` refuses plain HTTP on a non-loopback address, records nothing)
    let w = world(Opts::default()).await;
    let Ok(listener) = TcpListener::bind("0.0.0.0:0").await else {
        return;
    };
    let before = w.ledger.records().len();
    let err = start(w.console.clone(), listener, None, LIMITS)
        .await
        .unwrap_err();
    assert!(
        matches!(err, ConsoleError::PlainNotLoopback(a) if a.ip().is_unspecified()),
        "{err}"
    );
    assert_eq!(w.ledger.records().len(), before, "nothing recorded");
}

#[tokio::test]
async fn console_listener_started_before_accept() {
    // design/17 §6: a listener that can't record its start doesn't start; `stopped` at shutdown.
    let w = world(Opts::default()).await;
    w.ledger.fail_next_durable(&LedgerError::Invalid("down"), 1);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    assert!(matches!(
        start(w.console.clone(), listener, None, LIMITS).await,
        Err(ConsoleError::Ledger)
    ));
    assert!(TcpStream::connect(addr).await.is_err(), "nothing listens");
    let kinds = |w: &World| {
        w.ledger
            .records()
            .iter()
            .map(|r| format!("{:?}", r.body()))
            .filter(|b| b.contains("ConsoleListener"))
            .collect::<Vec<_>>()
    };
    // The refused start's record was appended but never became durable.
    let refused = kinds(&w).len();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let running = start(w.console.clone(), listener, None, LIMITS)
        .await
        .unwrap();
    assert_eq!(kinds(&w).len(), refused + 1);
    assert!(kinds(&w).last().unwrap().contains("Started"));
    let stop = CancellationToken::new();
    stop.cancel();
    running.run(stop).await.unwrap();
    // `stopped` is spawned (best effort), so it lands shortly after `run` returns.
    tokio::time::timeout(Duration::from_secs(5), async {
        while !kinds(&w).last().unwrap().contains("Stopped") {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("console_listener stopped is recorded");
}

#[tokio::test]
async fn console_streams_end_unavailable_on_shutdown() {
    // design/17 §3.9: open gRPC-web streams end with UNAVAILABLE when the listener shuts down.
    let w = world(Opts {
        stub_api: true,
        ..Opts::default()
    })
    .await;
    let s = w.sign_in().await;
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let req = request(
        Method::POST,
        "/fort.v1.ApprovalService/WatchApprovals",
        &[
            ("content-type", "application/grpc-web+proto"),
            ("origin", ORIGIN),
            ("cookie", &cookie),
            ("x-fort-csrf", &s.csrf),
        ],
        super::web::frame(&fort_proto::v1::WatchApprovalsRequest::default()),
    );
    let before = w.api_calls();
    let watch = tokio::spawn(send(&w.console, req));
    while w.api_calls() == before {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // The listener's shutdown starts: its first step cancels the service's stream token.
    w.console.streams.cancel();
    let a = tokio::time::timeout(Duration::from_secs(5), watch)
        .await
        .expect("the stream ends")
        .unwrap();
    let t = web_trailers(&a.body).expect("a gRPC-web trailer frame");
    assert_eq!(t["grpc-status"], "14");
    assert_eq!(t["grpc-message"], "fortd%20is%20shutting%20down");
    // A new call after shutdown started never reaches the API.
    let calls = w.api_calls();
    let late = call(
        &w.console,
        &s,
        WHOAMI,
        super::web::frame(&super::flow::whoami()),
    )
    .await;
    assert_eq!(late.grpc_status().map(|(c, _)| c), Some("14".to_owned()));
    assert_eq!(w.api_calls(), calls);
}
