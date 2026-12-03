#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::convert::Infallible;
use std::fmt::Write as _;
use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use fort_core::identity::{Permission, ProjectSet, Scope};
use fort_proto::v1::{
    BundleSource, ErrorCode, ErrorDetail, GetAgentRequest, GetCheckpointRequest, HealthRequest,
    ListAgentsRequest, ValidateBundleRequest,
};
use prost::Message;
use tonic::body::Body;
use tonic::codegen::http;
use tonic::transport::server::TcpConnectInfo;
use tonic::{Code, Status};
use tower::{Layer as _, ServiceExt as _};

use super::test_support::{BILLING, SRE_AGENT, UNKNOWN_AGENT, fixture, project};
use super::{AuthzLayer, CallContext, ResolvedScope};
use crate::ApiError;
use crate::error::tests::detail_of;

/// A gRPC request carrying `frame` on the TLS listener, with `bearer` if any.
pub(crate) fn raw(path: &str, frame: Vec<u8>, bearer: Option<&str>) -> http::Request<Body> {
    let mut b = http::Request::post(path)
        .header("content-type", "application/grpc")
        .header("te", "trailers");
    if let Some(t) = bearer {
        b = b.header("authorization", t);
    }
    let mut req = b
        .body(Body::new(Once(Some(hyper::body::Bytes::from(frame)))))
        .unwrap();
    req.extensions_mut().insert(TcpConnectInfo {
        local_addr: None,
        remote_addr: Some(SocketAddr::from(([127, 0, 0, 1], 40_000))),
    });
    req
}

/// A body of one data frame.
pub(crate) struct Once(pub(crate) Option<hyper::body::Bytes>);

impl hyper::body::Body for Once {
    type Data = hyper::body::Bytes;
    type Error = Infallible;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Infallible>>> {
        std::task::Poll::Ready(self.0.take().map(|b| Ok(hyper::body::Frame::data(b))))
    }
}

/// One framed message.
pub(crate) fn frame(m: &impl Message) -> Vec<u8> {
    let body = m.encode_to_vec();
    let mut out = vec![0];
    out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes());
    out.extend(body);
    out
}

pub(crate) fn grpc(path: &str, m: &impl Message, bearer: Option<&str>) -> http::Request<Body> {
    raw(path, frame(m), bearer)
}

pub(crate) async fn status_of(resp: http::Response<Body>) -> Status {
    Status::from_header_map(resp.headers()).expect("a trailers-only response")
}

/// A boxed inner service.
type Inner = tower::util::BoxCloneService<http::Request<Body>, http::Response<Body>, Infallible>;

/// The layer over an inner service that records the `CallContext` it was handed.
fn recording(deps: &crate::ApiDeps) -> (super::AuthzService<Inner>, Arc<Mutex<Vec<CallContext>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let s = seen.clone();
    let inner = tower::service_fn(move |req: http::Request<Body>| {
        let s = s.clone();
        async move {
            if let Some(ctx) = req.extensions().get::<CallContext>() {
                s.lock().unwrap().push(ctx.clone());
            }
            Ok::<_, Infallible>(Status::from(ApiError::NotImplemented { rpc: "test" }).into_http())
        }
    });
    let inner = tower::util::BoxCloneService::new(inner);
    (
        AuthzLayer::new(Arc::new(crate::shared(deps, crate::authz::Entry::Network))).layer(inner),
        seen,
    )
}

const GET_AGENT: &str = "/fort.v1.AgentService/GetAgent";
const LIST_AGENTS: &str = "/fort.v1.AgentService/ListAgents";

#[tokio::test]
async fn api_004_list_filter_before_pagination() {
    // contract: API-004 (layer half: list RPCs never fail for lack of scope; the handler gets
    // the caller's project set, and a filter outside it is refused)
    let f = fixture();
    f.authz
        .grant(1, Permission::AgentsRead, Scope::Project(project(BILLING)));
    let (svc, seen) = recording(&f.deps);
    let all = ListAgentsRequest::default();
    let resp = svc
        .clone()
        .oneshot(grpc(LIST_AGENTS, &all, Some("Bearer 1")))
        .await
        .unwrap();
    assert_eq!(
        status_of(resp).await.code(),
        Code::Unimplemented,
        "reached the handler"
    );
    let ctx = seen.lock().unwrap().pop().unwrap();
    let billing_only = ProjectSet::Some([project(BILLING)].into());
    assert_eq!(ctx.scope, ResolvedScope::List(billing_only.clone()));
    let mine = ListAgentsRequest {
        project: "billing".into(),
        ..ListAgentsRequest::default()
    };
    let resp = svc
        .clone()
        .oneshot(grpc(LIST_AGENTS, &mine, Some("Bearer 1")))
        .await
        .unwrap();
    assert_eq!(status_of(resp).await.code(), Code::Unimplemented);
    assert_eq!(
        seen.lock().unwrap().pop().unwrap().scope,
        ResolvedScope::List(billing_only)
    );
    let other = ListAgentsRequest {
        project: "sre".into(),
        ..ListAgentsRequest::default()
    };
    let resp = svc
        .clone()
        .oneshot(grpc(LIST_AGENTS, &other, Some("Bearer 1")))
        .await
        .unwrap();
    let st = status_of(resp).await;
    assert_eq!(st.code(), Code::PermissionDenied);
    // Shown as the caller sent it, never as a lookup resolved it (API-010).
    assert_eq!(detail_of(&st).missing_permissions[0].scope, "project:sre");
    assert!(
        seen.lock().unwrap().is_empty(),
        "the handler was not reached"
    );
    assert_eq!(
        f.sink.records.lock().unwrap().len(),
        1,
        "the denial is ledgered"
    );
}

fn agent(id: &str) -> GetAgentRequest {
    GetAgentRequest {
        agent_id: id.into(),
    }
}

#[tokio::test]
async fn api_010_existence_hiding() {
    // contract: API-010 (an unknown target is NOT_FOUND only for a global holder; otherwise
    // PERMISSION_DENIED like an existing-but-forbidden one) — vectors V1, V2, V3
    let f = fixture();
    f.authz
        .grant(2, Permission::AgentsRead, Scope::Project(project(BILLING)));
    f.authz.grant(3, Permission::AgentsRead, Scope::Global);
    let router = crate::router(&f.deps);
    let get = |id: &str, who: &str| {
        router
            .clone()
            .oneshot(grpc(GET_AGENT, &agent(id), Some(who)))
    };
    // V1: an existing agent in another project.
    let existing = status_of(get(SRE_AGENT, "Bearer 2").await.unwrap()).await;
    assert_eq!(existing.code(), Code::PermissionDenied);
    let d1 = detail_of(&existing);
    assert_eq!(d1.missing_permissions[0].permission, "agents:read");
    // The agent's project comes from a lookup, so it is not shown (API-010).
    assert_eq!(d1.missing_permissions[0].scope, "");
    // V2: an unknown agent: the complete answer is the same, except for the id the caller sent.
    let unknown = status_of(get(UNKNOWN_AGENT, "Bearer 2").await.unwrap()).await;
    assert_eq!(unknown.code(), Code::PermissionDenied);
    assert_eq!(unknown.message(), existing.message());
    let same = |mut d: fort_proto::v1::ErrorDetail, id: &str| {
        d.request_id.clear();
        for m in &mut d.missing_permissions {
            m.object = m.object.replace(id, "<id>");
        }
        d
    };
    assert_eq!(
        same(detail_of(&unknown), UNKNOWN_AGENT),
        same(d1, SRE_AGENT)
    );
    // V3: a global viewer learns that it does not exist.
    let global = status_of(get(UNKNOWN_AGENT, "Bearer 3").await.unwrap()).await;
    assert_eq!(global.code(), Code::NotFound);
    // …and reaches the handler for an existing one.
    let ok = status_of(get(SRE_AGENT, "Bearer 3").await.unwrap()).await;
    assert_eq!(detail_of(&ok).reason, "not_implemented");
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one router, each size boundary in turn"
)]
async fn api_009_size_limits() {
    // contract: API-009 (requests over 4 MiB, 16 MiB for bundle RPCs, are RESOURCE_EXHAUSTED
    // before anything decodes them; authentication, which reads no body, comes first)
    let f = fixture();
    f.authz.grant(1, Permission::PolicyRead, Scope::Global);
    let router = crate::router(&f.deps);
    let too_large = |path: &str, len: u32| {
        let mut prefix = vec![0];
        prefix.extend_from_slice(&len.to_be_bytes());
        router.clone().oneshot(raw(path, prefix, Some("Bearer 1")))
    };
    for (path, len) in [
        (GET_AGENT, 4 * 1024 * 1024 + 1),
        ("/fort.v1.SystemService/Health", 4 * 1024 * 1024 + 1),
        (
            "/fort.v1.PolicyService/ValidateBundle",
            16 * 1024 * 1024 + 1,
        ),
        (
            "/fort.v1.PolicyService/BeginApplyStepUp",
            16 * 1024 * 1024 + 1,
        ),
    ] {
        let st = status_of(too_large(path, len).await.unwrap()).await;
        assert_eq!(st.code(), Code::ResourceExhausted, "{path}");
        assert_eq!(detail_of(&st).code, ErrorCode::PayloadTooLarge as i32);
    }
    // Authenticated first (Health is `none`), then refused on the length prefix alone.
    assert_eq!(f.authn.seen.lock().unwrap().len(), 3);
    // A 5 MiB bundle passes the size check and reaches its handler.
    let bundle = ValidateBundleRequest {
        project: String::new(),
        bundle: Some(BundleSource {
            archive: vec![7; 5 * 1024 * 1024],
            ..BundleSource::default()
        }),
    };
    let resp = router
        .clone()
        .oneshot(grpc(
            "/fort.v1.PolicyService/ValidateBundle",
            &bundle,
            Some("Bearer 1"),
        ))
        .await
        .unwrap();
    assert_eq!(detail_of(&status_of(resp).await).reason, "not_implemented");
    // `BeginApplyStepUp` carries a whole bundle too: 5 MiB passes the size check and reaches its
    // handler (unwired in this fixture, so UNAVAILABLE), not the 4 MiB request limit.
    let begin = fort_proto::v1::BeginApplyStepUpRequest {
        bundle: Some(BundleSource {
            archive: vec![7; 5 * 1024 * 1024],
            ..BundleSource::default()
        }),
        ..Default::default()
    };
    let resp = router
        .clone()
        .oneshot(grpc(
            "/fort.v1.PolicyService/BeginApplyStepUp",
            &begin,
            Some("Bearer 1"),
        ))
        .await
        .unwrap();
    assert_eq!(status_of(resp).await.code(), Code::Unavailable);
    // A Health request of normal size reaches its handler without authentication.
    let resp = router
        .clone()
        .oneshot(grpc(
            "/fort.v1.SystemService/Health",
            &HealthRequest::default(),
            None,
        ))
        .await
        .unwrap();
    assert_eq!(detail_of(&status_of(resp).await).reason, "not_implemented");
}

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn response_text(resp: &http::Response<Body>) -> String {
    let mut out = String::new();
    for (k, v) in resp.headers() {
        let _ = writeln!(out, "{k}: {}", String::from_utf8_lossy(v.as_bytes()));
    }
    if let Some(d) = Status::from_header_map(resp.headers()) {
        out.push_str(d.message());
        let _ = write!(
            out,
            "{:?}",
            ErrorDetail::decode(
                &*tonic_types::pb::Status::decode(d.details())
                    .map(|s| s
                        .details
                        .first()
                        .map(|a| a.value.clone())
                        .unwrap_or_default())
                    .unwrap_or_default()
            )
            .unwrap_or_default()
        );
    }
    out
}

#[tokio::test]
async fn api_005_response_scan() {
    // contract: API-005 (no secret, token or tool argument in a response or the log)
    let logs = Buf::default();
    let w = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || w.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let f = fixture();
    f.authz.grant(1, Permission::LedgerRead, Scope::Global);
    let router = crate::router(&f.deps);
    let secret = "arc_pat_secretsecre_SECRETSECRETSECRETSECRETSECRETSECRETSECRETSECRETSEC";
    let cases = [
        grpc(
            GET_AGENT,
            &agent(SRE_AGENT),
            Some(&format!("Bearer {secret}")),
        ),
        grpc(GET_AGENT, &agent("SECRET-NOT-AN-ID"), Some("Bearer 1")),
        grpc(
            "/fort.v1.LedgerService/GetCheckpoint",
            &GetCheckpointRequest {
                stream_id: "SECRET:stream".into(),
                seq: 0,
            },
            Some("Bearer 1"),
        ),
        raw(
            GET_AGENT,
            vec![0, 0, 0, 0, 6, b'S', b'E', b'C', b'R', b'E', b'T'],
            Some("Bearer 1"),
        ),
    ];
    for req in cases {
        let resp = router.clone().oneshot(req).await.unwrap();
        let text = response_text(&resp);
        assert!(!text.contains("SECRET") && !text.contains(secret), "{text}");
        assert!(Status::from_header_map(resp.headers()).is_some_and(|s| s.code() != Code::Ok));
    }
    let _ = std::io::stdout().flush();
    let logged = String::from_utf8_lossy(&logs.0.lock().unwrap()).into_owned();
    assert!(!logged.contains("SECRET"), "{logged}");
}

#[tokio::test]
async fn socket_peer_without_credentials_and_unknown_paths_are_refused() {
    let f = fixture();
    let router = crate::router(&f.deps);
    let mut req = grpc(GET_AGENT, &agent(SRE_AGENT), None);
    req.extensions_mut().remove::<TcpConnectInfo>();
    req.extensions_mut()
        .insert(tonic::transport::server::UdsConnectInfo {
            peer_addr: None,
            peer_cred: None,
        });
    let st = status_of(router.clone().oneshot(req).await.unwrap()).await;
    assert_eq!(st.code(), Code::Unauthenticated);
    let st = status_of(
        router
            .clone()
            .oneshot(grpc("/fort.v1.AgentService/Nope", &agent(SRE_AGENT), None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        (st.code(), detail_of(&st).reason.as_str()),
        (Code::Unimplemented, "unknown_method")
    );
    let st = status_of(
        router
            .clone()
            .oneshot(grpc(GET_AGENT, &agent(SRE_AGENT), None))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        (st.code(), detail_of(&st).reason.as_str()),
        (Code::Unauthenticated, "credentials_missing")
    );
}

/// A request body that never sends anything, like a client withholding `END_STREAM`.
pub(crate) struct Withheld;

impl hyper::body::Body for Withheld {
    type Data = hyper::body::Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Pending
    }
}

#[tokio::test]
async fn unauthenticated_calls_are_refused_before_any_body_is_read() {
    // contract: API-001 (authentication comes first: a client without credentials cannot make
    // the server hold a request buffer by withholding the body of a server-streaming call)
    let f = fixture();
    let router = crate::router(&f.deps);
    let mut req = http::Request::post("/fort.v1.AgentService/WatchAgents")
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Body::new(Withheld))
        .unwrap();
    req.extensions_mut().insert(TcpConnectInfo {
        local_addr: None,
        remote_addr: Some(SocketAddr::from(([127, 0, 0, 1], 40_000))),
    });
    let resp = tokio::time::timeout(std::time::Duration::from_secs(2), router.oneshot(req))
        .await
        .expect("answered without waiting for the body")
        .unwrap();
    let st = status_of(resp).await;
    assert_eq!(
        (st.code(), detail_of(&st).reason.as_str()),
        (Code::Unauthenticated, "credentials_missing")
    );
}

#[tokio::test]
async fn two_authorization_values_are_malformed() {
    // contract: API-001 (exactly one `authorization` value; a valid bearer next to another one
    // does not authenticate)
    let f = fixture();
    f.authz.grant(1, Permission::AgentsRead, Scope::Global);
    let router = crate::router(&f.deps);
    let mut req = grpc(GET_AGENT, &agent(SRE_AGENT), Some("Bearer 1"));
    req.headers_mut()
        .append("authorization", "Bearer other".parse().unwrap());
    let st = status_of(router.oneshot(req).await.unwrap()).await;
    assert_eq!(
        (st.code(), detail_of(&st).reason.as_str()),
        (Code::Unauthenticated, "credentials_malformed")
    );
    assert!(
        f.authn.seen.lock().unwrap().is_empty(),
        "never reached the authenticator"
    );
}
