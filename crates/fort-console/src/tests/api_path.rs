//! The API path: CON-003, CON-004, CON-009 (design/17 C-06…C-10) and the route table.

use fort_core::clock::Clock as _;
use fort_core::identity::Permission;
use fort_proto::v1::BeginDecisionRequest;
use tonic::codegen::http::{Method, StatusCode};
use tower::ServiceExt as _;

use super::flow::{ORIGIN, WHOAMI, whoami};
use super::harness::{Opts, world};
use super::web::{frame, read, request, send};
use crate::auth_routes::SESSION_COOKIE;
use crate::metrics::Rejected;

fn headers<'a>(
    cookie: &'a str,
    origin: Option<&'a str>,
    csrf: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    let mut h = vec![
        ("content-type", "application/grpc-web+proto"),
        ("cookie", cookie),
    ];
    if let Some(o) = origin {
        h.push(("origin", o));
    }
    if let Some(c) = csrf {
        h.push(("x-fort-csrf", c));
    }
    h
}

#[tokio::test]
async fn con_003_csrf_required() {
    // contract: CON-003
    let w = world(Opts::default()).await;
    let s = w.sign_in().await;
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let wrong = "A".repeat(43);
    for csrf in [None, Some(wrong.as_str()), Some("")] {
        let a = w
            .raw_call(WHOAMI, &headers(&cookie, Some(ORIGIN), csrf), &whoami())
            .await;
        assert_eq!(a.status, StatusCode::FORBIDDEN);
        assert_eq!(a.error(), "csrf");
    }
    assert_eq!(w.api_calls(), 0, "the API router is never reached");
    assert_eq!(w.metrics.rejected(Rejected::Csrf), 3);
    let ok = w.call(&s, WHOAMI, &whoami()).await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(w.api_calls(), 1);
}

#[tokio::test]
async fn con_003_origin_exact() {
    // contract: CON-003
    let w = world(Opts::default()).await;
    let s = w.sign_in().await;
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let others = [
        Some("https://evil.example"),
        None,
        Some("http://127.0.0.1:7451/"),
        Some("http://127.0.0.1:7452"),
        Some("http://localhost:7451"),
    ];
    for origin in others {
        let a = w
            .raw_call(WHOAMI, &headers(&cookie, origin, Some(&s.csrf)), &whoami())
            .await;
        assert_eq!(a.status, StatusCode::FORBIDDEN, "{origin:?}");
        assert_eq!(a.error(), "origin");
    }
    for ct in [
        "application/grpc-web-text+proto",
        "application/json",
        "application/grpc",
        "application/grpc-web",
    ] {
        let mut h = headers(&cookie, Some(ORIGIN), Some(&s.csrf));
        h[0] = ("content-type", ct);
        let a = w.raw_call(WHOAMI, &h, &whoami()).await;
        assert_eq!(a.status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{ct}");
    }
    assert_eq!(w.api_calls(), 0);
    let mut h = headers(&cookie, Some(ORIGIN), Some(&s.csrf));
    h[0] = ("content-type", "application/grpc-web+proto; charset=utf-8");
    assert_eq!(
        w.raw_call(WHOAMI, &h, &whoami()).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn con_004_client_bearer_ignored() {
    // contract: CON-004
    let w = world(Opts::default()).await;
    let now_s = w.clock.now().as_millis() / 1000;
    let cli = w.idp.mint(&w.idp.valid_claims("mallory", now_s)).unwrap();
    let bearer = format!("Bearer {cli}");
    let h = [
        ("content-type", "application/grpc-web+proto"),
        ("origin", ORIGIN),
        ("authorization", bearer.as_str()),
    ];
    let a = w.raw_call(WHOAMI, &h, &whoami()).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    assert_eq!(a.error(), "no_session");
    assert_eq!(w.api_calls(), 0);
    // With a session, the client's header is replaced by the session's bearer.
    let s = w.sign_in().await;
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let mut with = headers(&cookie, Some(ORIGIN), Some(&s.csrf));
    with.push(("authorization", bearer.as_str()));
    with.push(("authorization", "Bearer second"));
    assert_eq!(
        w.raw_call(WHOAMI, &with, &whoami()).await.status,
        StatusCode::OK
    );
    let seen = w
        .api
        .authorizations
        .lock()
        .unwrap()
        .last()
        .cloned()
        .unwrap();
    assert_eq!(seen.len(), 1, "exactly one authorization reaches the API");
    assert_ne!(seen[0], bearer);
    let held = super::harness::held_tokens(&w, &s.cookie).await;
    assert_eq!(seen[0], format!("Bearer {}", held[0]));
}

#[tokio::test]
async fn con_009_same_authz_as_api() {
    // contract: CON-009 (C-10)
    let w = world(Opts::default()).await;
    let s = w.sign_in().await;
    let info: serde_json::Value =
        serde_json::from_slice(&w.session_info(&s.cookie).await.body).unwrap();
    let msg = BeginDecisionRequest {
        approval_id: ulid::Ulid::generate().to_string(),
        decision: 1,
        grant_scope: 1,
        comment: String::new(),
    };
    let path = "/fort.v1.ApprovalService/BeginDecision";
    let via_console = w.call(&s, path, &msg).await;
    assert_eq!(
        via_console.headers["x-fort-session-generation"],
        info["session_generation"].as_str().unwrap()
    );
    assert_eq!(
        via_console.grpc_status().unwrap().0,
        "7",
        "PERMISSION_DENIED"
    );
    // The same call straight to the API with the session's own bearer.
    let held = super::harness::held_tokens(&w, &s.cookie).await;
    let bearer = format!("Bearer {}", held[0]);
    let mut req = request(
        Method::POST,
        path,
        &[
            ("content-type", "application/grpc"),
            ("te", "trailers"),
            ("authorization", &bearer),
        ],
        frame(&msg),
    );
    *req.version_mut() = tonic::codegen::http::Version::HTTP_2;
    let direct = read(w.direct.clone().oneshot(req).await.unwrap()).await;
    let detail = |h: &tonic::codegen::http::HeaderMap| h.get("grpc-status-details-bin").cloned();
    assert_eq!(direct.grpc_status(), via_console.grpc_status());
    assert!(detail(&direct.headers).is_some());
    assert_eq!(
        detail(&direct.headers),
        detail(&via_console.headers),
        "the same ErrorDetail"
    );
    // The principal the API checked is the session's, and no other identity was used.
    let seen = w.grants.seen.lock().unwrap().clone();
    assert!(!seen.is_empty());
    let first = seen[0];
    assert!(seen.iter().all(|p| *p == first));
    w.grants
        .held
        .lock()
        .unwrap()
        .push((first, Permission::ApprovalsDecide));
    let allowed = w.call(&s, path, &msg).await;
    assert_eq!(
        allowed.headers["x-fort-session-generation"],
        info["session_generation"].as_str().unwrap()
    );
    assert_ne!(
        allowed.grpc_status().unwrap().0,
        "7",
        "granted, the API's own answer"
    );
}

#[tokio::test]
async fn routes_outside_auth_and_api() {
    let w = world(Opts::default()).await;
    // Any other GET is the SPA shell (or the not-built page), §2.2; the full table is
    // `served::con_001_route_table`.
    let get = send(&w.console, request(Method::GET, "/index.html", &[], vec![])).await;
    assert_eq!(get.status, StatusCode::OK);
    for (m, p) in [
        (Method::PUT, "/x"),
        (Method::OPTIONS, "/fort.v1.IdentityService/WhoAmI"),
    ] {
        let a = send(&w.console, request(m.clone(), p, &[], vec![])).await;
        assert!(
            matches!(
                a.status,
                StatusCode::METHOD_NOT_ALLOWED | StatusCode::NOT_FOUND
            ),
            "{m} {p}"
        );
        assert!(
            a.headers
                .keys()
                .all(|k| !k.as_str().starts_with("access-control-"))
        );
    }
    let a = send(
        &w.console,
        request(Method::GET, "/auth/logout", &[], vec![]),
    )
    .await;
    assert_eq!(a.status, StatusCode::METHOD_NOT_ALLOWED);
    // A request without the listener's peer information is refused.
    let mut req = request(Method::GET, "/auth/login", &[], vec![]);
    req.extensions_mut().clear();
    assert_eq!(
        send(&w.console, req).await.status,
        StatusCode::INTERNAL_SERVER_ERROR
    );
}
