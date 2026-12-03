//! Response metadata belongs to the admitted entry; callers cannot supply it.
use super::{
    flow::{ORIGIN, WHOAMI, whoami},
    harness::{Opts, world},
};
use crate::auth_routes::SESSION_COOKIE;
use std::convert::Infallible;
use tokio_util::sync::CancellationToken;
use tonic::body::Body;
use tonic::codegen::http::{self, HeaderValue, StatusCode};

#[tokio::test]
async fn con_004_generation_is_response_only_from_admitted_entry() {
    // contract: CON-004
    // contract: CON-003
    // contract: CON-008
    let w = world(Opts::default()).await;
    let s = w.sign_in().await;
    let info: serde_json::Value =
        serde_json::from_slice(&w.session_info(&s.cookie).await.body).unwrap();
    let marker = info["session_generation"].as_str().unwrap();
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let lookalike = "aa".repeat(32);
    let mut headers = vec![
        ("content-type", "application/grpc-web+proto"),
        ("origin", ORIGIN),
        ("x-fort-session-generation", lookalike.as_str()),
    ];
    // Possession of the marker authenticates nothing.
    let no_cookie = w.raw_call(WHOAMI, &headers, &whoami()).await;
    assert_eq!(no_cookie.status, StatusCode::UNAUTHORIZED);
    assert!(!no_cookie.headers.contains_key("x-fort-session-generation"));
    headers.push(("cookie", cookie.as_str()));
    let no_csrf = w.raw_call(WHOAMI, &headers, &whoami()).await;
    assert_eq!(no_csrf.status, StatusCode::FORBIDDEN);
    assert!(!no_csrf.headers.contains_key("x-fort-session-generation"));
    headers.push(("x-fort-csrf", s.csrf.as_str()));
    let admitted = w.raw_call(WHOAMI, &headers, &whoami()).await;
    assert_eq!(admitted.headers["x-fort-session-generation"], marker);
    for status in ["0", "7", "16"] {
        let api = tower::service_fn(move |req: http::Request<Body>| async move {
            assert!(!req.headers().contains_key("x-fort-session-generation"));
            let mut resp = http::Response::new(Body::empty());
            resp.headers_mut()
                .insert("grpc-status", HeaderValue::from_static(status));
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static("application/grpc"));
            resp.headers_mut().append(
                "x-fort-session-generation",
                HeaderValue::from_static("spoofed-inner-value"),
            );
            resp.headers_mut().append(
                "x-fort-session-generation",
                HeaderValue::from_static("second-inner-value"),
            );
            Ok::<_, Infallible>(resp)
        });
        let mut svc = w.console.clone();
        svc.guard.api = crate::grpcweb::web_api(
            tower::util::BoxCloneService::new(api),
            CancellationToken::new(),
        );
        let answer = super::web::send(
            &svc,
            super::web::request(
                http::Method::POST,
                WHOAMI,
                &headers,
                super::web::frame(&whoami()),
            ),
        )
        .await;
        if status == "16" {
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
            assert!(!answer.headers.contains_key("x-fort-session-generation"));
        } else {
            assert_eq!(answer.status, StatusCode::OK);
            assert_eq!(answer.headers["x-fort-session-generation"], marker);
            assert_eq!(
                answer
                    .headers
                    .get_all("x-fort-session-generation")
                    .iter()
                    .count(),
                1
            );
        }
    }
}

#[tokio::test]
async fn con_008_held_response_keeps_its_admitted_generation() {
    // contract: CON-008
    let w = world(Opts::default()).await;
    let a = w.sign_in().await;
    let before: serde_json::Value =
        serde_json::from_slice(&w.session_info(&a.cookie).await.body).unwrap();
    let entered = std::sync::Arc::new(tokio::sync::Notify::new());
    let release = std::sync::Arc::new(tokio::sync::Notify::new());
    let (reached, wait) = (entered.clone(), release.clone());
    let api = tower::service_fn(move |_req: http::Request<Body>| {
        let (reached, wait) = (reached.clone(), wait.clone());
        async move {
            reached.notify_one();
            wait.notified().await;
            let mut resp = http::Response::new(Body::empty());
            resp.headers_mut()
                .insert("grpc-status", HeaderValue::from_static("0"));
            resp.headers_mut()
                .insert("content-type", HeaderValue::from_static("application/grpc"));
            Ok::<_, Infallible>(resp)
        }
    });
    let mut svc = w.console.clone();
    svc.guard.api = crate::grpcweb::web_api(
        tower::util::BoxCloneService::new(api),
        CancellationToken::new(),
    );
    let old_cookie = a.cookie.clone();
    let answer = tokio::spawn(async move {
        super::web::send(
            &svc,
            super::web::request(
                http::Method::POST,
                WHOAMI,
                &[
                    ("content-type", "application/grpc-web+proto"),
                    ("origin", ORIGIN),
                    ("cookie", &format!("{SESSION_COOKIE}={}", a.cookie)),
                    ("x-fort-csrf", &a.csrf),
                ],
                super::web::frame(&whoami()),
            ),
        )
        .await
    });
    tokio::time::timeout(std::time::Duration::from_secs(2), entered.notified())
        .await
        .unwrap();
    let start = w.start().await;
    let cb = w.at_idp(&start.answer.location()).await;
    let cookies = format!(
        "{}={}; {SESSION_COOKIE}={old_cookie}",
        crate::auth_routes::LOGIN_COOKIE,
        start.state_cookie
    );
    let replacement = super::web::send(
        &w.console,
        super::web::request(http::Method::GET, &cb, &[("cookie", &cookies)], vec![]),
    )
    .await;
    assert_eq!(replacement.status, StatusCode::SEE_OTHER);
    let b = replacement.cookie(SESSION_COOKIE).unwrap();
    let after: serde_json::Value = serde_json::from_slice(&w.session_info(&b).await.body).unwrap();
    assert_ne!(before["session_generation"], after["session_generation"]);
    release.notify_one();
    let old = tokio::time::timeout(std::time::Duration::from_secs(2), answer)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        old.headers["x-fort-session-generation"],
        before["session_generation"].as_str().unwrap()
    );
}
