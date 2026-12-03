//! The real callback's private factory seam, reached over the console HTTP service.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "tests"
)]
use super::*;
use crate::tests::{
    flow::WHOAMI,
    harness::{Opts, world},
    web::{request, send},
};
use std::sync::atomic::{AtomicUsize, Ordering};
use tonic::codegen::http::Method;

#[tokio::test]
async fn con_002_callback_generation_factory_failure_is_refused() {
    // contract: CON-002
    // contract: CON-008
    let w = world(Opts::default()).await;
    let old = w.sign_in().await;
    let before = w.ledger.records().len();
    let started = w.start().await;
    let cb = w.at_idp(&started.answer.location()).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let mut svc = w.console.clone();
    svc.auth = axum::Router::new()
        .route(
            "/auth/callback",
            axum::routing::get(move |st, conn, h, q| {
                let count = count.clone();
                callback_with_generation(st, conn, h, q, move || {
                    count.fetch_add(1, Ordering::SeqCst);
                    None
                })
            }),
        )
        .with_state(svc.auth_state.clone());
    let cookie = format!(
        "{LOGIN_COOKIE}={}; {SESSION_COOKIE}={}",
        started.state_cookie, old.cookie
    );
    let answer = send(
        &svc,
        request(Method::GET, &cb, &[("cookie", &cookie)], vec![]),
    )
    .await;
    assert_eq!(answer.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(answer.text().contains("internal"));
    assert_eq!(answer.headers["cache-control"], "no-store");
    assert!(answer.headers.contains_key("content-security-policy"));
    assert_eq!(answer.cookie(LOGIN_COOKIE).as_deref(), Some(""));
    assert!(answer.cookie(SESSION_COOKIE).is_none());
    assert!(!answer.headers.contains_key("location"));
    assert_eq!(w.console.guard.sessions.len(), 1);
    assert_eq!(w.ledger.records().len(), before);
    assert_eq!(w.session_info(&old.cookie).await.status, StatusCode::OK);
    let again = send(
        &svc,
        request(Method::GET, &cb, &[("cookie", &cookie)], vec![]),
    )
    .await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn con_002_callback_factory_success_and_auth_checks() {
    // contract: CON-002
    // contract: CON-007
    let w = world(Opts::default()).await;
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let mut svc = w.console.clone();
    svc.auth = axum::Router::new()
        .route(
            "/auth/callback",
            axum::routing::get(move |st, conn, h, q| {
                let count = count.clone();
                callback_with_generation(st, conn, h, q, move || {
                    count.fetch_add(1, Ordering::SeqCst);
                    Some(crate::session::UiGeneration::for_test([0x51; 32]))
                })
            }),
        )
        .with_state(svc.auth_state.clone());
    let started = w.start().await;
    let cb = w.at_idp(&started.answer.location()).await;
    let wrong = send(
        &svc,
        request(
            Method::GET,
            &cb,
            &[("cookie", "__Host-fort_login=wrong")],
            vec![],
        ),
    )
    .await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let cookie = format!("{LOGIN_COOKIE}={}", started.state_cookie);
    let answer = send(
        &svc,
        request(Method::GET, &cb, &[("cookie", &cookie)], vec![]),
    )
    .await;
    assert_eq!(answer.status, StatusCode::SEE_OTHER);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let id = answer.cookie(SESSION_COOKIE).unwrap();
    let info = w.session_info(&id).await;
    let json: serde_json::Value = serde_json::from_slice(&info.body).unwrap();
    let marker = "51".repeat(32);
    assert_eq!(json["session_generation"], marker);
    assert_ne!(json["csrf_token"].as_str().unwrap(), marker);
    let signed = crate::tests::flow::Signed {
        cookie: id,
        csrf: json["csrf_token"].as_str().unwrap().to_owned(),
    };
    let rpc = w.call(&signed, WHOAMI, &crate::tests::flow::whoami()).await;
    assert_eq!(rpc.headers["x-fort-session-generation"], marker);
}

#[tokio::test]
async fn con_007_factory_never_runs_before_nonce_and_bearer_verification() {
    // contract: CON-007
    // contract: CON-002
    for mode in 0..3 {
        let w = world(Opts::default()).await;
        match mode {
            0 => w
                .idp
                .set_code_nonce(fort_testkit::idp::CodeNonce::Fixed("wrong".into())),
            1 => w.idp.set_code_nonce(fort_testkit::idp::CodeNonce::Omit),
            _ => w
                .idp
                .set_code_id_token_aud(Some(serde_json::json!("wrong-audience"))),
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let mut svc = w.console.clone();
        svc.auth = axum::Router::new()
            .route(
                "/auth/callback",
                axum::routing::get(move |st, conn, h, q| {
                    let count = count.clone();
                    callback_with_generation(st, conn, h, q, move || {
                        count.fetch_add(1, Ordering::SeqCst);
                        Some(UiGeneration::for_test([0x51; 32]))
                    })
                }),
            )
            .with_state(svc.auth_state.clone());
        let start = w.start().await;
        let cb = w.at_idp(&start.answer.location()).await;
        let cookie = format!("{LOGIN_COOKIE}={}", start.state_cookie);
        let answer = send(
            &svc,
            request(Method::GET, &cb, &[("cookie", &cookie)], vec![]),
        )
        .await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(w.console.guard.sessions.len(), 0);
        assert!(answer.cookie(SESSION_COOKIE).is_none());
    }
}
