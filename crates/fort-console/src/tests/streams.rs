//! Open streams end when their session ends, with or without further requests (CON-008,
//! design/17 §3.2 "Idle vs. watches"). These use the stub API: ending a stream is the
//! console's job (the session binding and tonic-web's encoding).

use std::time::Duration;

use fort_proto::v1::WatchApprovalsRequest;
use tokio::task::JoinHandle;
use tonic::codegen::http::StatusCode;

use super::flow::{Signed, WHOAMI, whoami};
use super::harness::{Opts, World, world};
use super::web::{Answer, web_trailers};

const WATCH: &str = "/fort.v1.ApprovalService/WatchApprovals";

fn stub(idle: &'static str, max: &'static str) -> Opts {
    Opts {
        stub_api: true,
        idle,
        max,
        ..Opts::default()
    }
}

/// Opens a watch on `s` and waits until the API has it.
async fn open_watch(w: &World, s: &Signed) -> JoinHandle<Answer> {
    let before = w.api_calls();
    let console = w.console.clone();
    let req = super::web::request(
        tonic::codegen::http::Method::POST,
        WATCH,
        &[
            ("content-type", "application/grpc-web+proto"),
            ("origin", super::flow::ORIGIN),
            (
                "cookie",
                &format!("{}={}", crate::auth_routes::SESSION_COOKIE, s.cookie),
            ),
            ("x-fort-csrf", &s.csrf),
        ],
        super::web::frame(&WatchApprovalsRequest::default()),
    );
    let h = tokio::spawn(async move { super::web::send(&console, req).await });
    for _ in 0..200 {
        if w.api_calls() > before {
            return h;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the watch never reached the API");
}

/// The stream ended with the browser-facing `session_ended` trailer frame.
async fn ended(h: JoinHandle<Answer>) {
    let a = tokio::time::timeout(Duration::from_secs(5), h)
        .await
        .expect("the stream stays open")
        .unwrap();
    assert_eq!(a.status, StatusCode::OK);
    assert_eq!(a.headers["content-type"], "application/grpc-web+proto");
    let t = web_trailers(&a.body).expect("a gRPC-web trailer frame");
    assert_eq!(t["grpc-status"], "14");
    assert_eq!(t["grpc-message"], "session_ended");
}

#[tokio::test]
async fn con_008_watch_ends_without_requests() {
    // contract: CON-008
    // Idle: no request at all after the watch opened.
    let w = world(stub("30m", "12h")).await;
    let s = w.sign_in().await;
    let h = open_watch(&w, &s).await;
    w.advance(Duration::from_mins(30) + Duration::from_secs(1));
    ended(h).await;
    assert_eq!(w.console.guard.sessions.len(), 0);
    // Max: keep-alive calls, but the session still ends at session_max.
    let w = world(stub("30m", "1h")).await;
    let s = w.sign_in().await;
    let h = open_watch(&w, &s).await;
    for _ in 0..3 {
        w.advance(Duration::from_mins(20));
        assert_eq!(w.call(&s, WHOAMI, &whoami()).await.status, StatusCode::OK);
    }
    w.advance(Duration::from_secs(1));
    ended(h).await;
    assert_eq!(w.console.guard.sessions.len(), 0);
}

#[tokio::test]
async fn con_008_logout_ends_stream() {
    // contract: CON-008
    let w = world(stub("30m", "12h")).await;
    let s = w.sign_in().await;
    let h = open_watch(&w, &s).await;
    assert_eq!(w.logout(&s).await.status, StatusCode::NO_CONTENT);
    ended(h).await;
}

#[tokio::test]
async fn con_008_refresh_across_expiry() {
    // contract: CON-008
    for sign_out in [false, true] {
        let w = world(stub("30m", "1h")).await;
        w.idp.set_code_token_ttl(100); // every call refreshes first
        let s = w.sign_in().await;
        let h = open_watch(&w, &s).await;
        let calls = w.api_calls();
        let hold = w.idp.hold_token_requests();
        let call = {
            let (console, s) = (w.console.clone(), s.clone());
            let req = super::web::request(
                tonic::codegen::http::Method::POST,
                WHOAMI,
                &[
                    ("content-type", "application/grpc-web+proto"),
                    ("origin", super::flow::ORIGIN),
                    (
                        "cookie",
                        &format!("{}={}", crate::auth_routes::SESSION_COOKIE, s.cookie),
                    ),
                    ("x-fort-csrf", &s.csrf),
                ],
                super::web::frame(&whoami()),
            );
            tokio::spawn(async move { super::web::send(&console, req).await })
        };
        hold.wait_seen().await;
        if sign_out {
            assert_eq!(w.logout(&s).await.status, StatusCode::NO_CONTENT);
        } else {
            w.advance(Duration::from_hours(1) + Duration::from_secs(1));
        }
        // The open stream ends before the held refresh is released.
        ended(h).await;
        hold.release();
        let a = call.await.unwrap();
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "sign_out={sign_out}");
        assert_eq!(w.api_calls(), calls, "the held call never reached the API");
        assert_eq!(w.console.guard.sessions.len(), 0);
    }
}
