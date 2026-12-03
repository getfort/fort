//! Session lifetime: CON-008 (design/17 C-16, C-17, §3.2, §6).

use std::time::Duration;

use fort_core::actor::ActorRef;
use fort_core::ledger::{Actor, LedgerDraft, LedgerError, StreamId};
use fort_core::ledger_payload::{ConsoleLogoutReason, EntryBody, IdentityChanged, PrincipalRef};
use fort_core::time::TimestampMs;
use fort_store::repos::IdentityRepo as _;
use tonic::codegen::http::StatusCode;

use super::flow::{WHOAMI, whoami};
use super::harness::{Opts, World, world};
use crate::auth_routes::SESSION_COOKIE;
use crate::session::admit_pause;

/// The `console_logout` reasons recorded so far (the writes are spawned, so wait a little).
async fn logouts(w: &World) -> Vec<ConsoleLogoutReason> {
    for _ in 0..50 {
        let got: Vec<_> = w
            .ledger
            .records()
            .into_iter()
            .filter_map(|r| match r.body() {
                EntryBody::ConsoleLogout(l) => Some(l.reason),
                _ => None,
            })
            .collect();
        if !got.is_empty() {
            return got;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Vec::new()
}

#[tokio::test]
async fn con_008_idle() {
    // contract: CON-008 (C-16)
    let w = world(Opts::default()).await;
    let s = w.sign_in().await;
    w.advance(Duration::from_mins(29));
    assert_eq!(w.call(&s, WHOAMI, &whoami()).await.status, StatusCode::OK);
    w.advance(Duration::from_mins(30) + Duration::from_secs(1));
    let a = w.call(&s, WHOAMI, &whoami()).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    assert!(
        matches!(a.error().as_str(), "expired" | "session_ended"),
        "{}",
        a.error()
    );
    assert_eq!(logouts(&w).await, vec![ConsoleLogoutReason::Idle]);
    assert_eq!(
        w.session_info(&s.cookie).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn con_008_disabled_principal() {
    // contract: CON-008 (C-17)
    let w = world(Opts::default()).await;
    let s = w.sign_in().await;
    assert_eq!(w.call(&s, WHOAMI, &whoami()).await.status, StatusCode::OK);
    let id = super::harness::session_principal(&w, &s.cookie);
    let draft = LedgerDraft::new(
        StreamId::new("system").unwrap(),
        TimestampMs::from_millis(0),
        Actor::System {},
        None,
        EntryBody::IdentityChanged(IdentityChanged::PrincipalDisabled(PrincipalRef {
            by: ActorRef::system(),
            principal_id: id,
        })),
    )
    .unwrap();
    w.store
        .set_disabled(&id, true, TimestampMs::from_millis(0), draft)
        .await
        .unwrap();
    let a = w.call(&s, WHOAMI, &whoami()).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    assert_eq!(a.error(), "session_ended");
    assert_eq!(w.console.guard.sessions.len(), 0);
    assert_eq!(logouts(&w).await, vec![ConsoleLogoutReason::Rejected]);
    let again = w.call(&s, WHOAMI, &whoami()).await;
    assert_eq!(
        again.status,
        StatusCode::UNAUTHORIZED,
        "never accepted again"
    );
}

#[tokio::test]
async fn con_008_refresh_failure() {
    // contract: CON-008
    let w = world(Opts::default()).await;
    w.idp.set_code_token_ttl(100); // inside the 120 s refresh window from the start
    let s = w.sign_in().await;
    let before = super::harness::held_tokens(&w, &s.cookie).await;
    assert_eq!(
        w.call(&s, WHOAMI, &whoami()).await.status,
        StatusCode::OK,
        "a working refresh"
    );
    let after = super::harness::held_tokens(&w, &s.cookie).await;
    assert_ne!(before[0], after[0], "the refresh replaced the bearer");
    w.idp.fail_next_refresh();
    let a = w.call(&s, WHOAMI, &whoami()).await;
    assert_eq!(a.status, StatusCode::UNAUTHORIZED);
    assert_eq!(a.error(), "expired");
    assert_eq!(logouts(&w).await, vec![ConsoleLogoutReason::RefreshFailed]);
}

#[tokio::test]
async fn con_008_refresh_access_token_only() {
    // contract: CON-008
    for (bearer, keeps) in [("access_token", true), ("id_token", false)] {
        let w = world(Opts {
            bearer,
            ..Opts::default()
        })
        .await;
        w.idp.set_code_token_ttl(100);
        let s = w.sign_in().await;
        w.idp.set_refresh_omit_id_token(true);
        let a = w.call(&s, WHOAMI, &whoami()).await;
        if keeps {
            assert_eq!(a.status, StatusCode::OK, "{bearer}");
        } else {
            assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{bearer}");
            assert_eq!(logouts(&w).await, vec![ConsoleLogoutReason::RefreshFailed]);
        }
    }
}

#[tokio::test]
async fn con_008_no_session_if_login_unrecorded() {
    // contract: CON-008 (design/17 §6)
    let w = world(Opts::default()).await;
    w.ledger.fail_next_durable(&LedgerError::Invalid("down"), 1);
    let st = w.start().await;
    let cb = w.at_idp(&st.answer.location()).await;
    let a = w.callback(&cb, Some(&st.state_cookie)).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(a.text().contains("ledger_unavailable"));
    assert!(a.cookie(SESSION_COOKIE).is_none());
    assert_eq!(w.console.guard.sessions.len(), 0);
}

#[tokio::test]
async fn con_008_idle_after_refresh() {
    // contract: CON-008
    let w = world(Opts::default()).await;
    w.idp.set_code_token_ttl(1900); // refresh is due 29 min 40 s in
    let s = w.sign_in().await;
    w.advance(Duration::from_mins(29) + Duration::from_secs(50));
    assert_eq!(
        w.call(&s, WHOAMI, &whoami()).await.status,
        StatusCode::OK,
        "refreshed"
    );
    w.advance(Duration::from_mins(29) + Duration::from_secs(59));
    assert_eq!(
        w.session_info(&s.cookie).await.status,
        StatusCode::OK,
        "the refresh call moved idle"
    );
    w.advance(Duration::from_secs(2));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(
        w.console.guard.sessions.len(),
        0,
        "the deadline task ended it"
    );
    assert_eq!(logouts(&w).await, vec![ConsoleLogoutReason::Idle]);
}

#[tokio::test]
async fn con_008_ended_during_admission() {
    // contract: CON-008
    for evict in [false, true] {
        let w = world(Opts {
            max_sessions: 1,
            ..Opts::default()
        })
        .await;
        let s = w.sign_in().await;
        let pause = admit_pause(&w.console.guard.sessions);
        let console = w.console.clone();
        let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
        let req = super::web::request(
            tonic::codegen::http::Method::POST,
            WHOAMI,
            &[
                ("content-type", "application/grpc-web+proto"),
                ("origin", super::flow::ORIGIN),
                ("cookie", &cookie),
                ("x-fort-csrf", &s.csrf),
            ],
            super::web::frame(&whoami()),
        );
        let call = tokio::spawn(async move { super::web::send(&console, req).await });
        pause.reached.notified().await;
        if evict {
            crate::session::clear_pause(&w.console.guard.sessions);
            let _ = w.sign_in().await; // at max_sessions = 1 this evicts the first
        } else {
            assert_eq!(w.logout(&s).await.status, StatusCode::NO_CONTENT);
        }
        pause.release.notify_one();
        let a = call.await.unwrap();
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "evict={evict}");
        assert_eq!(a.error(), "session_ended");
        assert_eq!(w.api_calls(), 0, "the API is never reached");
    }
}
