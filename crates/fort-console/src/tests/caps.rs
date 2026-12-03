//! SPA-414 end to end: the per-principal session cap through real sign-ins, and the per-peer
//! limit on `/auth/login` (design/17 §3.1 step 3, §3.2 "Capacity").

use std::time::Duration;

use fort_core::ledger_payload::{ConsoleLogoutReason, EntryBody};
use tonic::codegen::http::{Method, StatusCode, header};

use super::flow::{CHROME, WHOAMI, whoami};
use super::harness::{Opts, World, world};
use super::web::{request, send};
use crate::auth_routes::{LOGIN_COOKIE, SESSION_COOKIE};

async fn sign_in_as(w: &World, sub: &str) -> super::flow::Signed {
    w.idp.set_login_subject(Some(sub));
    w.sign_in().await
}

/// The `evicted` logouts recorded so far; the record is best effort and asynchronous, so wait
/// for `want` of them (up to a second), then return the count.
async fn evicted(w: &World, want: usize) -> usize {
    let mut n = 0;
    for _ in 0..50 {
        n = w
            .ledger
            .records()
            .into_iter()
            .filter(|r| {
                matches!(r.body(), EntryBody::ConsoleLogout(l) if l.reason == ConsoleLogoutReason::Evicted)
            })
            .count();
        if n >= want {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    n
}

// SPA-414
// contract: CON-008
#[tokio::test]
async fn a_sixth_sign_in_ends_only_the_principals_own_oldest_session() {
    let w = world(Opts::with_cap(5)).await;
    let mut alice = Vec::new();
    for _ in 0..5 {
        alice.push(sign_in_as(&w, "alice").await);
        w.advance(Duration::from_secs(1));
    }
    let bob = sign_in_as(&w, "bob").await;
    w.advance(Duration::from_secs(1));
    let sixth = sign_in_as(&w, "alice").await;

    // The oldest session's cookie is refused for good.
    let gone = w.session_info(&alice[0].cookie).await;
    assert_eq!(gone.status, StatusCode::UNAUTHORIZED);
    assert_eq!(gone.error(), "session_ended");
    let call = w.call(&alice[0], WHOAMI, &whoami()).await;
    assert_eq!(call.status, StatusCode::UNAUTHORIZED);
    assert_eq!(call.error(), "session_ended");
    // Everyone else is untouched.
    for s in alice[1..].iter().chain([&bob, &sixth]) {
        assert_eq!(w.session_info(&s.cookie).await.status, StatusCode::OK);
    }
    assert_eq!(
        evicted(&w, 1).await,
        1,
        "recorded as an eviction in the ledger"
    );
}

// SPA-414
#[tokio::test]
async fn a_scripted_burst_of_sign_ins_leaves_other_principals_signed_in() {
    let w = world(Opts::with_cap(3)).await;
    let admin = sign_in_as(&w, "admin").await;
    for _ in 0..30 {
        let s = sign_in_as(&w, "mallory").await;
        assert_eq!(w.session_info(&s.cookie).await.status, StatusCode::OK);
    }
    assert_eq!(w.session_info(&admin.cookie).await.status, StatusCode::OK);
    assert_eq!(w.console.guard.sessions.len(), 1 + 3);
}

// SPA-414
#[tokio::test]
async fn a_re_sign_in_from_the_same_browser_uses_no_extra_slot() {
    let w = world(Opts::with_cap(5)).await;
    let mut alice = Vec::new();
    for _ in 0..5 {
        alice.push(sign_in_as(&w, "alice").await);
        w.advance(Duration::from_secs(1));
    }
    // The browser holding alice[2] signs in again: that session is replaced, and the oldest
    // (alice[0]) is not evicted.
    let s = w.start().await;
    let cb = w.at_idp(&s.answer.location()).await;
    let cookies = format!(
        "{LOGIN_COOKIE}={}; {SESSION_COOKIE}={}",
        s.state_cookie, alice[2].cookie
    );
    let done = send(
        &w.console,
        request(Method::GET, &cb, &[("cookie", &cookies)], vec![]),
    )
    .await;
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert_eq!(
        w.session_info(&alice[2].cookie).await.status,
        StatusCode::UNAUTHORIZED
    );
    for i in [0, 1, 3, 4] {
        assert_eq!(
            w.session_info(&alice[i].cookie).await.status,
            StatusCode::OK,
            "alice[{i}]"
        );
    }
    assert_eq!(evicted(&w, 0).await, 0);
}

fn limited(limit: u32) -> Opts {
    Opts {
        login_limit: limit,
        ..Opts::default()
    }
}

// SPA-414
#[tokio::test]
async fn the_61st_login_in_a_minute_is_429_with_the_code_and_no_cookie() {
    let w = world(limited(60)).await;
    for i in 0..60 {
        let a = w.login_page(CHROME).await;
        assert_eq!(a.status, StatusCode::FOUND, "request {i}");
    }
    w.advance(Duration::from_secs(20));
    for n in [61, 62] {
        let a = w.login_page(CHROME).await;
        assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS, "request {n}");
        let retry: u64 = a.headers[header::RETRY_AFTER]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!((1..=60).contains(&retry), "{retry}");
        let text = a.text();
        assert!(text.contains("login_rate_limited"), "{text}");
        assert!(text.contains("Too many sign-in attempts"), "{text}");
        assert!(
            a.set_cookies().is_empty(),
            "no cookie: {:?}",
            a.set_cookies()
        );
        assert_eq!(a.headers[header::CACHE_CONTROL], "no-store");
    }
    assert_eq!(w.metrics.logins("login_rate_limited"), 2);
    // A minute after the window started the peer is let in again.
    w.advance(Duration::from_secs(41));
    assert_eq!(w.login_page(CHROME).await.status, StatusCode::FOUND);
}

// SPA-414
#[tokio::test]
async fn failing_discovery_still_uses_the_allowance() {
    let w = world(limited(60)).await;
    w.idp.set_offline(true); // discovery answers 503 and so is never cached
    let before = w.idp.discovery_fetches();
    let a = w.login_page(CHROME).await;
    assert_eq!(a.status, StatusCode::BAD_GATEWAY, "{}", a.text());
    assert!(a.text().contains("idp_unavailable"));
    let per_request = w.idp.discovery_fetches() - before;
    assert!(per_request >= 1, "each failed request reaches the IdP");
    for _ in 1..60 {
        assert_eq!(w.login_page(CHROME).await.status, StatusCode::BAD_GATEWAY);
    }
    let used = w.idp.discovery_fetches();
    assert_eq!(used - before, 60 * per_request);
    let a = w.login_page(CHROME).await;
    assert_eq!(a.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(a.text().contains("login_rate_limited"));
    assert_eq!(
        w.idp.discovery_fetches(),
        used,
        "no IdP request for number 61"
    );
}

/// One peer sends `n` login requests over `span`; returns (accepted, refused). The real
/// person starts a sign-in first and comes back 5 s before it would expire.
async fn flood(w: &World, n: u32, span: Duration) -> (u32, u32, crate::tests::web::Answer) {
    let real = w.start().await;
    let step = span / n;
    let (mut ok, mut refused) = (0, 0);
    for _ in 0..n {
        match w.login_page(CHROME).await.status {
            StatusCode::FOUND => ok += 1,
            StatusCode::TOO_MANY_REQUESTS => refused += 1,
            other => panic!("unexpected {other}"),
        }
        w.advance(step);
    }
    let rest = Duration::from_mins(10).saturating_sub(span);
    w.advance(rest.saturating_sub(Duration::from_secs(5)));
    // The person reaches the IdP late, then the console's callback.
    let at_idp = w.at_idp(&real.answer.location()).await;
    let done = w.callback(&at_idp, Some(&real.state_cookie)).await;
    (ok, refused, done)
}

// SPA-414
#[tokio::test]
async fn a_flood_from_one_peer_cannot_evict_a_real_login() {
    let w = world(limited(60)).await;
    let span = Duration::from_secs(9 * 60 + 50);
    let (ok, refused, done) = flood(&w, 1_500, span).await;
    assert!(ok <= 600, "at most 10 windows of 60: {ok}");
    assert!(refused >= 900, "{refused}");
    assert_eq!(done.status, StatusCode::SEE_OTHER, "{}", done.text());
    assert!(done.cookie(SESSION_COOKIE).is_some());
    let logins = w
        .ledger
        .records()
        .into_iter()
        .filter(|r| matches!(r.body(), EntryBody::ConsoleLogin(_)))
        .count();
    assert_eq!(logins, 1, "console_login recorded");
}

// SPA-414: the control. Without the limit the same flood does what SPA-414 describes.
#[tokio::test]
async fn without_the_limit_the_same_flood_evicts_the_real_login() {
    let w = world(limited(u32::MAX)).await;
    let span = Duration::from_secs(9 * 60 + 50);
    let (ok, refused, done) = flood(&w, 1_500, span).await;
    assert_eq!((ok, refused), (1_500, 0));
    assert_eq!(done.status, StatusCode::BAD_REQUEST);
    assert!(done.text().contains("login_expired"), "{}", done.text());
}

// SPA-414
#[tokio::test]
async fn a_request_without_a_peer_address_stores_nothing_and_is_refused() {
    let w = world(limited(60)).await;
    let mut req = request(
        Method::GET,
        "/auth/login",
        &[("user-agent", CHROME)],
        vec![],
    );
    req.extensions_mut()
        .remove::<tonic::transport::server::TcpConnectInfo>();
    let a = send(&w.console, req).await;
    assert_eq!(a.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(a.set_cookies().is_empty());
    assert_eq!(w.metrics.logins("login_rate_limited"), 0);
}
