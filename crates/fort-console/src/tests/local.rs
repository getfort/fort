//! Local sign-in on the console, served end to end (design/18 §§2–3; AUTH-012/014/015/016,
//! CON-002/003/008/009, SEC-002): `LocalAuth` over the fake store, fort-api's console entry,
//! no OIDC issuer unless a test adds one.

use std::time::Duration;

use fort_core::identity::Permission;
use fort_core::identity::{AuthVia, CallerPrincipal, PrincipalKind};
use fort_core::ledger::LedgerError;
use fort_proto::v1::GetAgentRequest;
use tonic::codegen::http::{Method, StatusCode};

use super::flow::{ORIGIN, Signed, WHOAMI, whoami};
use super::harness::{Opts, World, world};
use super::local_world::{GOOD, NEXT, TEMP, enc};
use super::web::{Answer, request, send};
use crate::auth_routes::SESSION_COOKIE;
use crate::local::{LOGIN_CONTEXT_COOKIE, SETUP_COOKIE};
use crate::rand::sha256;

const GET_AGENT: &str = "/fort.v1.AgentService/GetAgent";

fn local_only() -> Opts {
    Opts {
        local: true,
        oidc: false,
        ..Opts::default()
    }
}

/// The console entry of `s`.
fn entry(w: &World, s: &Signed) -> Option<std::sync::Arc<crate::session::Entry>> {
    w.console
        .guard
        .sessions
        .lookup(&sha256(s.cookie.as_bytes()))
}

#[tokio::test]
async fn auth_014_local_session_is_human() {
    // contract: AUTH-014
    let w = world(local_only()).await;
    let (id, _, s) = w.local_active(1).await;
    let get = GetAgentRequest {
        agent_id: ulid::Ulid::generate().to_string(),
    };
    let a = w.call(&s, GET_AGENT, &get).await;
    assert_eq!(a.status, StatusCode::OK, "{}", a.text());
    let callers = w.grants.callers.lock().unwrap().clone();
    let caller = callers.last().expect("the API checked a caller");
    assert_eq!(
        caller.principal,
        CallerPrincipal::Principal {
            id,
            kind: PrincipalKind::LocalUser
        }
    );
    assert!(matches!(caller.via, AuthVia::LocalSession { .. }));
    assert!(
        caller.groups.is_empty(),
        "a local person has no OIDC groups"
    );
    assert!(
        w.api
            .authorizations
            .lock()
            .unwrap()
            .iter()
            .all(Vec::is_empty),
        "no bearer injected"
    );
    // With no issuer, the OIDC login is absent (`method=oidc` finds nothing); with local off,
    // the local routes are.
    let oidc = send(
        &w.console,
        request(Method::GET, "/auth/login?method=oidc", &[], vec![]),
    )
    .await;
    assert_eq!(oidc.status, StatusCode::NOT_FOUND);
    let off = world(Opts::default()).await;
    let page = send(
        &off.console,
        request(Method::GET, "/auth/local/login", &[], vec![]),
    )
    .await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn auth_015_setup_session_cannot_call_api() {
    // contract: AUTH-015
    let w = world(local_only()).await;
    let (_, name) = w.local_person(1).await;
    let temp = w.local_login(name.as_str(), TEMP).await;
    assert_eq!(temp.status, StatusCode::OK, "{}", temp.text());
    assert!(
        temp.cookie(SESSION_COOKIE).is_none(),
        "no normal session before setup"
    );
    let setup = temp.cookie(SETUP_COOKIE).unwrap();
    for cookie in [
        format!("{SETUP_COOKIE}={setup}"),
        format!("{SESSION_COOKIE}={setup}"),
    ] {
        let headers = [
            ("content-type", "application/grpc-web+proto"),
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", "anything"),
        ];
        let a = w.raw_call(WHOAMI, &headers, &whoami()).await;
        assert_eq!(a.status, StatusCode::UNAUTHORIZED, "{cookie}");
    }
    assert_eq!(w.api_calls(), 0, "the API is never reached");
}

#[tokio::test]
async fn auth_016_all_sessions_end_on_change() {
    // contract: AUTH-016, CON-008
    let w = world(local_only()).await;
    let (_, name, first) = w.local_active(1).await;
    let second = w
        .local_signed(&w.local_login(name.as_str(), GOOD).await)
        .await;
    // The second browser's entry token is what its open streams are bound to.
    let open = entry(&w, &second).unwrap();
    let changed = w.local_change(&first, GOOD, NEXT).await;
    assert_eq!(changed.status, StatusCode::OK, "{}", changed.text());
    assert!(
        open.token.is_cancelled(),
        "its streams ended before the change answered"
    );
    assert!(
        changed
            .set_cookies()
            .iter()
            .any(|c| c.starts_with(&format!("{SESSION_COOKIE}=;")))
    );
    for s in [&first, &second] {
        assert_eq!(
            w.call(s, WHOAMI, &whoami()).await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        w.local_login(name.as_str(), NEXT).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn con_002_local_cookie_rotated_and_private() {
    // contract: CON-002
    let w = world(local_only()).await;
    let (_, name) = w.local_person(1).await;
    let temp = w.local_login(name.as_str(), TEMP).await;
    let setup = temp.cookie(SETUP_COOKIE).unwrap();
    let done = w.local_setup(&temp, GOOD).await;
    let session = done.cookie(SESSION_COOKIE).unwrap();
    assert_ne!(session, setup, "a fresh id, not the setup secret");
    assert_eq!(session.len(), 43, "256 random bits, base64url");
    let set = done.set_cookies();
    let line = set
        .iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE}={session}")))
        .unwrap();
    for flag in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/"] {
        assert!(line.contains(flag), "{line}");
    }
    assert!(
        set.iter()
            .any(|c| c.starts_with(&format!("{SETUP_COOKIE}=;"))),
        "setup cookie cleared"
    );
    // The setup cookie is spent; only the session id's hash is stored.
    let again = w.local_setup_raw(&setup, NEXT).await;
    assert_ne!(again.status, StatusCode::OK);
    let e = w
        .console
        .guard
        .sessions
        .lookup(&sha256(session.as_bytes()))
        .unwrap();
    assert_eq!(e.id_sha256, sha256(session.as_bytes()));
}

#[tokio::test]
async fn con_003_local_origin_csrf_before_body() {
    // contract: CON-003
    let w = world(local_only()).await;
    let (_, ctx) = w.local_page("/auth/local/login", None).await;
    let cookie = format!("{LOGIN_CONTEXT_COOKIE}={}", ctx.cookie.clone().unwrap());
    let form = "username=person-1&password=x";
    let cases: [(&[(&str, &str)], StatusCode); 3] = [
        (
            &[
                ("origin", "https://evil.example"),
                ("cookie", &cookie),
                ("x-fort-csrf", &ctx.csrf),
            ],
            StatusCode::FORBIDDEN,
        ),
        (
            &[("cookie", &cookie), ("x-fort-csrf", &ctx.csrf)],
            StatusCode::FORBIDDEN,
        ),
        (
            &[
                ("origin", ORIGIN),
                ("cookie", &cookie),
                ("x-fort-csrf", "wrong"),
            ],
            StatusCode::FORBIDDEN,
        ),
    ];
    for (headers, want) in cases {
        // A body that never ends: a check made before reading answers anyway.
        let mut all: Vec<(&str, &str)> = vec![
            ("content-type", "application/x-www-form-urlencoded"),
            ("content-length", "100"),
        ];
        all.extend_from_slice(headers);
        let mut b = tonic::codegen::http::Request::builder()
            .method(Method::POST)
            .uri("/auth/local/login");
        for (k, v) in &all {
            b = b.header(*k, *v);
        }
        let mut req = b
            .body(tonic::body::Body::new(super::harness::OpenBody::new(form)))
            .unwrap();
        req.extensions_mut()
            .insert(tonic::transport::server::TcpConnectInfo {
                local_addr: None,
                remote_addr: Some(super::web::PEER),
            });
        let a = tokio::time::timeout(Duration::from_secs(5), send(&w.console, req))
            .await
            .unwrap();
        assert_eq!(a.status, want, "{all:?}");
    }
    // No length: 411; over 8 KiB: 413; both unread. A valid long Unicode change fits.
    let (_, ctx) = w.local_page("/auth/local/login", None).await;
    let cookie = format!("{LOGIN_CONTEXT_COOKIE}={}", ctx.cookie.unwrap());
    let base = [
        ("origin", ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", ctx.csrf.as_str()),
    ];
    let mut no_len = vec![("content-type", "application/x-www-form-urlencoded")];
    no_len.extend_from_slice(&base);
    let a = send(
        &w.console,
        request(
            Method::POST,
            "/auth/local/login",
            &no_len,
            form.as_bytes().to_vec(),
        ),
    )
    .await;
    assert_eq!(a.status, StatusCode::LENGTH_REQUIRED);
    let big = "a".repeat(8 * 1024 + 1);
    assert_eq!(
        w.local_post("/auth/local/login", &base, &big).await.status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    let (_, _, s) = w.local_active(1).await;
    let wide = "😀".repeat(128);
    let change = format!(
        "current={}&new={}&confirm={}",
        enc(&wide),
        enc(&wide),
        enc(&wide)
    );
    assert!(
        change.len() > 4096 && change.len() < 8192,
        "{}",
        change.len()
    );
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let headers = [
        ("origin", ORIGIN),
        ("cookie", cookie.as_str()),
        ("x-fort-csrf", s.csrf.as_str()),
    ];
    let a = w
        .local_post("/auth/local/password", &headers, &change)
        .await;
    assert_ne!(a.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", a.text());
}

#[tokio::test]
async fn con_009_local_same_authz() {
    // contract: CON-009
    let w = world(Opts {
        local: true,
        ..Opts::default()
    })
    .await;
    let (id, _, local) = w.local_active(1).await;
    let oidc = w.sign_in().await;
    // Neither holds a permission WhoAmI does not need; both reach the same rules, as themselves.
    let alice = super::harness::session_principal(&w, &oidc.cookie);
    let get = GetAgentRequest {
        agent_id: ulid::Ulid::generate().to_string(),
    };
    let code = |a: &Answer| a.grpc_status().map(|(c, _)| c);
    // Without the permission both are denied by the same rule, as themselves.
    let (a, b) = (
        w.call(&local, GET_AGENT, &get).await,
        w.call(&oidc, GET_AGENT, &get).await,
    );
    assert_eq!(code(&a).as_deref(), Some("7"), "{}", a.text());
    assert_eq!(code(&a), code(&b));
    assert!(
        w.grants.seen.lock().unwrap().contains(&id),
        "checked as the local person"
    );
    // With it, both pass the same check.
    for p in [id, alice] {
        w.grants
            .held
            .lock()
            .unwrap()
            .push((p, Permission::AgentsRead));
    }
    let (a, b) = (
        w.call(&local, GET_AGENT, &get).await,
        w.call(&oidc, GET_AGENT, &get).await,
    );
    assert_ne!(code(&a).as_deref(), Some("7"), "{}", a.text());
    assert_eq!(code(&a), code(&b));
}

#[tokio::test]
async fn auth_012_local_disable_race() {
    // contract: AUTH-012
    let w = world(local_only()).await;
    let (id, name, s) = w.local_active(1).await;
    assert_eq!(w.call(&s, WHOAMI, &whoami()).await.status, StatusCode::OK);
    w.disable_principal(id).await;
    assert_eq!(
        w.call(&s, WHOAMI, &whoami()).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert!(entry(&w, &s).is_none(), "the session ended");
    assert_eq!(
        w.local_login(name.as_str(), GOOD).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn con_008_local_streams_end_on_remote_revocation() {
    // contract: CON-008
    let w = world(local_only()).await;
    let (id, _, s) = w.local_active(1).await;
    let (_, _, other) = w.local_active(2).await;
    let open = entry(&w, &s).unwrap();
    let untouched = entry(&w, &other).unwrap();
    w.disable_principal(id).await;
    w.advance(crate::session::LOCAL_RECHECK + Duration::from_secs(1));
    for _ in 0..40 {
        if open.token.is_cancelled() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        open.token.is_cancelled(),
        "the recheck ended the open session"
    );
    assert!(!untouched.token.is_cancelled(), "nothing else ended");
}

#[tokio::test]
async fn con_008_local_auth_session_rechecks() {
    // contract: CON-008
    let w = world(local_only()).await;
    let (id, _, s) = w.local_active(1).await;
    assert_eq!(w.session_info(&s.cookie).await.status, StatusCode::OK);
    w.disable_principal(id).await;
    let info = w.session_info(&s.cookie).await;
    assert_eq!(info.status, StatusCode::UNAUTHORIZED);
    assert!(
        !info.text().contains("csrf"),
        "no CSRF for a revoked session"
    );
    assert!(entry(&w, &s).is_none());
}

#[tokio::test]
async fn local_form_script_is_an_asset() {
    let w = world(local_only()).await;
    let path = format!("/{}", crate::local::pages::FORM_SCRIPT);
    let a = send(&w.console, request(Method::GET, &path, &[], vec![])).await;
    assert_eq!(a.status, StatusCode::OK);
    assert!(a.text().contains("x-fort-csrf"));
    let (page, _) = w.local_page("/auth/local/login", None).await;
    assert!(!page.text().contains("<script>"), "no inline script");
    assert!(page.text().contains(&format!("src=\"{path}\"")));
}

#[tokio::test]
async fn local_session_ref_is_opaque() {
    let w = world(local_only()).await;
    let (_, _, s) = w.local_active(1).await;
    assert_eq!(w.logout(&s).await.status, StatusCode::NO_CONTENT);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let records: Vec<String> = w
        .ledger
        .records()
        .iter()
        .map(|r| format!("{:?}", r.body()))
        .filter(|b| b.contains("ConsoleLocalLogin") || b.contains("ConsoleLogout"))
        .collect();
    assert_eq!(records.len(), 2, "{records:?}");
    let hash: String = sha256(s.cookie.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    for text in &records {
        for secret in [&s.cookie, &hash] {
            for w8 in secret.as_bytes().windows(8) {
                let piece = std::str::from_utf8(w8).unwrap();
                assert!(
                    !text.contains(piece),
                    "{text} holds a piece of the session secret"
                );
            }
        }
    }
}

#[tokio::test]
async fn local_login_recorded_before_cookie() {
    let w = world(local_only()).await;
    let (_, name, _) = w.local_active(1).await;
    w.ledger.fail_next_durable(&LedgerError::Invalid("down"), 1);
    let a = w.local_login(name.as_str(), GOOD).await;
    assert_eq!(a.status, StatusCode::SERVICE_UNAVAILABLE, "{}", a.text());
    assert!(
        a.cookie(SESSION_COOKIE).is_none(),
        "no cookie without the record"
    );
    assert_eq!(
        w.local_login(name.as_str(), GOOD).await.status,
        StatusCode::OK
    );
}
