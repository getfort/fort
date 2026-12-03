//! Sign-in: CON-002 and CON-007 (design/17 C-01…C-05, C-24, C-25, C-27).

use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use fort_core::ledger_payload::EntryBody;
use fort_testkit::idp::CodeNonce;
use serde_json::json;
use tonic::codegen::http::StatusCode;

use super::flow::{CHROME, WHOAMI, whoami};
use super::harness::{Opts, world};
use crate::auth_routes::{LOGIN_COOKIE, SESSION_COOKIE};
use crate::rand::sha256;

#[tokio::test]
async fn con_002_session_cookie_flags() {
    // contract: CON-002
    let w = world(Opts::default()).await;
    let s = w.start().await;
    let login = s.answer.set_cookies().join("\n");
    assert!(
        login.contains("HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600"),
        "{login}"
    );
    let cb = w.at_idp(&s.answer.location()).await;
    let done = w.callback(&cb, Some(&s.state_cookie)).await;
    let set = done
        .set_cookies()
        .into_iter()
        .find(|c| c.starts_with(&format!("{SESSION_COOKIE}=")))
        .unwrap();
    let (value, flags) = set.split_once("; ").unwrap();
    assert_eq!(
        flags, "HttpOnly; Secure; SameSite=Strict; Path=/",
        "no Max-Age"
    );
    let id = value
        .trim_start_matches(&format!("{SESSION_COOKIE}="))
        .to_owned();
    assert_eq!(id.len(), 43, "256 bits, base64url");
    assert!(
        id.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    // The login cookie is cleared, and the store knows the session only by its hash.
    assert_eq!(done.cookie(LOGIN_COOKIE).as_deref(), Some(""));
    let sessions = w.console.guard.sessions.clone();
    assert!(sessions.lookup(&sha256(id.as_bytes())).is_some());
    assert!(sessions.lookup(&sha256(b"anything else")).is_none());
    let EntryBody::ConsoleLogin(rec) = w.ledger.records().last().unwrap().body().clone() else {
        panic!("console_login expected");
    };
    assert_eq!(rec.session.len(), 8);
    assert!(!id.contains(&rec.session));
}

#[tokio::test]
async fn con_002_no_token_in_responses() {
    // contract: CON-002
    let w = world(Opts::default()).await;
    let s = w.start().await;
    let cb = w.at_idp(&s.answer.location()).await;
    let done = w.callback(&cb, Some(&s.state_cookie)).await;
    let cookie = done.cookie(SESSION_COOKIE).unwrap();
    let info = w.session_info(&cookie).await;
    let v: serde_json::Value = serde_json::from_slice(&info.body).unwrap();
    let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "csrf_token",
            "environment_name",
            "expires_at_ms",
            "idle_expires_at_ms",
            "principal_display",
            "session_generation"
        ]
    );
    let generation = v["session_generation"].as_str().unwrap();
    assert_eq!(generation.len(), 64);
    assert!(
        generation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(v["principal_display"], json!("alice@example.com"));
    let signed = super::flow::Signed {
        cookie: cookie.clone(),
        csrf: v["csrf_token"].as_str().unwrap().to_owned(),
    };
    let api = w.call(&signed, WHOAMI, &whoami()).await;
    // The tokens the IdP issued, and the code and verifier of this sign-in.
    let token = w.idp.last_token_request().unwrap();
    let mut secrets: Vec<String> = [token.get("code"), token.get("code_verifier")]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    secrets.extend(super::harness::held_tokens(&w, &cookie).await);
    assert!(
        secrets.len() >= 5,
        "code, verifier, bearer, ID and refresh token"
    );
    for a in [&s.answer, &done, &info, &api] {
        let mut all = a.text();
        for (k, v) in &a.headers {
            all.push_str(k.as_str());
            all.push_str(&String::from_utf8_lossy(v.as_bytes()));
        }
        for secret in &secrets {
            assert!(
                !all.contains(secret.as_str()),
                "a token or code reached the browser"
            );
        }
    }
}

#[tokio::test]
async fn con_002_safari_plain_http_refused() {
    // contract: CON-002
    let w = world(Opts::default()).await;
    let safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_5) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15";
    let ios_chrome = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/126.0 Mobile/15E148 Safari/604.1";
    for ua in [safari, ios_chrome] {
        let a = w.login_page(ua).await;
        assert_eq!(a.status, StatusCode::OK);
        assert!(
            a.text()
                .contains("Use the HTTPS console or another browser")
        );
        assert!(a.set_cookies().is_empty(), "no login cookie");
    }
    let firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0";
    let edge = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36 Edg/141.0.0.0";
    for ua in [CHROME, firefox, edge] {
        assert_eq!(w.login_page(ua).await.status, StatusCode::FOUND, "{ua}");
    }
}

#[tokio::test]
async fn con_007_state_mismatch() {
    // contract: CON-007
    let w = world(Opts::default()).await;
    let s = w.start().await;
    let cb = w.at_idp(&s.answer.location()).await;
    for cookie in [Some("not-the-state"), None] {
        let a = w.callback(&cb, cookie).await;
        assert_eq!(a.status, StatusCode::BAD_REQUEST);
        assert!(a.text().contains("login_state_mismatch"));
        assert!(a.cookie(SESSION_COOKIE).is_none());
    }
    assert_eq!(w.console.guard.sessions.len(), 0);
    assert_eq!(w.metrics.logins("login_state_mismatch"), 2);
}

#[tokio::test]
async fn con_007_single_use() {
    // contract: CON-007
    let w = world(Opts::default()).await;
    let s = w.start().await;
    let cb = w.at_idp(&s.answer.location()).await;
    let first = w.callback(&cb, Some(&s.state_cookie)).await;
    assert_eq!(first.status, StatusCode::SEE_OTHER);
    let again = w.callback(&cb, Some(&s.state_cookie)).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert!(again.text().contains("login_expired"));
    assert_eq!(w.console.guard.sessions.len(), 1);
}

#[tokio::test]
async fn con_007_expiry() {
    // contract: CON-007
    let w = world(Opts::default()).await;
    for (wait, ok) in [(599, true), (601, false)] {
        let s = w.start().await;
        let cb = w.at_idp(&s.answer.location()).await;
        w.clock.advance(Duration::from_secs(wait));
        let a = w.callback(&cb, Some(&s.state_cookie)).await;
        if ok {
            assert_eq!(a.status, StatusCode::SEE_OTHER, "{}", a.text());
        } else {
            assert_eq!(a.status, StatusCode::BAD_REQUEST);
            assert!(a.text().contains("login_expired"));
        }
    }
}

#[tokio::test]
async fn con_007_nonce() {
    // contract: CON-007
    let w = world(Opts::default()).await;
    // S256 and the challenge of the verifier the token endpoint received.
    let s = w.start().await;
    let cb = w.at_idp(&s.answer.location()).await;
    let authorize = w.idp.last_authorize_request().unwrap();
    assert_eq!(authorize["code_challenge_method"], "S256");
    assert!(authorize["scope"].split(' ').any(|x| x == "openid"));
    assert_eq!(
        w.callback(&cb, Some(&s.state_cookie)).await.status,
        StatusCode::SEE_OTHER
    );
    let token = w.idp.last_token_request().unwrap();
    assert_eq!(
        authorize["code_challenge"],
        crate::rand::challenge(&token["code_verifier"])
    );
    for mode in [CodeNonce::Fixed("other".into()), CodeNonce::Omit] {
        w.idp.set_code_nonce(mode);
        let s = w.start().await;
        let cb = w.at_idp(&s.answer.location()).await;
        let a = w.callback(&cb, Some(&s.state_cookie)).await;
        assert_eq!(a.status, StatusCode::FORBIDDEN);
        assert!(a.text().contains("login_rejected"));
    }
    assert_eq!(w.console.guard.sessions.len(), 1);
}

#[tokio::test]
async fn con_007_id_token_audience_is_client() {
    // contract: CON-007 (C-25: bearer = access_token, audience = fort-api, client fort)
    let o = Opts {
        bearer: "access_token",
        audience: Some("fort-api"),
        ..Opts::default()
    };
    let w = world(o).await;
    w.idp.set_access_audience(Some(json!("fort-api")));
    let signed = w.sign_in().await;
    let ok = w.call(&signed, WHOAMI, &whoami()).await;
    assert_ne!(
        ok.grpc_status().unwrap().0,
        "16",
        "the access token is the session's bearer"
    );
    // An ID token whose aud is the API, not the client, is refused.
    w.idp.set_code_id_token_aud(Some(json!("fort-api")));
    let s = w.start().await;
    let cb = w.at_idp(&s.answer.location()).await;
    let a = w.callback(&cb, Some(&s.state_cookie)).await;
    assert_eq!(a.status, StatusCode::FORBIDDEN);
    assert!(a.text().contains("login_rejected"));
}

#[tokio::test]
async fn con_007_separate_web_client() {
    // contract: CON-007 (C-27: device client fort, console client web-client with a secret)
    let o = Opts {
        console_client: Some("web-client"),
        secret: Some("s3cret-value"),
        ..Opts::default()
    };
    let w = world(o).await;
    let signed = w.sign_in().await;
    let token = w.idp.last_token_request().unwrap();
    assert_eq!(token["client_id"], "web-client");
    assert_eq!(token["client_secret"], "s3cret-value");
    let ok = w.call(&signed, WHOAMI, &whoami()).await;
    assert_ne!(
        ok.grpc_status().unwrap().0,
        "16",
        "the web client's ID token is accepted"
    );
    // A secret file others can read refuses to start.
    let path = w.dir.join("loose");
    std::fs::write(&path, "x\n").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = crate::config::read_secret(&path).err().unwrap();
    assert!(matches!(err, crate::ConsoleError::ClientSecret(_)));
    assert!(!err.to_string().contains("x\n"));
}

#[tokio::test]
async fn a_new_sign_in_replaces_the_browsers_old_session() {
    // contract: CON-008
    let w = world(Opts::default()).await;
    let old = w.sign_in().await;
    let s = w.start().await;
    let cb = w.at_idp(&s.answer.location()).await;
    let both = format!(
        "{LOGIN_COOKIE}={}; {SESSION_COOKIE}={}",
        s.state_cookie, old.cookie
    );
    let req = super::web::request(
        tonic::codegen::http::Method::GET,
        &cb,
        &[("cookie", both.as_str())],
        vec![],
    );
    let done = super::web::send(&w.console, req).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    assert_eq!(
        w.session_info(&old.cookie).await.status,
        StatusCode::UNAUTHORIZED
    );
    let new = done.cookie(SESSION_COOKIE).unwrap();
    assert_eq!(w.session_info(&new).await.status, StatusCode::OK);
    assert_eq!(w.console.guard.sessions.len(), 1);
}
