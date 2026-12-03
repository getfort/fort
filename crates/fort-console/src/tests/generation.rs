//! Entry identity is independent of credentials and stable only inside an entry.
use super::{
    flow::{WHOAMI, whoami},
    harness::{Opts, held_tokens, world},
    web::{request, send},
};
use crate::auth_routes::{LOGIN_COOKIE, SESSION_COOKIE};
use tonic::codegen::http::{Method, StatusCode};

#[tokio::test]
async fn con_008_generation_stable_only_within_entry() {
    // contract: CON-008
    // contract: CON-002
    let w = world(Opts::default()).await;
    w.idp.set_code_token_ttl(100);
    let a = w.sign_in().await;
    let before = w.session_info(&a.cookie).await;
    let data: serde_json::Value = serde_json::from_slice(&before.body).unwrap();
    let marker = data["session_generation"].as_str().unwrap();
    assert_eq!(marker.len(), 64);
    assert!(
        marker
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    );
    let tokens = held_tokens(&w, &a.cookie).await;
    let response = w.call(&a, WHOAMI, &whoami()).await;
    assert_eq!(response.headers["x-fort-session-generation"], marker);
    assert_ne!(held_tokens(&w, &a.cookie).await[0], tokens[0]);
    let after: serde_json::Value =
        serde_json::from_slice(&w.session_info(&a.cookie).await.body).unwrap();
    assert_eq!(after["session_generation"], marker);
    assert_eq!(after["csrf_token"], data["csrf_token"]);
    let start = w.start().await;
    let cb = w.at_idp(&start.answer.location()).await;
    let cookie = format!(
        "{LOGIN_COOKIE}={}; {SESSION_COOKIE}={}",
        start.state_cookie, a.cookie
    );
    let done = send(
        &w.console,
        request(Method::GET, &cb, &[("cookie", &cookie)], vec![]),
    )
    .await;
    let b = done.cookie(SESSION_COOKIE).unwrap();
    let next: serde_json::Value = serde_json::from_slice(&w.session_info(&b).await.body).unwrap();
    assert_ne!(next["session_generation"], marker);
    assert_eq!(
        w.session_info(&a.cookie).await.status,
        StatusCode::UNAUTHORIZED
    );
    // contract: CON-003
    let mixed = super::flow::Signed {
        cookie: b,
        csrf: a.csrf,
    };
    let calls = w.api_calls();
    assert_eq!(
        w.call(&mixed, WHOAMI, &whoami()).await.status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(w.api_calls(), calls);
}
