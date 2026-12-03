//! SEC-002: no cookie, code, state, nonce, verifier, client secret or token in any log line
//! (design/17 C-19), with every console target at `trace`.

use std::io::Write;
use std::sync::{Arc, Mutex};

use tonic::codegen::http::StatusCode;
use tracing_subscriber::fmt::MakeWriter;

use super::flow::{ORIGIN, WHOAMI, whoami};
use super::harness::{Opts, held_tokens, world};
use crate::auth_routes::SESSION_COOKIE;

#[derive(Clone, Default)]
struct Buf(Arc<Mutex<Vec<u8>>>);

impl Write for Buf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Buf {
    type Writer = Buf;
    fn make_writer(&'a self) -> Buf {
        self.clone()
    }
}

#[tokio::test(flavor = "current_thread")]
async fn sec_002_console_log_scrub() {
    // contract: SEC-002
    let buf = Buf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(buf.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let w = world(Opts {
        console_client: Some("web-client"),
        secret: Some("the-client-secret"),
        ..Opts::default()
    })
    .await;
    // C-01: a full sign-in and a call.
    let st = w.start().await;
    let authorize = st.answer.location();
    let cb = w.at_idp(&authorize).await;
    let done = w.callback(&cb, Some(&st.state_cookie)).await;
    assert_eq!(done.status, StatusCode::SEE_OTHER);
    let s = w.sign_in().await;
    let info: serde_json::Value =
        serde_json::from_slice(&w.session_info(&s.cookie).await.body).unwrap();
    let generation = info["session_generation"].as_str().unwrap();
    assert_eq!(w.call(&s, WHOAMI, &whoami()).await.status, StatusCode::OK);
    // C-02…C-08: the refusals.
    let _ = w.callback(&cb, Some("wrong")).await;
    let _ = w.callback(&cb, Some(&st.state_cookie)).await;
    let cookie = format!("{SESSION_COOKIE}={}", s.cookie);
    let bad = [
        vec![
            ("content-type", "application/grpc-web+proto"),
            ("origin", ORIGIN),
            ("cookie", cookie.as_str()),
        ],
        vec![
            ("content-type", "application/grpc-web+proto"),
            ("origin", "https://evil.example"),
            ("cookie", cookie.as_str()),
            ("x-fort-csrf", s.csrf.as_str()),
        ],
        vec![
            ("content-type", "application/grpc-web+proto"),
            ("origin", ORIGIN),
            ("authorization", "Bearer abc.def.ghi"),
        ],
    ];
    for h in &bad {
        let _ = w.raw_call(WHOAMI, h, &whoami()).await;
    }
    // Everything secret this test saw.
    let token = w.idp.last_token_request().unwrap();
    let mut secrets = vec![
        st.state_cookie.clone(),
        s.cookie.clone(),
        s.csrf.clone(),
        "the-client-secret".to_owned(),
    ];
    secrets.extend(token.get("code").cloned());
    secrets.extend(token.get("code_verifier").cloned());
    secrets.extend(held_tokens(&w, &s.cookie).await);
    let q = reqwest_query(&authorize);
    secrets.extend(
        q.iter()
            .filter(|(k, _)| k == "nonce" || k == "state")
            .map(|(_, v)| v.clone()),
    );
    let logs = String::from_utf8_lossy(&buf.0.lock().unwrap()).into_owned();
    assert!(logs.contains("console sign-in"), "the capture works");
    assert!(!logs.contains(generation), "UI generation is not logged");
    for secret in &secrets {
        assert!(secret.len() >= 8);
        assert!(!logs.contains(secret.as_str()), "a secret reached the logs");
    }
}

fn reqwest_query(url: &str) -> Vec<(String, String)> {
    let u = openidconnect::reqwest::Url::parse(url).unwrap();
    u.query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect()
}
