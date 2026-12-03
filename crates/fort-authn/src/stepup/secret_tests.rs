//! The step-up client secret: read from a private file, sent to the token endpoint only when
//! set, and never shown.

#![allow(clippy::unwrap_used, reason = "tests: a failed setup should panic")]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use fort_core::approval::{Decision, GrantScope};
use fort_core::stepup::{OidcStepUp, StepUpError};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::super::OidcDeviceFlow;
use super::{H, StepPause, h_with, step_up_config};

const SECRET: &str = "s3cret-Value_1";

/// A secret file with `mode`, in a directory of its own.
fn secret_file(mode: u32) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fort-stepup-secret-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("client_secret");
    std::fs::write(&path, format!("{SECRET}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

/// Points the IdP's token endpoint at a stub that keeps each request body and answers
/// `access_denied`.
async fn stub_token_endpoint(h: &H) -> Arc<Mutex<Vec<String>>> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = h.idp.issuer();
    h.idp.set_discovery(Some(json!({
        "issuer": issuer, "jwks_uri": format!("{issuer}/jwks"),
        "device_authorization_endpoint": format!("{issuer}/device"),
        "token_endpoint": format!("http://{}/token", listener.local_addr().unwrap()),
    })));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let kept = bodies.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
            // One small form request: read until the declared body has arrived.
            while let Ok(n @ 1..) = conn.read(&mut buf).await {
                req.extend_from_slice(buf.get(..n).unwrap());
                let text = String::from_utf8_lossy(&req);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse().unwrap_or(0))
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        kept.lock().unwrap().push(body.to_owned());
                        break;
                    }
                }
            }
            let body = r#"{"error":"access_denied"}"#;
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = conn.write_all(resp.as_bytes()).await;
        }
    });
    bodies
}

#[tokio::test]
async fn auth_010_client_secret_sent_only_when_set() {
    // contract: AUTH-010
    let path = secret_file(0o600);
    let h = h_with(json!({}), json!({"client_secret_path": path})).await;
    let bodies = stub_token_endpoint(&h).await;
    let c = h.challenge(Decision::Approve, GrantScope::Once);
    h.flow.begin(&c, &h.alice).await.unwrap();
    assert_eq!(
        h.flow.await_proof(&c, &h.alice).await.err(),
        Some(StepUpError::IdpDenied)
    );
    // Without the setting, the same flow sends no secret.
    let plain = OidcDeviceFlow::new(&h.authn, &h.auth, &step_up_config(&json!({})))
        .unwrap()
        .with_pause(StepPause::new(&h.test_clock, &h.idp, None));
    let c = h.challenge(Decision::Approve, GrantScope::Once);
    plain.begin(&c, &h.alice).await.unwrap();
    assert_eq!(
        plain.await_proof(&c, &h.alice).await.err(),
        Some(StepUpError::IdpDenied)
    );
    let bodies = bodies.lock().unwrap().clone();
    assert_eq!(bodies.len(), 2, "{bodies:?}");
    assert!(
        bodies[0].contains(&format!("client_secret={SECRET}")),
        "{}",
        bodies[0]
    );
    assert!(!bodies[1].contains("client_secret"), "{}", bodies[1]);
}

#[tokio::test]
async fn sec_001_secret_file_must_be_private_and_never_shown() {
    // contract: SEC-001
    // contract: SEC-002
    let h = h_with(json!({}), json!({})).await;
    let open = secret_file(0o644);
    let step_up = step_up_config(&json!({"client_secret_path": open}));
    let err = OidcDeviceFlow::new(&h.authn, &h.auth, &step_up).unwrap_err();
    assert!(err.to_string().contains("chmod 600"), "{err}");
    assert!(!err.to_string().contains(SECRET));
    let missing = step_up_config(&json!({"client_secret_path": "/nonexistent/fort/secret"}));
    assert!(OidcDeviceFlow::new(&h.authn, &h.auth, &missing).is_err());
    let private = step_up_config(&json!({"client_secret_path": secret_file(0o600)}));
    let flow = OidcDeviceFlow::new(&h.authn, &h.auth, &private).unwrap();
    assert!(!format!("{flow:?}").contains(SECRET));
}
