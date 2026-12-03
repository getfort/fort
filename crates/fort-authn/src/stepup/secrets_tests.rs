//! Each issuer's step-up client secret (SPA-456): its own file, else the global key when its
//! step-up client is the global one, else none, and each secret goes only to its own IdP.

#![allow(clippy::unwrap_used, reason = "tests: a failed setup should panic")]

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::approvals::StepUpConfig;
use fort_config::auth::AuthConfig;
use fort_core::approval::{Decision, GrantScope};
use fort_core::identity::IssuerUrl;
use fort_core::stepup::{OidcStepUp, PrincipalOidc, StepUpError};
use fort_store::types::OrgId;
use fort_testkit::idp::FakeIdp;
use fort_testkit::{FakeStore, TestClock};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::super::OidcDeviceFlow;
use super::super::oidc::Pause;
use super::super::oidc::step_up_client;
use super::super::secrets::{SecretSource, source_of};
use super::{challenge_for, login, principal_id, real_now};
use crate::config::OidcSettings;
use crate::oidc::OidcAuthenticator;

/// A secret file `name` holding `text`, with `mode`, in a directory of its own.
fn secret_file(text: &str, mode: u32) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fort-issuer-secret-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("client_secret");
    std::fs::write(&path, format!("{text}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

/// An issuer as config JSON: `corp`-like, at `url`, patched by `patch`.
fn issuer(name: &str, url: &str, client: &str, patch: &Value) -> Value {
    let mut v = json!({
        "name": name, "issuer": url, "client_id": client,
        "allow_insecure_http": true, "http_timeout": "5s",
    });
    for (k, x) in patch.as_object().unwrap() {
        v[k] = x.clone();
    }
    v
}

fn auth(issuers: &[Value]) -> AuthConfig {
    serde_json::from_value(json!({ "oidc": { "issuers": issuers } })).unwrap()
}

fn step_up(oidc: &Value) -> StepUpConfig {
    serde_json::from_value(json!({ "oidc": oidc })).unwrap()
}

/// Points `idp`'s token endpoint at a stub that keeps each request body and answers
/// `access_denied`.
async fn stub_token_endpoint(idp: &FakeIdp) -> Arc<Mutex<Vec<String>>> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = idp.issuer();
    idp.set_discovery(Some(json!({
        "issuer": url, "jwks_uri": format!("{url}/jwks"),
        "device_authorization_endpoint": format!("{url}/device"),
        "token_endpoint": format!("http://{}/token", listener.local_addr().unwrap()),
    })));
    let bodies = Arc::new(Mutex::new(Vec::new()));
    let kept = bodies.clone();
    tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let mut req = Vec::new();
            let mut buf = [0u8; 4096];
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

/// Waits move every IdP's clock and Fort's together, so no test sleeps.
struct AllPause {
    clock: Arc<TestClock>,
    idps: Vec<Arc<FakeIdp>>,
}

#[async_trait]
impl Pause for AllPause {
    async fn wait(&self, d: Duration) {
        self.clock.advance(d);
        for idp in &self.idps {
            idp.advance(d);
        }
        tokio::task::yield_now().await;
    }
}

fn parsed(i: &Value) -> fort_config::auth::OidcIssuer {
    serde_json::from_value(i.clone()).unwrap()
}

// contract: SEC-001
#[test]
fn resolution_follows_the_step_up_client() {
    // own secret > global secret (only when the issuer's step-up client is the global one) > none.
    let global = PathBuf::from("/g");
    let own = PathBuf::from("/own");
    let base = |default: bool, client: bool, secret: bool| {
        let mut v = issuer("i", "https://i", "fort", &json!({"default": default}));
        if client {
            v["step_up_client_id"] = json!("own-client");
        }
        if secret {
            v["step_up_client_secret_path"] = json!("/own");
        }
        parsed(&v)
    };
    for default in [true, false] {
        for client in [true, false] {
            for secret in [true, false] {
                let got = source_of(&base(default, client, secret), Some(&global));
                let want = if secret {
                    SecretSource::Own(own.clone())
                } else if default && !client {
                    SecretSource::Global(global.clone())
                } else {
                    SecretSource::None
                };
                assert_eq!(
                    got, want,
                    "default={default} client={client} secret={secret}"
                );
            }
        }
    }
    // No global key: nothing to send, whatever the issuer.
    assert_eq!(
        source_of(&base(true, false, false), None),
        SecretSource::None
    );
}

// contract: SEC-001
#[test]
fn the_secret_and_the_client_cannot_drift_apart() {
    // For every issuer shape, the global secret is chosen exactly when the issuer's step-up
    // client is the global client id.
    let global_path = PathBuf::from("/g");
    for default in [true, false] {
        for own_client in [true, false] {
            let mut v = issuer("i", "https://i", "fort", &json!({"default": default}));
            if own_client {
                v["step_up_client_id"] = json!("own-client");
            }
            let i = parsed(&v);
            let uses_global_client = step_up_client(&i, Some("global-client")) == "global-client";
            let gets_global_secret =
                source_of(&i, Some(&global_path)) == SecretSource::Global(global_path.clone());
            assert_eq!(
                uses_global_client, gets_global_secret,
                "default={default} own_client={own_client}"
            );
        }
    }
}

// contract: SEC-001
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "three IdPs, one flow, the captured requests"
)]
async fn each_issuers_secret_goes_only_to_its_own_token_endpoint() {
    // `corp` is the default and uses the global secret; `partner` has its own; `other` has none
    // and is not the default, so it gets no secret (on main it was sent the global one).
    let idps = [
        Arc::new(FakeIdp::start().await.unwrap()),
        Arc::new(FakeIdp::start().await.unwrap()),
        Arc::new(FakeIdp::start().await.unwrap()),
    ];
    let global = secret_file("GLOBAL-secret-A", 0o600);
    let partner = secret_file("PARTNER-secret-B", 0o600);
    let issuers = [
        issuer("corp", &idps[0].issuer(), "fort", &json!({"default": true})),
        issuer(
            "partner",
            &idps[1].issuer(),
            "fort",
            &json!({"step_up_client_secret_path": partner}),
        ),
        issuer("other", &idps[2].issuer(), "fort", &json!({})),
    ];
    let auth = auth(&issuers);
    let step_up = step_up(&json!({"client_secret_path": global}));
    let test_clock = Arc::new(TestClock::new(real_now()));
    let clock: Arc<dyn fort_core::clock::Clock> = test_clock.clone();
    let authn = OidcAuthenticator::new(
        OidcSettings::from_config(&auth).unwrap(),
        Arc::new(FakeStore::new()),
        clock.clone(),
        OrgId::default(),
    )
    .unwrap();
    assert_eq!(authn.refresh_all().await, 3);
    let flow = OidcDeviceFlow::new(&authn, &auth, &step_up)
        .unwrap()
        .with_pause(Arc::new(AllPause {
            clock: test_clock.clone(),
            idps: idps.to_vec(),
        }));
    let mut bodies = Vec::new();
    for (name, idp) in ["corp", "partner", "other"].iter().zip(&idps) {
        let kept = stub_token_endpoint(idp).await;
        let caller = login(&authn, idp, clock.as_ref(), "alice").await;
        let who = PrincipalOidc {
            principal: principal_id(&caller),
            issuer: IssuerUrl::new(idp.issuer()).unwrap(),
            subject: "alice".into(),
        };
        let mut c = challenge_for(
            who.principal,
            Decision::Approve,
            GrantScope::Once,
            clock.now(),
        );
        c.method = fort_core::approval::StepUpMethod::OidcDevice {
            issuer: name.parse().unwrap(),
        };
        flow.begin(&c, &who).await.unwrap();
        assert_eq!(
            flow.await_proof(&c, &who).await.err(),
            Some(StepUpError::IdpDenied),
            "{name}"
        );
        bodies.push(kept.lock().unwrap().clone());
    }
    for (i, kept) in bodies.iter().enumerate() {
        assert_eq!(kept.len(), 1, "issuer {i}: one token request, got {kept:?}");
    }
    let body = |i: usize| bodies[i].first().cloned().unwrap_or_default();
    assert!(
        body(0).contains("client_secret=GLOBAL-secret-A"),
        "{}",
        body(0)
    );
    assert!(
        body(1).contains("client_secret=PARTNER-secret-B"),
        "{}",
        body(1)
    );
    assert!(!body(2).contains("client_secret"), "{}", body(2));
    for (i, other) in [(0, "PARTNER"), (1, "GLOBAL"), (2, "GLOBAL"), (2, "PARTNER")] {
        assert!(
            !body(i).contains(other),
            "issuer {i} was sent {other}'s secret: {}",
            body(i)
        );
    }
}

// contract: ENF-011
#[tokio::test]
async fn a_group_readable_or_missing_issuer_secret_stops_start_up() {
    let idp = Arc::new(FakeIdp::start().await.unwrap());
    for path in [
        secret_file("ISSUER-secret-C", 0o644),
        PathBuf::from("/nonexistent/fort/issuer-secret"),
    ] {
        let auth = auth(&[issuer(
            "corp",
            &idp.issuer(),
            "fort",
            &json!({"default": true, "step_up_client_secret_path": path}),
        )]);
        let authn = OidcAuthenticator::new(
            OidcSettings::from_config(&auth).unwrap(),
            Arc::new(FakeStore::new()),
            Arc::new(TestClock::new(real_now())),
            OrgId::default(),
        )
        .unwrap();
        let err = OidcDeviceFlow::new(&authn, &auth, &step_up(&json!({}))).unwrap_err();
        let text = err.to_string();
        assert!(text.contains(&path.display().to_string()), "{text}");
        assert!(!text.contains("ISSUER-secret-C"), "no secret text: {text}");
    }
}

// contract: SEC-002
#[tokio::test]
async fn no_issuer_secret_text_in_debug() {
    let idp = Arc::new(FakeIdp::start().await.unwrap());
    let path = secret_file("ISSUER-secret-D", 0o600);
    let auth = auth(&[issuer(
        "corp",
        &idp.issuer(),
        "fort",
        &json!({"default": true, "step_up_client_secret_path": path}),
    )]);
    let authn = OidcAuthenticator::new(
        OidcSettings::from_config(&auth).unwrap(),
        Arc::new(FakeStore::new()),
        Arc::new(TestClock::new(real_now())),
        OrgId::default(),
    )
    .unwrap();
    let flow = OidcDeviceFlow::new(&authn, &auth, &step_up(&json!({}))).unwrap();
    assert!(!format!("{flow:?}").contains("ISSUER-secret-D"));
}
