#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;

use async_trait::async_trait;
use fort_authn::{Authenticator, AuthnError, OidcSettings, RequestCredentials};
use fort_config::auth::AuthConfig;
use fort_config::console::ConsoleConfig;
use fort_core::clock::SystemClock;
use fort_core::identity::Caller;
use serde_json::json;

use super::*;
use crate::{ApiService, ConsoleDeps, ConsoleMetrics, console_service};

struct Nobody;

#[async_trait]
impl Authenticator for Nobody {
    async fn authenticate(&self, _req: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        Err(AuthnError::Invalid)
    }
}

fn auth() -> AuthConfig {
    let issuer = json!({"name": "corp", "issuer": "https://idp.example", "client_id": "fort",
        "default": true});
    let mut c = AuthConfig::default();
    c.oidc.issuers.push(serde_json::from_value(issuer).unwrap());
    c
}

fn console(v: serde_json::Value) -> ConsoleConfig {
    serde_json::from_value(v).unwrap()
}

fn deps(config: ConsoleConfig, auth: AuthConfig) -> ConsoleDeps {
    let oidc = OidcSettings::from_config(&auth).unwrap();
    ConsoleDeps {
        config,
        auth,
        oidc,
        verifier: Arc::new(Nobody),
        ledger: Arc::new(fort_testkit::FakeLedger::new()),
        clock: Arc::new(SystemClock),
        metrics: Arc::new(ConsoleMetrics::default()),
        local: None,
        confirm: None,
        apply_confirm: None,
    }
}

fn api() -> ApiService {
    tower::util::BoxCloneService::new(tower::service_fn(|_req| async {
        Ok::<_, std::convert::Infallible>(tonic::Status::unimplemented("").into_http())
    }))
}

#[tokio::test]
async fn con_006_plain_not_loopback() {
    // contract: CON-006 (C-15)
    for listen in ["0.0.0.0:7451", "10.0.0.5:7451"] {
        let c = console(json!({"enabled": true, "listen": listen}));
        let err = console_service(deps(c, auth()), api()).err().unwrap();
        assert!(matches!(err, ConsoleError::PlainNotLoopback(_)), "{err}");
    }
    let ok = console(json!({"enabled": true}));
    assert!(console_service(deps(ok, auth()), api()).is_ok());
}

#[tokio::test]
async fn start_up_refusals() {
    let http_remote = console(json!({"enabled": true, "public_url": "http://fort.example"}));
    let err = console_service(deps(http_remote, auth()), api())
        .err()
        .unwrap();
    assert!(matches!(err, ConsoleError::PublicUrl(_)));
    let ok = console(json!({"enabled": true}));
    let err = console_service(deps(ok, AuthConfig::default()), api())
        .err()
        .unwrap();
    assert!(matches!(err, ConsoleError::NoIssuer));
    let unknown = console(json!({"enabled": true, "oidc": {"issuer": "other"}}));
    let err = console_service(deps(unknown, auth()), api()).err().unwrap();
    assert!(matches!(err, ConsoleError::NoIssuer));
}

#[test]
fn console_audience_only_for_an_enabled_separate_client() {
    let a = auth();
    let cases = [
        (
            json!({"enabled": true, "oidc": {"client_id": "web-client"}}),
            Some("web-client"),
        ),
        (
            json!({"enabled": false, "oidc": {"client_id": "web-client"}}),
            None,
        ),
        (
            json!({"enabled": true, "oidc": {"client_id": "fort"}}),
            None,
        ),
        (json!({"enabled": true}), None),
    ];
    for (c, want) in cases {
        let mut s = OidcSettings::from_config(&a).unwrap();
        console_audience(&console(c.clone()), &a, &mut s);
        assert_eq!(s.issuers[0].console_client_id.as_deref(), want, "{c}");
    }
}

#[test]
fn client_secret_file_rules() {
    let dir = std::env::temp_dir().join(format!("fort-console-secret-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let write = |name: &str, text: &str, mode: u32| {
        let p = dir.join(name);
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    };
    let ok = write("ok", "s3cret\n", 0o600);
    assert_eq!(read_secret(&ok).unwrap().as_str(), "s3cret");
    for (name, text, mode) in [
        ("open", "s3cret\n", 0o640),
        ("empty", "\n", 0o600),
        ("two", "a\nb\n", 0o600),
    ] {
        let p = write(name, text, mode);
        let err = read_secret(&p).err().unwrap().to_string();
        assert!(!err.contains("s3cret"), "{err}");
    }
    assert!(read_secret(&dir.join("missing")).is_err());
    assert!(read_secret(&dir).is_err(), "a directory");
    let _ = std::fs::remove_dir_all(&dir);
}
