use std::time::Duration;

use fort_testkit::idp::FakeIdp;
use serde_json::json;

use super::device::{IdpHttp, initial_interval, load_roots, poll_step, wait_cap};
use super::*;

pub(super) fn login_issuer(idp: &FakeIdp) -> LoginIssuer {
    LoginIssuer {
        name: "corp".into(),
        issuer: idp.issuer(),
        client_id: "fort".into(),
        scopes: vec!["openid".into(), "offline_access".into()],
        bearer: BearerKind::IdToken,
    }
}

/// A full login approved by `sub`, as the CLI would do it.
pub(super) async fn logged_in(idp: &FakeIdp, sub: &str) -> Credential {
    let issuer = login_issuer(idp);
    let pending = DeviceLogin::new(issuer.clone())
        .unwrap()
        .start()
        .await
        .unwrap();
    assert!(idp.approve(&pending.user_code, sub));
    let tokens = pending.wait().await.unwrap();
    let principal = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap();
    tokens
        .into_credential(&issuer, principal, TimestampMs::from_millis(0))
        .unwrap()
}

#[tokio::test]
async fn client_device_login_approved() {
    let idp = FakeIdp::start().await.unwrap();
    let issuer = login_issuer(&idp);
    let pending = DeviceLogin::new(issuer.clone())
        .unwrap()
        .start()
        .await
        .unwrap();
    assert!(pending.verification_uri.starts_with(&idp.issuer()));
    assert!(
        pending
            .verification_uri_complete
            .as_deref()
            .is_some_and(|u| u.contains(&pending.user_code))
    );
    assert!(!format!("{pending:?}").contains("fake-device"));
    assert!(idp.approve(&pending.user_code, "alice"));
    let tokens = pending.wait().await.unwrap();
    assert!(tokens.has_refresh_token());
    assert!(!format!("{tokens:?}").contains("fake-"));
    let id = tokens.bearer(BearerKind::IdToken).unwrap().to_owned();
    let principal = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap();
    let cred = tokens
        .into_credential(&issuer, principal, TimestampMs::from_millis(0))
        .unwrap();
    let Credential::Oidc {
        id_token,
        expires_at,
        refresh_token,
        issuer_name,
        bearer,
        ..
    } = &cred
    else {
        panic!("{cred:?}");
    };
    assert_eq!(
        (id_token.as_str(), issuer_name.as_str(), bearer.as_str()),
        (id.as_str(), "corp", "id_token")
    );
    assert!(refresh_token.is_some());
    // The ID token's `exp` (the fake issues one hour).
    let now_ms = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis(),
    )
    .unwrap();
    assert!((expires_at.as_millis() - now_ms - 3_600_000).abs() < 10_000);
}

#[tokio::test]
async fn client_device_login_pending_then_approved() {
    let idp = FakeIdp::start().await.unwrap();
    let pending = DeviceLogin::new(login_issuer(&idp))
        .unwrap()
        .start()
        .await
        .unwrap();
    let code = pending.user_code.clone();
    let waiter = tokio::spawn(pending.wait());
    // At least one `authorization_pending` poll (interval 1 s) before the approval.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(idp.approve(&code, "alice"));
    assert!(waiter.await.unwrap().is_ok());
}

#[tokio::test]
async fn client_device_login_denied() {
    let idp = FakeIdp::start().await.unwrap();
    let pending = DeviceLogin::new(login_issuer(&idp))
        .unwrap()
        .start()
        .await
        .unwrap();
    assert!(idp.deny(&pending.user_code));
    assert!(matches!(
        pending.wait().await,
        Err(ClientError::AccessDenied)
    ));
}

#[tokio::test]
async fn client_device_login_expired() {
    let idp = FakeIdp::start().await.unwrap();
    let pending = DeviceLogin::new(login_issuer(&idp))
        .unwrap()
        .start()
        .await
        .unwrap();
    idp.advance(Duration::from_secs(601));
    assert!(matches!(pending.wait().await, Err(ClientError::Expired)));
}

#[tokio::test]
async fn client_device_login_deadline_bounds_request() {
    let idp = FakeIdp::start().await.unwrap();
    idp.set_device_expires_in(1);
    let pending = DeviceLogin::new(login_issuer(&idp))
        .unwrap()
        .start()
        .await
        .unwrap();
    // Approved, but the one-second lifetime is over by the first poll: no request goes out late.
    assert!(idp.approve(&pending.user_code, "alice"));
    let started = std::time::Instant::now();
    assert!(matches!(pending.wait().await, Err(ClientError::Expired)));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn client_device_request_carries_client_id_and_scope() {
    let idp = FakeIdp::start().await.unwrap();
    DeviceLogin::new(login_issuer(&idp))
        .unwrap()
        .start()
        .await
        .unwrap();
    let req = idp.last_device_request().unwrap();
    assert_eq!(req.get("client_id").map(String::as_str), Some("fort"));
    assert_eq!(
        req.get("scope").map(String::as_str),
        Some("openid offline_access")
    );
}

#[test]
fn client_poll_step_table() {
    let mut i = Duration::from_secs(5);
    poll_step(&mut i, "authorization_pending").unwrap();
    assert_eq!(i, Duration::from_secs(5));
    poll_step(&mut i, "slow_down").unwrap();
    assert_eq!(i, Duration::from_secs(10));
    assert!(matches!(
        poll_step(&mut i, "access_denied"),
        Err(ClientError::AccessDenied)
    ));
    assert!(matches!(
        poll_step(&mut i, "expired_token"),
        Err(ClientError::Expired)
    ));
    let e = poll_step(&mut i, "invalid_client\n<script>").unwrap_err();
    assert!(
        matches!(&e, ClientError::Idp { what } if what == "token: invalid_clientscript"),
        "{e}"
    );
    assert_eq!(wait_cap(600), Duration::from_mins(10));
    assert_eq!(wait_cap(86_400), Duration::from_mins(15));
    assert_eq!(initial_interval(None), Duration::from_secs(5));
    assert_eq!(initial_interval(Some(0)), Duration::from_secs(1));
    assert_eq!(initial_interval(Some(7)), Duration::from_secs(7));
}

#[tokio::test]
async fn client_discovery_refuses_insecure_endpoint() {
    let idp = FakeIdp::start().await.unwrap();
    let iss = idp.issuer();
    for doc in [
        json!({"issuer": iss, "device_authorization_endpoint": "http://evil.example/device",
               "token_endpoint": format!("{iss}/token")}),
        json!({"issuer": iss, "token_endpoint": format!("{iss}/token")}),
        json!({"issuer": format!("{iss}/"), "device_authorization_endpoint": format!("{iss}/device"),
               "token_endpoint": format!("{iss}/token")}),
    ] {
        idp.set_discovery(Some(doc));
        let r = DeviceLogin::new(login_issuer(&idp)).unwrap().start().await;
        assert!(matches!(r, Err(ClientError::Idp { .. })), "{r:?}");
    }
    idp.set_discovery(None);
    idp.set_offline(true);
    let r = DeviceLogin::new(login_issuer(&idp)).unwrap().start().await;
    assert!(matches!(r, Err(ClientError::Idp { .. })), "{r:?}");
    // Plain http is allowed only for a loopback issuer.
    let mut far = login_issuer(&idp);
    far.issuer = "http://login.example.com".into();
    assert!(matches!(
        DeviceLogin::new(far),
        Err(ClientError::Idp { .. })
    ));
}

#[test]
fn client_idp_urls_https_or_loopback_only() {
    // Endpoints and the verification links the caller opens.
    let remote = IdpHttp::new("https://login.example.com").unwrap();
    let local = IdpHttp::new("http://127.0.0.1:8080").unwrap();
    for (http, url, ok) in [
        (&remote, "https://login.example.com/device", true),
        (&remote, "http://127.0.0.1/device", false),
        (&remote, "javascript:alert(1)", false),
        (&remote, "file:///etc/passwd", false),
        (&local, "http://127.0.0.1:8080/activate", true),
        (&local, "http://login.example.com/activate", false),
    ] {
        assert_eq!(http.url_allowed(url), ok, "{url}");
    }
}

#[test]
fn client_unusable_ca_bundle_is_refused() {
    // Fail closed: a broken bundle never falls back to the built-in roots.
    let dir = super::credstore_tests::fresh_dir();
    std::fs::create_dir(&dir).unwrap();
    let (empty, junk) = (dir.join("empty.pem"), dir.join("junk.pem"));
    std::fs::write(&empty, b"").unwrap();
    std::fs::write(
        &junk,
        b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    for bad in [dir.join("missing.pem"), empty, junk] {
        assert!(
            matches!(load_roots(&bad), Err(ClientError::Idp { .. })),
            "{}",
            bad.display()
        );
    }
}
