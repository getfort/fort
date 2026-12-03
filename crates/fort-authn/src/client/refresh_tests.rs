use std::sync::Arc;
use std::time::Duration;

use fort_testkit::TestClock;
use fort_testkit::idp::FakeIdp;

use super::credstore_tests::fresh_dir;
use super::device::RawTokens;
use super::device_tests::logged_in;
use super::refresh::merge;
use super::*;

fn access(c: &Credential) -> String {
    match c {
        Credential::Oidc { access_token, .. } => access_token.as_deref().unwrap().clone(),
        Credential::Token { .. } => panic!("not oidc"),
    }
}

fn expires(c: &Credential) -> TimestampMs {
    match c {
        Credential::Oidc { expires_at, .. } => *expires_at,
        Credential::Token { .. } => panic!("not oidc"),
    }
}

/// A logged-in context `default` and a refresher whose clock reads `before_expiry` ahead of the
/// credential's expiry.
async fn setup(idp: &FakeIdp, before_expiry: Duration) -> (CredentialStore, Refresher, Credential) {
    let store = CredentialStore::new(fresh_dir());
    let cred = logged_in(idp, "alice").await;
    store.save("default", &cred).unwrap();
    let clock = Arc::new(TestClock::new(expires(&cred).saturating_sub(before_expiry)));
    // Tokens refreshed from now on expire well after the test clock's margin.
    idp.advance(Duration::from_mins(5));
    (store.clone(), Refresher::new(store, clock), cred)
}

#[tokio::test]
async fn client_refresh_when_near_expiry() {
    let idp = FakeIdp::start().await.unwrap();
    let (store, r, old) = setup(&idp, Duration::from_secs(30)).await;
    let fresh = r.ensure_fresh("default").await.unwrap();
    assert_ne!(access(&fresh), access(&old));
    assert_eq!(store.load("default").unwrap(), fresh, "written back");
}

#[tokio::test]
async fn client_no_refresh_when_fresh() {
    let idp = FakeIdp::start().await.unwrap();
    let (_, r, old) = setup(&idp, Duration::from_mins(10)).await;
    // The IdP is not even asked.
    idp.set_offline(true);
    assert_eq!(r.ensure_fresh("default").await.unwrap(), old);
    // A service-account token never refreshes.
    let store = CredentialStore::with_env_token(fresh_dir(), Some("arc_pat_x".into()));
    let r = Refresher::new(store, Arc::new(TestClock::new(TimestampMs::from_millis(0))));
    assert!(matches!(
        r.ensure_fresh("default").await.unwrap(),
        Credential::Token { .. }
    ));
}

#[tokio::test]
async fn client_refresh_invalid_grant_deletes_file() {
    let idp = FakeIdp::start().await.unwrap();
    let (store, r, mut cred) = setup(&idp, Duration::from_secs(30)).await;
    if let Credential::Oidc { refresh_token, .. } = &mut cred {
        *refresh_token = Some(zeroize::Zeroizing::new("not-a-refresh-token".into()));
    }
    store.save("default", &cred).unwrap();
    assert!(matches!(
        r.ensure_fresh("default").await,
        Err(ClientError::ReloginRequired { .. })
    ));
    assert!(matches!(
        store.load("default"),
        Err(ClientError::NotLoggedIn { .. })
    ));
}

#[tokio::test]
async fn client_refresh_offline_keeps_file() {
    let idp = FakeIdp::start().await.unwrap();
    let (store, r, old) = setup(&idp, Duration::from_secs(30)).await;
    idp.set_offline(true);
    assert!(matches!(
        r.ensure_fresh("default").await,
        Err(ClientError::Idp { .. })
    ));
    assert_eq!(store.load("default").unwrap(), old);
}

#[tokio::test]
async fn client_concurrent_refresh_once() {
    let idp = FakeIdp::start().await.unwrap();
    let (store, r1, old) = setup(&idp, Duration::from_secs(30)).await;
    let r2 = r1.clone();
    let (a, b) = tokio::join!(r1.ensure_fresh("default"), r2.ensure_fresh("default"));
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_ne!(access(&a), access(&old));
    // The second caller waited for the lock, re-read the file and used the first's refresh.
    assert_eq!(access(&a), access(&b));
    assert_eq!(store.load("default").unwrap(), a);
}

#[tokio::test]
async fn client_force_refresh_once() {
    let idp = FakeIdp::start().await.unwrap();
    // Not near expiry: only the daemon's `token_expired` triggers this refresh.
    let (_, r, stale) = setup(&idp, Duration::from_mins(10)).await;
    let first = r.force_refresh("default", &stale).await.unwrap();
    assert_ne!(access(&first), access(&stale));
    // A second caller holding the same stale credential gets the already-refreshed one.
    let second = r.force_refresh("default", &stale).await.unwrap();
    assert_eq!(second, first);
}

#[tokio::test]
async fn auth_008_refresh_checks_directories() {
    // contract: AUTH-008 (the forced-refresh path reads no credential from a broad directory)
    use std::os::unix::fs::PermissionsExt;
    let idp = FakeIdp::start().await.unwrap();
    let (store, r, stale) = setup(&idp, Duration::from_mins(10)).await;
    let creds = store.dir().join("credentials");
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        r.force_refresh("default", &stale).await,
        Err(ClientError::Permissions { .. })
    ));
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(store.load("default").unwrap(), stale, "untouched");
}

#[test]
fn client_save_and_delete_wait_for_refresh_lock() {
    let store = CredentialStore::new(fresh_dir());
    store
        .save("default", &super::credstore_tests::oidc(1))
        .unwrap();
    let path = store.dir().join("credentials/default.json");
    // A refresh in flight holds this lock.
    let held = std::fs::File::open(&path).unwrap();
    held.lock().unwrap();
    let (s2, s3) = (store.clone(), store.clone());
    let logout = std::thread::spawn(move || s2.delete("default"));
    let login = std::thread::spawn(move || s3.save("default", &super::credstore_tests::oidc(2)));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!logout.is_finished() && !login.is_finished());
    assert_eq!(
        store.load("default").unwrap(),
        super::credstore_tests::oidc(1)
    );
    held.unlock().unwrap();
    logout.join().unwrap().unwrap();
    login.join().unwrap().unwrap();
}

#[test]
fn client_refresh_access_bearer_needs_new_token() {
    let mut old = super::credstore_tests::oidc(1_000);
    if let Credential::Oidc { bearer, .. } = &mut old {
        *bearer = "access_token".into();
    }
    let now = TimestampMs::from_millis(500);
    let reply = |v: serde_json::Value| -> DeviceTokens {
        serde_json::from_value::<RawTokens>(v).unwrap().into()
    };
    // `expires_in` without a new access token never extends the old one.
    let no_access = reply(serde_json::json!({"expires_in": 3600, "refresh_token": "r2"}));
    assert!(matches!(
        merge(&old, BearerKind::AccessToken, no_access, now),
        Err(ClientError::Idp { .. })
    ));
    let ok = reply(serde_json::json!({"access_token": "a2", "expires_in": 3600}));
    let fresh = merge(&old, BearerKind::AccessToken, ok, now).unwrap();
    assert_eq!(access(&fresh), "a2");
    assert_eq!(expires(&fresh), TimestampMs::from_millis(3_600_500));
    assert_eq!(fresh.bearer_token(), Some("a2"));
}

#[tokio::test]
async fn client_refresh_keeps_the_ca_binding() {
    let idp = FakeIdp::start().await.unwrap();
    let (store, refresher, cred) = setup(&idp, Duration::from_secs(30)).await;
    let ca = Fingerprint::of_der(b"fort-ca");
    store.save_bound("default", &cred, ca).unwrap();
    let fresh = refresher.ensure_fresh("default").await.unwrap();
    assert_ne!(fresh, cred, "refreshed");
    assert_eq!(store.load_bound("default").unwrap(), (fresh, Some(ca)));
}
