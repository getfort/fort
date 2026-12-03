//! Sign-in after start-up: the issuer's keys are fetched at step 7, so an OIDC token is
//! accepted right after READY; and `DisablePrincipal` reaches the OIDC authenticator's cache
//! through `IdentityDeps.caches` (SPA-322 note), so a disabled principal's cached sign-in ends.

use std::time::Duration;

use fort_testkit::idp::FakeIdp;
use toml::{Table, Value};

use super::api;
use super::support::{Install, stop};

/// An install whose one issuer is `idp`.
pub(super) async fn with_issuer(idp: &FakeIdp) -> Install {
    let mut install = Install::new().await;
    add_issuer(&mut install, idp);
    install
}

/// Makes `idp` the one issuer of `install`.
pub(super) fn add_issuer(install: &mut Install, idp: &FakeIdp) {
    let mut issuer = Table::new();
    for (k, v) in [
        ("name", Value::String("test".into())),
        ("issuer", Value::String(idp.issuer())),
        ("client_id", Value::String("fort".into())),
        ("allow_insecure_http", Value::Boolean(true)),
        ("default", Value::Boolean(true)),
    ] {
        issuer.insert(k.into(), v);
    }
    let mut oidc = Table::new();
    oidc.insert("issuers".into(), Value::Array(vec![Value::Table(issuer)]));
    let mut auth = Table::new();
    auth.insert("oidc".into(), Value::Table(oidc));
    install.table.insert("auth".into(), Value::Table(auth));
}

pub(super) fn now_s() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(d.as_secs()).unwrap()
}

/// `WhoAmI` with `token`, retried for up to `within`; the principal id once accepted.
pub(super) async fn accepted(
    ch: &tonic::transport::Channel,
    token: &str,
    within: Duration,
) -> Option<String> {
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        if let Ok(id) = api::whoami(ch, token).await {
            return Some(id);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oidc_authenticates_after_start() {
    let idp = FakeIdp::start().await.unwrap();
    let install = with_issuer(&idp).await;
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let ca = std::fs::read_to_string(install.path("tls/ca.pem")).unwrap();
    let ch = api::tls(running.cfg.api.listen, &ca).await;
    let token = idp.mint(&idp.valid_claims("alice", now_s())).unwrap();
    assert!(
        accepted(&ch, &token, Duration::from_secs(2))
            .await
            .is_some(),
        "token refused"
    );
    assert!(
        idp.jwks_fetches() >= 1,
        "the refresh fetched the issuer's keys"
    );
    stop(running).await;
    // The refresh tasks end with the daemon: no fetch after the stop.
    let fetched = idp.jwks_fetches();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(idp.jwks_fetches(), fetched);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disable_principal_evicts_oidc_cache() {
    let idp = FakeIdp::start().await.unwrap();
    let install = with_issuer(&idp).await;
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let ca = std::fs::read_to_string(install.path("tls/ca.pem")).unwrap();
    let ch = api::tls(running.cfg.api.listen, &ca).await;
    // The first principal becomes the global admin, which may not be disabled; sign it in first.
    let first = idp.mint(&idp.valid_claims("root", now_s())).unwrap();
    let root = accepted(&ch, &first, Duration::from_secs(2))
        .await
        .expect("token refused");
    let admin = api::admin(&running.cfg.api.admin_socket).await;
    // A global admin other than the one disabled, so the last-admin guard allows it.
    api::bind_global(&admin, "admin", &root).await.unwrap();
    let token = idp.mint(&idp.valid_claims("alice", now_s())).unwrap();
    // One sign-in puts the principal in the authenticator's recent cache.
    let id = accepted(&ch, &token, Duration::from_secs(2))
        .await
        .expect("token refused");
    api::disable(&admin, &id).await.unwrap();
    // The same token, still valid at the issuer, is refused at once.
    let after = api::whoami(&ch, &token).await;
    assert!(
        after.is_err(),
        "a disabled principal's cached sign-in still works"
    );
    stop(running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slack_link_code_completes_through_the_shared_linker() {
    // Gate 3 round 11: the identity service and Slack share one `SlackLinks` (its codes live in
    // memory). A code begun through the identity service completes through `IdentityParts.slack`,
    // the linker the Slack wiring is given.
    use fort_authn::SlackLinker as _;
    use fort_core::identity::{AuthVia, Caller, CallerPrincipal, PrincipalKind};
    let idp = FakeIdp::start().await.unwrap();
    let install = with_issuer(&idp).await;
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let ca = std::fs::read_to_string(install.path("tls/ca.pem")).unwrap();
    let ch = api::tls(running.cfg.api.listen, &ca).await;
    let token = idp.mint(&idp.valid_claims("alice", now_s())).unwrap();
    let id = accepted(&ch, &token, Duration::from_secs(2))
        .await
        .expect("token refused");
    let cfg = running.cfg.clone();
    stop(running).await;
    let stores = crate::wiring::store::open(
        &cfg,
        super::support::now(),
        crate::wiring::store::Start::silent(),
    )
    .await
    .unwrap();
    let identity = crate::wiring::api::identity(crate::wiring::api::IdentityInputs {
        cfg: &cfg,
        store: &stores.store,
        engine: std::sync::Arc::new(fort_warden_cedar::CedarEngine),
        sink: std::sync::Arc::new(fort_testkit::FakeLedger::new()),
        clock: std::sync::Arc::new(fort_core::clock::SystemClock),
    })
    .await
    .unwrap();
    let caller = Caller {
        principal: CallerPrincipal::Principal {
            id: id.parse().unwrap(),
            kind: PrincipalKind::User,
        },
        via: AuthVia::Oidc {
            issuer: "test".parse().unwrap(),
        },
        groups: Vec::new(),
        credential_expires_at: None,
    };
    let code = identity.service.link_slack_begin(&caller).await.unwrap();
    let (team, user) = ("T0123ABCD".parse().unwrap(), "U0123ABCD".parse().unwrap());
    let linked = identity
        .slack
        .complete(&code.code, &team, &user)
        .await
        .unwrap();
    assert_eq!(
        linked.to_string(),
        id,
        "the code was unknown to Slack's linker"
    );
    for h in identity.refresh {
        h.abort();
    }
}
