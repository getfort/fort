//! The OIDC test harness: a fake IdP, a fake store and a test clock behind one authenticator.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::needless_pass_by_value,
    reason = "test support: each test binary uses part of it, and a failed setup should panic"
)]

use std::sync::Arc;
use std::time::Duration;

use fort_authn::RequestCredentials;
use fort_authn::{Authenticator, AuthnError, IssuerSettings, OidcAuthenticator, OidcSettings};
use fort_core::identity::{Caller, IssuerName, IssuerUrl};
use fort_core::time::TimestampMs;
use fort_store::repos::LedgerOutboxRepo;
use fort_store::types::OrgId;
use fort_testkit::idp::FakeIdp;
use fort_testkit::{FakeStore, TestClock};
use serde_json::Value;

/// 2027-01-15T08:00:00Z.
pub const START_MS: i64 = 1_800_000_000_000;

pub struct H {
    pub idp: FakeIdp,
    pub store: Arc<FakeStore>,
    pub clock: Arc<TestClock>,
    pub auth: OidcAuthenticator,
}

/// One loopback issuer `corp` at `issuer`, skew 60 s, lifetime 24 h, defaults elsewhere.
pub fn settings(issuer: &str, f: impl FnOnce(&mut IssuerSettings)) -> OidcSettings {
    let mut one = IssuerSettings {
        name: IssuerName::new("corp").unwrap(),
        issuer: IssuerUrl::new(issuer).unwrap(),
        client_id: "fort".into(),
        audience: "fort".into(),
        console_client_id: None,
        groups_claim: "groups".into(),
        display_claim: "email".into(),
        required_groups: vec![],
        jwks_refresh: Duration::from_mins(15),
        jwks_max_stale: Duration::from_hours(24),
        http_timeout: Duration::from_secs(5),
        allow_insecure_http: true,
    };
    f(&mut one);
    let (clock_skew, max_token_lifetime) = (Duration::from_mins(1), Duration::from_hours(24));
    OidcSettings {
        clock_skew,
        max_token_lifetime,
        issuers: vec![one],
    }
}

pub async fn h() -> H {
    h_with(|_| {}).await
}

/// A harness whose issuer settings `f` may change; the keys are fetched once.
pub async fn h_with(f: impl FnOnce(&mut IssuerSettings)) -> H {
    let idp = FakeIdp::start().await.unwrap();
    let store = Arc::new(FakeStore::new());
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(START_MS)));
    let settings = settings(&idp.issuer(), f);
    let auth = OidcAuthenticator::new(settings, store.clone(), clock.clone(), OrgId::default());
    let auth = auth.unwrap();
    assert_eq!(auth.refresh_all().await, 1);
    H {
        idp,
        store,
        clock,
        auth,
    }
}

impl H {
    pub fn now_s(&self) -> i64 {
        fort_core::clock::Clock::now(self.clock.as_ref()).as_millis() / 1000
    }

    /// Valid claims for `sub` now, with `patch`'s members replaced (`null` removes one).
    pub fn claims_with(&self, sub: &str, patch: Value) -> Value {
        let mut c = self.idp.valid_claims(sub, self.now_s());
        for (k, v) in patch.as_object().unwrap() {
            if v.is_null() {
                c.as_object_mut().unwrap().remove(k);
            } else {
                c[k] = v.clone();
            }
        }
        c
    }

    pub fn claims(&self, sub: &str) -> Value {
        self.claims_with(sub, serde_json::json!({}))
    }

    pub async fn call(&self, token: &str) -> Result<Caller, AuthnError> {
        bearer(&self.auth, token).await
    }

    /// Mints `claims` with the current key and authenticates it.
    pub async fn login(&self, claims: &Value) -> Result<Caller, AuthnError> {
        self.call(&self.idp.mint(claims).unwrap()).await
    }

    /// The same harness with the outage cache turned on.
    pub fn with_outage_cache(mut self) -> Self {
        self.auth = self.auth.with_outage_cache();
        self
    }

    pub fn advance(&self, d: Duration) {
        self.clock.advance(d);
    }

    pub async fn outbox_len(&self) -> usize {
        self.store.pending(1000).await.unwrap().len()
    }
}

/// Authenticates `Bearer <token>` with `auth`.
pub async fn bearer(auth: &OidcAuthenticator, token: &str) -> Result<Caller, AuthnError> {
    let header = format!("Bearer {token}");
    let peer = "10.0.0.7:4000".parse().unwrap();
    auth.authenticate(&RequestCredentials::Bearer {
        header: &header,
        peer,
    })
    .await
}
