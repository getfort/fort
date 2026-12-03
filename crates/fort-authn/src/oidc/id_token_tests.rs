//! `verify_id_token` against the fake IdP (design/17 §3.1 step 7).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests: a failed setup should panic"
)]

use std::time::Duration;

use fort_core::time::TimestampMs;
use fort_testkit::TestClock;
use fort_testkit::idp::FakeIdp;
use jsonwebtoken::{Algorithm, Header};

use super::*;
use crate::config::test_issuer;

/// 2027-01-15T08:00:00Z.
const START_MS: i64 = 1_800_000_000_000;
const NOW_S: i64 = START_MS / 1000;

struct H {
    idp: FakeIdp,
    settings: OidcSettings,
    clock: Arc<TestClock>,
}

async fn h() -> H {
    let idp = FakeIdp::start().await.unwrap();
    let settings = OidcSettings {
        clock_skew: Duration::from_mins(1),
        max_token_lifetime: Duration::from_hours(24),
        issuers: vec![test_issuer(&idp.issuer())],
    };
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(START_MS)));
    H {
        idp,
        settings,
        clock,
    }
}

impl H {
    /// A valid ID token of `web-client` for `alice`, with `patch`'s members replaced (`null`
    /// removes one).
    fn token(&self, patch: &Value) -> String {
        self.idp.mint(&self.claims(patch)).unwrap()
    }

    fn claims(&self, patch: &Value) -> Value {
        let mut v = self.idp.valid_claims("alice", NOW_S);
        v["aud"] = "web-client".into();
        v["azp"] = "web-client".into();
        v["nonce"] = "n-1".into();
        for (k, x) in patch.as_object().unwrap() {
            if x.is_null() {
                v.as_object_mut().unwrap().remove(k);
            } else {
                v[k] = x.clone();
            }
        }
        v
    }

    async fn verify(&self, token: &str) -> Result<IdTokenClaims, AuthnError> {
        self.verify_as(&IssuerName::new("corp").unwrap(), token)
            .await
    }

    async fn verify_as(&self, name: &IssuerName, token: &str) -> Result<IdTokenClaims, AuthnError> {
        let clock = self.clock.clone();
        verify_id_token(&self.settings, name, "web-client", token, clock).await
    }
}

#[tokio::test]
async fn id_token_valid_returns_sub_nonce_display() {
    let h = h().await;
    let got = h.verify(&h.token(&serde_json::json!({}))).await.unwrap();
    assert_eq!(got.sub, "alice");
    assert_eq!(got.nonce.as_deref(), Some("n-1"));
    assert_eq!(got.display.as_deref(), Some("alice@example.com"));
    assert_eq!(got.exp, NOW_S + 3600);
    assert_eq!(
        format!("{got:?}"),
        "IdTokenClaims { .. }",
        "no claim in Debug"
    );
    let no_nonce = h.token(&serde_json::json!({"nonce": null, "email": 7}));
    let got = h.verify(&no_nonce).await.unwrap();
    assert_eq!((got.nonce, got.display), (None, None));
}

#[tokio::test]
async fn id_token_wrong_audience_is_invalid() {
    let h = h().await;
    for aud in [
        serde_json::json!("fort"),
        serde_json::json!("other"),
        serde_json::json!(["web-client", "fort"]),
    ] {
        let patch = serde_json::json!({ "aud": aud, "azp": "fort" });
        let got = h.verify(&h.token(&patch)).await;
        assert!(matches!(got, Err(AuthnError::Invalid)), "{aud}");
    }
    // Several values with `azp` = the client pass (design/05 §3.1 step 5).
    let patch = serde_json::json!({ "aud": ["web-client", "fort"] });
    assert!(h.verify(&h.token(&patch)).await.is_ok());
}

#[tokio::test]
async fn id_token_access_token_typ_is_invalid() {
    let h = h().await;
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("k1".into());
    header.typ = Some("at+jwt".into());
    let token = h
        .idp
        .mint_with(&header, &h.claims(&serde_json::json!({})))
        .unwrap();
    assert!(matches!(h.verify(&token).await, Err(AuthnError::Invalid)));
}

#[tokio::test]
async fn id_token_wrong_iss_and_bad_nonce_are_invalid() {
    let h = h().await;
    let slash = format!("{}/", h.idp.issuer());
    for patch in [
        serde_json::json!({ "iss": "https://other.example" }),
        serde_json::json!({ "iss": slash }),
        serde_json::json!({ "iss": null }),
        serde_json::json!({ "nonce": 7 }),
    ] {
        let got = h.verify(&h.token(&patch)).await;
        assert!(matches!(got, Err(AuthnError::Invalid)), "{patch}");
    }
    let unsigned = h
        .idp
        .sign_with_unpublished(&h.claims(&serde_json::json!({})));
    let got = h.verify(&unsigned.unwrap()).await;
    assert!(matches!(got, Err(AuthnError::Invalid)), "unpublished key");
}

#[tokio::test]
async fn id_token_expired_is_expired() {
    let h = h().await;
    let patch = serde_json::json!({ "iat": NOW_S - 7200, "exp": NOW_S - 3600 });
    let got = h.verify(&h.token(&patch)).await;
    assert!(matches!(got, Err(AuthnError::Expired)));
}

#[tokio::test]
async fn id_token_unknown_issuer_name() {
    let h = h().await;
    let token = h.token(&serde_json::json!({}));
    let got = h
        .verify_as(&IssuerName::new("other").unwrap(), &token)
        .await;
    assert!(matches!(got, Err(AuthnError::UnknownIssuer)));
}

#[tokio::test]
async fn id_token_idp_offline_is_unavailable() {
    let h = h().await;
    let token = h.token(&serde_json::json!({}));
    h.idp.set_offline(true);
    let got = h.verify(&token).await;
    assert!(matches!(got, Err(AuthnError::Unavailable)));
}
