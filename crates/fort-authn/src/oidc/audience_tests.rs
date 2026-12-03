//! `check_audience` with the console's separate client (design/17 §3.1, AUTH-001, AUTH-005).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests: a failed setup should panic"
)]

use std::sync::Arc;

use fort_core::time::TimestampMs;
use fort_testkit::TestClock;
use fort_testkit::idp::FakeIdp;
use serde_json::json;

use super::*;
use crate::config::test_issuer;
use crate::oidc::discovery::IdpClient;
use crate::oidc::jwks::IssuerKeys;

const NOW_S: i64 = 1_800_000_000;

/// Verifies a token for `alice` whose claims `patch` changes, under issuer settings
/// `console_client_id` (audience and client `fort`).
async fn verify_with(console: Option<&str>, patch: &Value) -> Result<Verified, AuthnError> {
    let idp = FakeIdp::start().await.unwrap();
    let mut s = test_issuer(&idp.issuer());
    s.console_client_id = console.map(str::to_owned);
    let s = Arc::new(s);
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(NOW_S * 1000)));
    let keys = IssuerKeys::new(IdpClient::new(&s).unwrap(), s.clone(), clock);
    keys.refresh().await.unwrap();
    let mut claims = idp.valid_claims("alice", NOW_S);
    for (k, v) in patch.as_object().unwrap() {
        claims[k] = v.clone();
    }
    let token = idp.mint(&claims).unwrap();
    let h = header(&token).unwrap();
    let key = keys.key_for(h.kid.as_deref(), h.alg).await.unwrap();
    let limits = Limits {
        now: NOW_S,
        skew: Duration::from_mins(1),
        max_lifetime: Duration::from_hours(24),
    };
    verify(&token, h.alg, &key, &s, limits)
}

#[tokio::test]
async fn auth_001_console_client_audience() {
    // contract: AUTH-001
    let web = Some("web-client");
    for aud in [json!("web-client"), json!(["web-client"])] {
        let got = verify_with(web, &json!({ "aud": aud })).await;
        assert_eq!(got.unwrap().sub, "alice", "{aud}");
    }
    // The API audience still passes alongside the console client.
    assert!(verify_with(web, &json!({})).await.is_ok());
    for aud in [json!("third-client"), json!(["third-client"]), json!(7)] {
        let got = verify_with(web, &json!({ "aud": aud })).await;
        assert!(matches!(got, Err(AuthnError::Invalid)), "{aud}");
    }
    // Without the console client, its audience is just another client's.
    let got = verify_with(None, &json!({ "aud": "web-client" })).await;
    assert!(matches!(got, Err(AuthnError::Invalid)));
}

#[tokio::test]
async fn auth_005_console_client_multi_audience_rejected() {
    // contract: AUTH-005
    let web = Some("web-client");
    for azp in ["web-client", "fort"] {
        let patch = json!({ "aud": ["web-client", "account"], "azp": azp });
        let got = verify_with(web, &patch).await;
        assert!(matches!(got, Err(AuthnError::Invalid)), "azp {azp}");
    }
    // `fort` among several values still needs `azp == client_id` (unchanged).
    let patch = json!({ "aud": ["web-client", "fort"], "azp": "web-client" });
    let got = verify_with(web, &patch).await;
    assert!(matches!(got, Err(AuthnError::Invalid)));
    let patch = json!({ "aud": ["web-client", "fort"], "azp": "fort" });
    assert!(verify_with(web, &patch).await.is_ok());
}

#[tokio::test]
async fn auth_005_signin_foreign_azp_rejected() {
    // contract: AUTH-005
    // SPA-326: a single-audience token naming another client in `azp` is refused.
    assert!(verify_with(None, &json!({})).await.is_ok(), "no azp");
    assert!(verify_with(None, &json!({ "azp": "fort" })).await.is_ok());
    for azp in [json!("other-client"), json!(7)] {
        let got = verify_with(None, &json!({ "azp": azp })).await;
        assert!(matches!(got, Err(AuthnError::Invalid)), "azp {azp}");
    }
}

#[tokio::test]
async fn auth_005_console_foreign_azp_rejected() {
    // contract: AUTH-005
    // SPA-326: on the console client's audience, `azp` (if any) is the console client.
    let web = Some("web-client");
    for patch in [
        json!({ "aud": "web-client" }),
        json!({ "aud": "web-client", "azp": "web-client" }),
    ] {
        assert!(verify_with(web, &patch).await.is_ok(), "{patch}");
    }
    for azp in ["other-client", "fort"] {
        let got = verify_with(web, &json!({ "aud": "web-client", "azp": azp })).await;
        assert!(matches!(got, Err(AuthnError::Invalid)), "azp {azp}");
    }
}
