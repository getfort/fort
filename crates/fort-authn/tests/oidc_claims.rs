//! design/05 §7.1 validation vectors for claims and algorithms (AUTH-001, AUTH-005).
#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use fort_authn::AuthnError;
use fort_core::identity::{AuthVia, CallerPrincipal, GroupKey, IssuerUrl, PrincipalKind};
use fort_core::time::TimestampMs;
use fort_testkit::idp::FakeIdp;
use jsonwebtoken::{Algorithm, Header};
use serde_json::json;
use support::h;

#[tokio::test]
async fn auth_001_a01_valid_rs256_caller_with_groups() {
    // contract: AUTH-001
    let h = h().await;
    let claims = h.claims("alice");
    let caller = h.login(&claims).await.unwrap();
    assert!(matches!(
        caller.principal,
        CallerPrincipal::Principal {
            kind: PrincipalKind::User,
            ..
        }
    ));
    assert_eq!(
        caller.via,
        AuthVia::Oidc {
            issuer: fort_core::identity::IssuerName::new("corp").unwrap()
        }
    );
    let iss = IssuerUrl::new(h.idp.issuer()).unwrap();
    assert_eq!(caller.groups, [GroupKey::new(iss, "sre").unwrap()]);
    let exp = claims["exp"].as_i64().unwrap();
    assert_eq!(
        caller.credential_expires_at,
        Some(TimestampMs::from_millis(exp * 1000))
    );
    // No `kid`: accepted only because the JWKS has exactly one RS256 key.
    let no_kid = h
        .idp
        .mint_with(&Header::new(Algorithm::RS256), &claims)
        .unwrap();
    assert_eq!(h.call(&no_kid).await.unwrap().principal, caller.principal);
}

#[tokio::test]
async fn auth_001_a07_unknown_issuer_and_trailing_slash() {
    // contract: AUTH-001
    let h = h().await;
    let slash = format!("{}/", h.idp.issuer());
    for iss in ["https://other.example", slash.as_str()] {
        let got = h
            .login(&h.claims_with("alice", json!({ "iss": iss })))
            .await;
        assert_eq!(got, Err(AuthnError::UnknownIssuer));
        assert_eq!(got.unwrap_err().reason().1, "token_invalid");
    }
}

#[tokio::test]
async fn auth_001_a08_wrong_audience() {
    // contract: AUTH-001
    let h = h().await;
    for aud in [json!("other"), json!(["other"]), json!(7), json!(null)] {
        let got = h
            .login(&h.claims_with("alice", json!({ "aud": aud })))
            .await;
        assert_eq!(got, Err(AuthnError::Invalid), "{aud}");
    }
}

#[tokio::test]
async fn auth_001_a11_groups_string_overflow_and_wrong_type() {
    // contract: AUTH-001
    let h = h().await;
    let names = |c: fort_core::identity::Caller| -> Vec<String> {
        c.groups.into_iter().map(|g| g.name).collect()
    };
    let one = h
        .login(&h.claims_with("a", json!({"groups": "sre"})))
        .await
        .unwrap();
    assert_eq!(names(one), ["sre"]);
    let over: Vec<String> = (0..201).map(|i| format!("g{i}")).collect();
    for ignored in [json!({ "groups": over }), json!({"groups": 7})] {
        let c = h.login(&h.claims_with("b", ignored)).await.unwrap();
        assert!(c.groups.is_empty());
    }
    let overage = json!({"groups": null, "_claim_names": {"groups": "src1"}});
    let c = h.login(&h.claims_with("c", overage)).await.unwrap();
    assert!(c.groups.is_empty());
}

#[tokio::test]
async fn auth_001_a14_required_group_missing() {
    // contract: AUTH-001
    let h = support::h_with(|s| s.required_groups = vec!["fort-users".into()]).await;
    let got = h.login(&h.claims("alice")).await;
    assert_eq!(got, Err(AuthnError::GroupRequired));
    assert_eq!(got.unwrap_err().reason().1, "required_group_missing");
    let member = h.claims_with("bob", json!({"groups": ["sre", "fort-users"]}));
    assert!(h.login(&member).await.is_ok());
}

#[tokio::test]
async fn auth_005_a02_exp_within_and_beyond_skew() {
    // contract: AUTH-005
    let h = h().await;
    let now = h.now_s();
    let at = |exp: i64| json!({ "iat": now - 3600, "exp": exp });
    assert!(h.login(&h.claims_with("a", at(now - 59))).await.is_ok());
    let late = h.login(&h.claims_with("a", at(now - 61))).await;
    assert_eq!(late, Err(AuthnError::Expired));
    assert_eq!(late.unwrap_err().reason().1, "token_expired");
    // An expired token that is also wrong in another way is Invalid, not Expired.
    let both = json!({ "iat": now - 3600, "exp": now - 61, "aud": "other" });
    assert_eq!(
        h.login(&h.claims_with("a", both)).await,
        Err(AuthnError::Invalid)
    );
    let no_exp = h.claims_with("a", json!({"exp": null}));
    assert_eq!(h.login(&no_exp).await, Err(AuthnError::Invalid));
}

#[tokio::test]
async fn auth_005_a03_iat_in_future() {
    // contract: AUTH-005
    let h = h().await;
    let now = h.now_s();
    let future = h.claims_with("a", json!({ "iat": now + 61, "exp": now + 3600 }));
    assert_eq!(h.login(&future).await, Err(AuthnError::Invalid));
    assert!(
        h.login(&h.claims_with("a", json!({ "iat": now + 59 })))
            .await
            .is_ok()
    );
    let nbf = h.claims_with("a", json!({ "nbf": now + 61 }));
    assert_eq!(h.login(&nbf).await, Err(AuthnError::Invalid));
    assert_eq!(
        h.login(&h.claims_with("a", json!({"iat": null}))).await,
        Err(AuthnError::Invalid)
    );
}

#[tokio::test]
async fn auth_005_a04_alg_none_and_hs256_with_public_key() {
    // contract: AUTH-005
    let h = h().await;
    let claims = h.claims("alice");
    let none = FakeIdp::mint_unsigned(&json!({"alg": "none", "typ": "JWT"}), &claims);
    assert_eq!(h.call(&none).await, Err(AuthnError::Invalid));
    let hs = h.idp.mint_hs256_with_public_key(&claims).unwrap();
    assert_eq!(h.call(&hs).await, Err(AuthnError::Invalid));
    let mut typ = Header::new(Algorithm::RS256);
    typ.typ = Some("dpop+jwt".into());
    assert_eq!(
        h.call(&h.idp.mint_with(&typ, &claims).unwrap()).await,
        Err(AuthnError::Invalid)
    );
    // A signature that does not verify.
    let good = h.idp.mint(&claims).unwrap();
    let forged = format!("{}.{}", good.rsplit_once('.').unwrap().0, "AAAA");
    assert_eq!(h.call(&forged).await, Err(AuthnError::Invalid));
}

#[tokio::test]
async fn auth_005_a09_multi_aud_requires_azp() {
    // contract: AUTH-005
    let h = h().await;
    let aud = json!(["fort", "other"]);
    let no_azp = h.claims_with("a", json!({ "aud": aud }));
    assert_eq!(h.login(&no_azp).await, Err(AuthnError::Invalid));
    let wrong = h.claims_with("a", json!({ "aud": aud, "azp": "other" }));
    assert_eq!(h.login(&wrong).await, Err(AuthnError::Invalid));
    let azp = h.claims_with("a", json!({ "aud": aud, "azp": "fort" }));
    assert!(h.login(&azp).await.is_ok());
}

#[tokio::test]
async fn auth_005_a10_lifetime_over_max() {
    // contract: AUTH-005
    let h = h().await;
    let iat = h.now_s() - 3600;
    let long = h.claims_with("a", json!({ "iat": iat, "exp": iat + 25 * 3600 }));
    assert_eq!(h.login(&long).await, Err(AuthnError::Invalid));
    let max = h.claims_with("a", json!({ "iat": iat, "exp": iat + 24 * 3600 }));
    assert!(h.login(&max).await.is_ok());
    for sub in [json!(""), json!("x".repeat(256)), json!(7)] {
        let bad = h.claims_with("a", json!({ "sub": sub }));
        assert_eq!(h.login(&bad).await, Err(AuthnError::Invalid));
    }
}

#[tokio::test]
async fn auth_005_skew_boundaries() {
    // contract: AUTH-005
    let h = h().await;
    let now = h.now_s();
    let exp = h.claims_with("a", json!({ "iat": now - 3600, "exp": now - 60 }));
    assert_eq!(
        h.login(&exp).await,
        Err(AuthnError::Expired),
        "now < exp + skew is strict"
    );
    let edge = json!({ "iat": now + 60, "nbf": now + 60, "exp": now + 3600 });
    assert!(
        h.login(&h.claims_with("a", edge)).await.is_ok(),
        "iat, nbf ≤ now + skew"
    );
}
