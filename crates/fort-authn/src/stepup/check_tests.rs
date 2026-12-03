//! The ID-token check (design/03 §3.6) on tokens minted directly, at a fixed `now`.

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests: a failed setup should panic"
)]

use std::time::Duration;

use fort_core::approval::{Decision, GrantScope, StepUpChallenge};
use fort_core::stepup::{StepUpBinding, StepUpError, StepUpEvidence, StepUpProof};
use fort_testkit::idp::FakeIdp;
use jsonwebtoken::{Algorithm, Header};
use serde_json::{Value, json};
use sha2::Digest as _;

use super::{H, h_with};
use crate::principal::{Authenticator, RequestCredentials};

fn strict() -> Value {
    json!({"step_up_freshness": "auth_time"})
}

async fn fixed(issuer: Value, step_up: Value) -> (H, StepUpChallenge) {
    let h = h_with(issuer, step_up).await;
    let c = h.challenge(Decision::Approve, GrantScope::Once);
    (h, c)
}

fn now_s(h: &H) -> i64 {
    h.now().as_millis() / 1000
}

/// Valid step-up claims for `sub` (`aud` `fort`, `auth_time` 10 s ago, the challenge nonce),
/// with `patch`'s members replaced (`null` removes one).
fn claims(h: &H, c: &StepUpChallenge, sub: &str, patch: &Value) -> Value {
    let mut v = h.idp.valid_claims(sub, now_s(h));
    v["auth_time"] = json!(now_s(h) - 10);
    v["nonce"] = json!(c.nonce);
    for (k, x) in patch.as_object().unwrap() {
        if x.is_null() {
            v.as_object_mut().unwrap().remove(k);
        } else {
            v[k] = x.clone();
        }
    }
    v
}

async fn check(h: &H, c: &StepUpChallenge, token: &str) -> Result<StepUpProof, StepUpError> {
    h.flow.check(token, c, &h.alice).await
}

async fn with(h: &H, c: &StepUpChallenge, patch: Value) -> Result<StepUpProof, StepUpError> {
    let token = h.idp.mint(&claims(h, c, "alice", &patch)).unwrap();
    check(h, c, &token).await
}

#[tokio::test]
async fn auth_010_s02_stale_auth_time() {
    // contract: AUTH-010
    // contract: APR-012
    let (h, c) = fixed(strict(), json!({})).await;
    h.test_clock.advance(Duration::from_secs(130));
    let at = |ago: i64| json!({"auth_time": now_s(&h) - ago, "iat": now_s(&h)});
    assert!(with(&h, &c, at(120)).await.is_ok(), "120 s is the limit");
    assert!(matches!(
        with(&h, &c, at(121)).await,
        Err(StepUpError::StaleAuthentication(_))
    ));
}

#[tokio::test]
async fn apr_012_now_read_after_key_refresh() {
    // contract: APR-012
    let (h, c) = fixed(strict(), json!({})).await;
    h.test_clock.advance(Duration::from_secs(130));
    // A token under a new key: the check must refresh the JWKS, which costs 10 s.
    h.idp.rotate().unwrap();
    h.jump.arm();
    let before = h.now();
    let at = |ago: i64| json!({"auth_time": now_s(&h) - ago, "iat": now_s(&h)});
    let token = h.idp.mint(&claims(&h, &c, "alice", &at(115))).unwrap();
    assert!(
        matches!(
            check(&h, &c, &token).await,
            Err(StepUpError::StaleAuthentication(_))
        ),
        "115 s old when minted, 125 s once the key is in hand"
    );
    assert_eq!(h.now(), before.saturating_add(Duration::from_secs(10)));
    let p = with(&h, &c, at(115)).await.unwrap();
    assert_eq!(p.verified_at, h.now(), "no refresh, no jump");
}

#[tokio::test]
async fn apr_012_spent_refetch_budget_does_not_block_step_up() {
    // contract: APR-012
    let (h, c) = fixed(json!({}), json!({})).await;
    // A forged bearer token with an unknown `kid` spends the authenticator's forced refetch.
    let mut forged = Header::new(Algorithm::RS256);
    forged.kid = Some("forged".into());
    let token = h
        .idp
        .mint_with(&forged, &h.idp.valid_claims("alice", now_s(&h)))
        .unwrap();
    let header = format!("Bearer {token}");
    let bearer = RequestCredentials::Bearer {
        header: &header,
        peer: "10.0.0.9:4000".parse().unwrap(),
    };
    assert!(h.authn.authenticate(&bearer).await.is_err());
    // The IdP rotates its key; a step-up token under the new key still verifies.
    h.idp.rotate().unwrap();
    let fetches = h.idp.jwks_fetches();
    assert!(with(&h, &c, json!({})).await.is_ok());
    assert_eq!(h.idp.jwks_fetches(), fetches + 1);
}

#[tokio::test]
async fn apr_012_s2_sso_session_reuse() {
    // contract: APR-012
    let (h, c) = fixed(strict(), json!({})).await;
    // Signed in before the challenge started (a reused browser session).
    let before = (c.created_at.as_millis() / 1000) - 6;
    assert!(matches!(
        with(&h, &c, json!({"auth_time": before})).await,
        Err(StepUpError::StaleAuthentication(_))
    ));
}

#[tokio::test]
async fn auth_010_s03a_device_code_mode_accepts_missing_or_old_auth_time() {
    // contract: AUTH-010
    // contract: APR-012
    let (h, c) = fixed(json!({}), json!({})).await;
    let p = with(&h, &c, json!({"auth_time": null})).await.unwrap();
    assert_eq!(p.auth_time, None);
    let p = with(&h, &c, json!({"auth_time": now_s(&h) - 3600}))
        .await
        .unwrap();
    assert_eq!(
        p.auth_time.map(|t| t.as_millis() / 1000),
        Some(now_s(&h) - 3600),
        "recorded as given"
    );
}

#[tokio::test]
async fn auth_010_s03b_future_auth_time_rejected() {
    // contract: AUTH-010
    // contract: APR-012
    let (h, c) = fixed(json!({}), json!({})).await;
    assert!(matches!(
        with(&h, &c, json!({"auth_time": now_s(&h) + 60})).await,
        Err(StepUpError::StaleAuthentication(_))
    ));
    let (h, c) = fixed(strict(), json!({})).await;
    assert!(matches!(
        with(&h, &c, json!({"auth_time": now_s(&h) + 6})).await,
        Err(StepUpError::StaleAuthentication(_))
    ));
}

#[tokio::test]
async fn auth_010_s05_nonce_mismatch() {
    // contract: AUTH-010
    // contract: APR-012
    let (h, c) = fixed(json!({}), json!({})).await;
    assert_eq!(
        with(&h, &c, json!({"nonce": "n-other"})).await.err(),
        Some(StepUpError::NonceMismatch)
    );
    assert_eq!(
        with(&h, &c, json!({"nonce": 7})).await.err(),
        Some(StepUpError::NonceMismatch),
        "a non-string nonce is not a match"
    );
}

#[tokio::test]
async fn auth_010_s09_proof_bound_to_its_binding() {
    // contract: AUTH-010
    let (h, c) = fixed(json!({}), json!({})).await;
    let p = with(&h, &c, json!({})).await.unwrap();
    let binding = |decision, grant_scope| StepUpBinding {
        approval_id: c.approval_id,
        grant_hash: c.grant_hash,
        decision,
        grant_scope,
        principal: c.principal_id,
    };
    assert_eq!(
        p.binding_digest,
        binding(Decision::Approve, GrantScope::Once).digest()
    );
    assert_ne!(
        p.binding_digest,
        binding(Decision::Deny, GrantScope::Once).digest()
    );
    assert_ne!(
        p.binding_digest,
        binding(Decision::Approve, GrantScope::Run).digest()
    );
}

#[tokio::test]
async fn auth_010_s04_subject_and_issuer_must_match() {
    // contract: AUTH-010
    // contract: APR-012
    let (h, c) = fixed(json!({}), json!({})).await;
    let bob = h.idp.mint(&claims(&h, &c, "bob", &json!({}))).unwrap();
    assert_eq!(
        check(&h, &c, &bob).await.err(),
        Some(StepUpError::SubjectMismatch)
    );
    assert_eq!(
        with(&h, &c, json!({"iss": "https://evil.example"}))
            .await
            .err(),
        Some(StepUpError::InvalidToken),
        "a token signed by the issuer's key but naming another issuer"
    );
}

#[tokio::test]
async fn apr_012_s8_wrong_audience() {
    // contract: APR-012
    let (h, c) = fixed(json!({}), json!({})).await;
    assert_eq!(
        with(&h, &c, json!({"aud": "other-client"})).await.err(),
        Some(StepUpError::InvalidToken)
    );
    assert_eq!(
        with(&h, &c, json!({"aud": ["fort", "other"], "azp": "other"}))
            .await
            .err(),
        Some(StepUpError::InvalidToken)
    );
}

#[tokio::test]
async fn apr_012_s9_alg_none_and_bad_signature() {
    // contract: APR-012
    let (h, c) = fixed(json!({}), json!({})).await;
    let body = claims(&h, &c, "alice", &json!({}));
    let none = FakeIdp::mint_unsigned(&json!({"alg": "none", "typ": "JWT"}), &body);
    let unpublished = h.idp.sign_with_unpublished(&body).unwrap();
    let confused = h.idp.mint_hs256_with_public_key(&body).unwrap();
    let mut tampered = h.idp.mint(&body).unwrap();
    tampered.push('A');
    // An access token's type, though signed by the current key.
    let mut at = Header::new(Algorithm::RS256);
    (at.kid, at.typ) = (Some("k1".into()), Some("at+jwt".into()));
    let typed = h.idp.mint_with(&at, &body).unwrap();
    for t in [none, unpublished, confused, tampered, typed] {
        assert_eq!(
            check(&h, &c, &t).await.err(),
            Some(StepUpError::InvalidToken)
        );
    }
    let ps256 = h
        .idp
        .mint_with(&Header::new(Algorithm::PS256), &body)
        .unwrap();
    assert_eq!(
        check(&h, &c, &ps256).await.err(),
        Some(StepUpError::InvalidToken),
        "no kid and an alg the key does not fit"
    );
}

#[tokio::test]
async fn apr_012_token_lifetime() {
    // contract: APR-012
    let (h, c) = fixed(json!({}), json!({})).await;
    let n = now_s(&h);
    for patch in [
        json!({"exp": n - 31}),
        json!({"iat": n + 31}),
        json!({"exp": null}),
    ] {
        assert_eq!(
            with(&h, &c, patch.clone()).await.err(),
            Some(StepUpError::InvalidToken),
            "{patch}"
        );
    }
    assert!(
        with(&h, &c, json!({"exp": n - 29})).await.is_ok(),
        "within 30 s of skew"
    );
}

#[tokio::test]
async fn apr_012_required_acr() {
    // contract: APR-012
    let (h, c) = fixed(json!({}), json!({"required_acr": ["urn:mfa"]})).await;
    assert!(matches!(
        with(&h, &c, json!({})).await,
        Err(StepUpError::StaleAuthentication(_))
    ));
    let p = with(&h, &c, json!({"acr": "urn:mfa"})).await.unwrap();
    assert!(matches!(
        p.evidence,
        StepUpEvidence::Oidc { acr: Some(ref a), .. } if a == "urn:mfa"
    ));
}

#[tokio::test]
async fn apr_012_required_groups_not_met() {
    // contract: APR-012
    let (h, c) = fixed(json!({"required_groups": ["sre"]}), json!({})).await;
    assert!(with(&h, &c, json!({})).await.is_ok());
    assert_eq!(
        with(&h, &c, json!({"groups": ["ops"]})).await.err(),
        Some(StepUpError::InvalidToken),
        "a step-up token must meet the issuer's required groups too"
    );
}

#[tokio::test]
async fn apr_012_proof_evidence() {
    // contract: APR-012
    let (h, c) = fixed(json!({}), json!({})).await;
    let token = h.idp.mint(&claims(&h, &c, "alice", &json!({}))).unwrap();
    let p = check(&h, &c, &token).await.unwrap();
    let StepUpEvidence::Oidc {
        id_token_sha256,
        nonce_echoed,
        ..
    } = p.evidence
    else {
        unreachable!("OIDC evidence");
    };
    let want: [u8; 32] = sha2::Sha256::digest(token.as_bytes()).into();
    assert_eq!((id_token_sha256, nonce_echoed), (want, true));
    assert_eq!(p.verified_at, h.now());
}

#[tokio::test]
async fn auth_005_stepup_foreign_azp_rejected() {
    // contract: AUTH-005
    // SPA-326: a step-up token naming another client in `azp` is refused.
    let (h, c) = fixed(json!({}), json!({})).await;
    assert!(with(&h, &c, json!({"azp": "fort"})).await.is_ok());
    assert_eq!(
        with(&h, &c, json!({"azp": "other-client"})).await.err(),
        Some(StepUpError::InvalidToken)
    );
}

#[tokio::test]
async fn auth_005_stepup_azp_is_the_step_up_client_not_login() {
    // contract: AUTH-005
    // SPA-326 gate 1: with distinct clients, a step-up token's `azp` must be the step-up client.
    let (h, c) = fixed(json!({"step_up_client_id": "fort-stepup"}), json!({})).await;
    let as_stepup = |azp: Value| json!({"aud": "fort-stepup", "azp": azp});
    assert_eq!(
        with(&h, &c, as_stepup(json!("fort"))).await.err(),
        Some(StepUpError::InvalidToken),
        "the login client's azp"
    );
    assert!(with(&h, &c, as_stepup(json!("fort-stepup"))).await.is_ok());
    assert!(with(&h, &c, as_stepup(Value::Null)).await.is_ok(), "no azp");
}
