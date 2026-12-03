//! The device flow end to end against the fake IdP (design/03 §3.5, design/05 §3.4, S-tests).

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "tests: a wrong variant should panic"
)]

use std::time::Duration;

use fort_core::approval::{Decision, GrantScope, StepUpChallenge};
use fort_core::stepup::{OidcStepUp, StepUpError, StepUpEvidence, StepUpProof};
use fort_core::time::TimestampMs;
use serde_json::json;

use super::super::challenge_expires_at;
use super::{H, h, h_gated, h_with};

/// `begin`, the IdP user `sub` approves the user code, then `await_proof`.
async fn run(h: &H, c: &StepUpChallenge, sub: &str) -> Result<StepUpProof, StepUpError> {
    let start = h.flow.begin(c, &h.alice).await.unwrap();
    assert!(h.idp.approve(&start.user_code, sub));
    h.flow.await_proof(c, &h.alice).await
}

fn once(h: &H) -> StepUpChallenge {
    h.challenge(Decision::Approve, GrantScope::Once)
}

#[tokio::test]
async fn auth_010_s01_valid_proof() {
    // contract: AUTH-010
    // contract: APR-012
    let h = h().await;
    let c = once(&h);
    let p = run(&h, &c, "alice").await.unwrap();
    assert_eq!(p.challenge, Some(c.id));
    assert_eq!(
        (p.principal, p.binding_digest, &p.method),
        (c.principal_id, c.binding_digest, &c.method)
    );
    assert!(p.is_consistent() && p.auth_time.is_some());
    assert_eq!(
        p.groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
        ["sre"]
    );
    let StepUpEvidence::Oidc {
        issuer,
        subject,
        nonce_echoed,
        ..
    } = &p.evidence
    else {
        panic!("OIDC evidence expected");
    };
    assert_eq!(
        (issuer, subject.as_str(), *nonce_echoed),
        (&h.alice.issuer, "alice", true)
    );
    assert!(p.step_up_ref().starts_with(&format!("oidc:{}:", c.id)));
    let req = h.idp.last_device_request().unwrap();
    let get = |k: &str| req.get(k).map(String::as_str);
    assert_eq!(get("nonce"), Some(c.nonce.as_str()));
    assert_eq!(
        (get("client_id"), get("scope"), get("max_age")),
        (Some("fort"), Some("openid"), Some("0")),
        "the default issuer's client and the default step_up_params"
    );
}

#[tokio::test]
async fn auth_010_s03_auth_time_missing() {
    // contract: AUTH-010
    let strict = h_with(json!({"step_up_freshness": "auth_time"}), json!({})).await;
    strict.idp.set_omit_auth_time(true);
    assert_eq!(
        run(&strict, &once(&strict), "alice").await.err(),
        Some(StepUpError::AuthTimeMissing)
    );
    // `device_code` (the default): the code entry is the fresh act (M0 L-K1: Google sends no
    // auth_time).
    let h = h().await;
    h.idp.set_omit_auth_time(true);
    let p = run(&h, &once(&h), "alice").await.unwrap();
    assert_eq!(p.auth_time, None);
}

#[tokio::test]
async fn auth_010_s04_other_user_signs_in() {
    // contract: AUTH-010
    let h = h().await;
    h.other("mallory").await;
    assert_eq!(
        run(&h, &once(&h), "mallory").await.err(),
        Some(StepUpError::SubjectMismatch)
    );
}

#[tokio::test]
async fn auth_010_s06_not_challenger() {
    // contract: AUTH-010
    let h = h().await;
    let bob = h.other("bob").await;
    let theirs = super::challenge_for(bob.principal, Decision::Approve, GrantScope::Once, h.now());
    assert_eq!(
        h.flow.begin(&theirs, &h.alice).await.err(),
        Some(StepUpError::NotChallenger)
    );
    assert!(
        h.idp.last_device_request().is_none(),
        "the IdP is never asked"
    );
}

#[tokio::test]
async fn auth_010_s07_challenge_expired() {
    // contract: AUTH-010
    // contract: APR-019
    let h = h().await;
    let mut c = once(&h);
    c.expires_at = h.now().saturating_sub(Duration::from_millis(1));
    assert_eq!(
        h.flow.begin(&c, &h.alice).await.err(),
        Some(StepUpError::Expired)
    );
    // Expiring while waiting: `apr_012_s11_approval_expired_while_waiting`.
}

#[tokio::test]
async fn auth_010_s08_device_code_single_use() {
    // contract: AUTH-010 (provider half; the transaction half is M05e's)
    let h = h().await;
    let c = once(&h);
    run(&h, &c, "alice").await.unwrap();
    assert_eq!(
        h.flow.await_proof(&c, &h.alice).await.err(),
        Some(StepUpError::Expired),
        "the device code is dropped once redeemed"
    );
}

#[tokio::test]
async fn auth_010_s10_service_account_has_no_method() {
    // contract: AUTH-010
    let h = h().await;
    let fx = fort_testkit::fixtures::rbac_matrix().unwrap();
    h.store.seed(&fx).unwrap();
    let ci = fx.get("ci").unwrap().principal.clone().unwrap();
    let who = fort_core::stepup::PrincipalOidc {
        principal: ci.id,
        issuer: h.alice.issuer.clone(),
        subject: "ci".into(),
    };
    let c = super::challenge_for(ci.id, Decision::Approve, GrantScope::Once, h.now());
    assert_eq!(
        h.flow.begin(&c, &who).await.err(),
        Some(StepUpError::MethodUnavailable)
    );
}

#[tokio::test]
async fn auth_010_s12_restart_loses_device_code() {
    // contract: AUTH-010
    let h = h().await;
    let c = once(&h);
    let start = h.flow.begin(&c, &h.alice).await.unwrap();
    h.idp.approve(&start.user_code, "alice");
    assert_eq!(
        h.restarted().await_proof(&c, &h.alice).await.err(),
        Some(StepUpError::Expired)
    );
}

#[tokio::test]
async fn apr_012_s6_s7_nonce_absent() {
    // contract: APR-012
    let h = h().await;
    h.idp.set_omit_nonce(true);
    let p = run(&h, &once(&h), "alice").await.unwrap();
    assert!(matches!(
        p.evidence,
        StepUpEvidence::Oidc {
            nonce_echoed: false,
            ..
        }
    ));
    let strict = h_with(json!({}), json!({"require_nonce": true})).await;
    strict.idp.set_omit_nonce(true);
    assert_eq!(
        run(&strict, &once(&strict), "alice").await.err(),
        Some(StepUpError::NonceMissing)
    );
}

#[tokio::test]
async fn apr_012_s10_access_denied() {
    // contract: APR-012
    let h = h().await;
    let c = once(&h);
    let start = h.flow.begin(&c, &h.alice).await.unwrap();
    assert!(h.idp.deny(&start.user_code));
    assert_eq!(
        h.flow.await_proof(&c, &h.alice).await.err(),
        Some(StepUpError::IdpDenied)
    );
}

#[tokio::test]
async fn apr_012_s11_approval_expired_while_waiting() {
    // contract: APR-012
    let h = h().await;
    let mut c = once(&h);
    // The approval expires first, so the API set the row's expiry to it (APR-019).
    c.expires_at = challenge_expires_at(
        h.now(),
        h.now().saturating_add(Duration::from_secs(1)),
        Duration::from_mins(10),
        Duration::from_mins(10),
    );
    h.flow.begin(&c, &h.alice).await.unwrap();
    let res = h.flow.await_proof(&c, &h.alice).await;
    assert_eq!(res.err(), Some(StepUpError::Expired));
    assert_eq!(h.now(), c.expires_at, "stops at the row's expiry");
}

#[tokio::test]
async fn apr_001_device_code_never_returned() {
    // contract: APR-001
    let h = h().await;
    let before = h.outbox().await.len();
    let c = once(&h);
    let start = h.flow.begin(&c, &h.alice).await.unwrap();
    // The fake IdP's device codes all start `fake-device-`.
    let shown = format!(
        "{start:?} {} {} {:?} {:?}",
        start.user_code, start.verification_uri, start.verification_uri_complete, h.flow
    );
    assert!(!shown.contains("fake-device-"), "{shown}");
    h.idp.deny(&start.user_code);
    let err = h.flow.await_proof(&c, &h.alice).await.unwrap_err();
    assert!(!format!("{err} {err:?}").contains("fake-device-"));
    assert_eq!(
        h.outbox().await.len(),
        before,
        "nothing is written to the store"
    );
}

#[tokio::test]
async fn apr_019_challenge_ttl_min_of_three() {
    // contract: APR-019
    let now = TimestampMs::from_millis(1_800_000_000_000);
    let at = |s: u64| now.saturating_add(Duration::from_secs(s));
    let ttl = Duration::from_mins(10);
    let secs = Duration::from_secs;
    assert_eq!(
        challenge_expires_at(now, at(900), ttl, secs(300)),
        at(300),
        "IdP expires_in"
    );
    assert_eq!(
        challenge_expires_at(now, at(900), ttl, secs(1800)),
        at(600),
        "challenge_max_ttl"
    );
    assert_eq!(
        challenge_expires_at(now, at(60), ttl, secs(1800)),
        at(60),
        "approval expiry"
    );
    // The flow stops at the IdP's expires_in even when the row allows longer.
    let h = h().await;
    h.idp.set_device_expires_in(2);
    let c = once(&h);
    let before = h.now();
    let start = h.flow.begin(&c, &h.alice).await.unwrap();
    assert_eq!(start.expires_in, Duration::from_secs(2));
    assert_eq!(
        h.flow.await_proof(&c, &h.alice).await.err(),
        Some(StepUpError::Expired)
    );
    assert_eq!(h.now(), before.saturating_add(Duration::from_secs(2)));
}

#[tokio::test]
async fn auth_012_disabled_principal_cannot_step_up() {
    // contract: AUTH-012
    let h = h().await;
    let c = once(&h);
    let start = h.flow.begin(&c, &h.alice).await.unwrap();
    h.idp.approve(&start.user_code, "alice");
    h.disable(h.alice.principal).await;
    assert_eq!(
        h.flow.await_proof(&c, &h.alice).await.err(),
        Some(StepUpError::PrincipalDisabled)
    );
    assert_eq!(
        h.flow.begin(&once(&h), &h.alice).await.err(),
        Some(StepUpError::PrincipalDisabled)
    );
}

#[tokio::test]
async fn stepup_forget_stops_poller() {
    let (h, gate) = h_gated().await;
    let c = once(&h);
    h.flow.begin(&c, &h.alice).await.unwrap();
    // The poller parks in its first wait; `forget` runs, then the wait ends.
    let forget = async {
        h.flow.forget(c.id);
        h.flow.forget(c.id);
        gate.add_permits(1);
    };
    let (res, ()) = tokio::join!(h.flow.await_proof(&c, &h.alice), forget);
    assert_eq!(res.err(), Some(StepUpError::Expired));
}

#[tokio::test]
async fn stepup_forget_during_begin_cancels_it() {
    let h = h().await;
    let c = once(&h);
    // `begin` reserves the challenge, then waits on the IdP; the `forget` lands meanwhile.
    let (started, ()) = tokio::join!(h.flow.begin(&c, &h.alice), async {
        h.flow.forget(c.id);
    });
    assert_eq!(started.err(), Some(StepUpError::Expired));
    assert_eq!(
        h.flow.await_proof(&c, &h.alice).await.err(),
        Some(StepUpError::Expired),
        "nothing is held"
    );
}

#[tokio::test]
async fn stepup_later_begin_wins() {
    let h = h().await;
    let c = once(&h);
    // Both reserve before either hears from the IdP; the later reservation is the one kept.
    let (first, second) = tokio::join!(h.flow.begin(&c, &h.alice), h.flow.begin(&c, &h.alice));
    assert_eq!(first.err(), Some(StepUpError::Expired));
    let start = second.unwrap();
    assert!(h.idp.approve(&start.user_code, "alice"));
    assert!(h.flow.await_proof(&c, &h.alice).await.is_ok());
}

#[tokio::test]
async fn apr_001_await_proof_names_the_begun_challenge() {
    // contract: APR-001
    let h = h().await;
    let c = once(&h);
    h.flow.begin(&c, &h.alice).await.unwrap();
    // Same id, other decision: consistent in itself, but not what `begin` started.
    let deny = super::challenge_for(c.principal_id, Decision::Deny, GrantScope::Once, h.now());
    let other = StepUpChallenge {
        local_credential_epoch: None,
        id: c.id,
        ..deny
    };
    assert_eq!(
        h.flow.await_proof(&other, &h.alice).await.err(),
        Some(StepUpError::BindingMismatch)
    );
}

#[tokio::test]
async fn stepup_only_a_waiting_challenge_is_polled() {
    let h = h().await;
    let mut c = once(&h);
    let start = h.flow.begin(&c, &h.alice).await.unwrap();
    assert!(h.idp.approve(&start.user_code, "alice"));
    c.state = fort_core::approval::ChallengeState::Cancelled;
    assert_eq!(
        h.flow.await_proof(&c, &h.alice).await.err(),
        Some(StepUpError::Expired)
    );
}

#[tokio::test]
async fn stepup_one_poller_per_challenge() {
    let (h, gate) = h_gated().await;
    let c = once(&h);
    let start = h.flow.begin(&c, &h.alice).await.unwrap();
    // The first poller holds the slot while parked in its first wait.
    let second = async {
        let res = h.flow.await_proof(&c, &h.alice).await;
        assert!(h.idp.approve(&start.user_code, "alice"));
        gate.add_permits(10);
        res
    };
    let (first, second) = tokio::join!(h.flow.await_proof(&c, &h.alice), second);
    assert_eq!(second.err(), Some(StepUpError::Internal));
    assert!(first.is_ok(), "{first:?}");
}

#[tokio::test]
async fn stepup_idp_offline_is_unavailable() {
    let h = h().await;
    h.idp.set_offline(true);
    assert_eq!(
        h.flow.begin(&once(&h), &h.alice).await.err(),
        Some(StepUpError::IdpUnavailable)
    );
    // Offline after `begin`: polled every 5 s, retried until the challenge expires, then
    // unavailable.
    h.idp.set_offline(false);
    let mut c = once(&h);
    c.expires_at = h.now().saturating_add(Duration::from_secs(12));
    h.flow.begin(&c, &h.alice).await.unwrap();
    h.idp.set_offline(true);
    assert_eq!(
        h.flow.await_proof(&c, &h.alice).await.err(),
        Some(StepUpError::IdpUnavailable)
    );
}

#[tokio::test]
async fn stepup_device_request_params() {
    let h = h_with(
        json!({"step_up_params": {"max_age": "0", "prompt": "login"}}),
        json!({"acr_values": "urn:mfa", "extra_params": {"login_hint": "a", "prompt": "login"}}),
    )
    .await;
    h.flow.begin(&once(&h), &h.alice).await.unwrap();
    let req = h.idp.last_device_request().unwrap();
    for (k, v) in [
        ("acr_values", "urn:mfa"),
        ("login_hint", "a"),
        ("prompt", "login"),
        ("max_age", "0"),
    ] {
        assert_eq!(req.get(k).map(String::as_str), Some(v), "{k}");
    }
}

#[tokio::test]
async fn stepup_conflicting_params_refused_at_start() {
    let h = h().await;
    let auth = super::auth_config(
        &h.idp.issuer(),
        &json!({"step_up_params": {"prompt": "login"}}),
    );
    let step_up = super::step_up_config(&json!({"extra_params": {"prompt": "consent"}}));
    let err = super::super::OidcDeviceFlow::new(&h.authn, &auth, &step_up).unwrap_err();
    assert!(err.to_string().contains("prompt"), "{err}");
}
