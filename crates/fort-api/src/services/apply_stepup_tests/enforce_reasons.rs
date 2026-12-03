//! A proof that does not fit is `STEP_UP_INVALID` with a named reason (API-013): unknown, not
//! complete, expired, consumed, the wrong purpose, bound to something else, tampered; and a diff
//! too large to confirm is `STEP_UP_REQUIRED/summary_too_large` for every caller kind.

use std::time::Duration;

use fort_core::identity::CallerPrincipal;
use fort_core::stepup::ApplyPurpose;
use fort_proto::v1::ApplyStepUpPurpose::{Apply, Preapprove};
use fort_proto::v1::ErrorCode;
use tonic::Code;

use super::enforce::{apply_naming, proved, refused};
use super::{Who, based, widened};
use crate::authz::test_support::caller;
use crate::services::apply_proof_tests::{binding, complete_for};
use crate::services::apply_tests::{bundle, grant_all, key};
use crate::services::test_world::{projects, with_agent};

fn invalid(reason: &str) -> (Code, ErrorCode, String) {
    (
        Code::PermissionDenied,
        ErrorCode::StepUpInvalid,
        reason.to_owned(),
    )
}

// contract: API-013
#[tokio::test]
async fn api_013_unknown_waiting_failed_cancelled_or_expired_challenge_is_invalid() {
    let s = based().await;
    let name = async |id: &str| {
        let st = apply_naming(&s, Who::User(1), &widened(), id, &key())
            .await
            .unwrap_err();
        refused(&st)
    };
    // Unknown, and an id that is not one.
    assert_eq!(
        name("01JB8Z5Q3W4X6Y7Z8A9BCDEFZZ").await,
        invalid("unknown_challenge")
    );
    assert_eq!(name("nope").await, invalid("unknown_challenge"));
    // Waiting: begun, never signed in.
    let waiting = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    assert_eq!(
        name(&waiting.challenge_id).await,
        invalid("challenge_not_complete")
    );
    // Cancelled.
    s.cancel(Who::User(1), &waiting.challenge_id).await.unwrap();
    assert_eq!(
        name(&waiting.challenge_id).await,
        invalid("challenge_not_complete")
    );
    // Failed: the IdP denied it.
    let failed = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    s.idp.resolve(
        s.idp.last().id,
        Err(fort_core::stepup::StepUpError::IdpDenied),
    );
    s.settled(Who::User(1), &failed.challenge_id).await;
    assert_eq!(
        name(&failed.challenge_id).await,
        invalid("challenge_not_complete")
    );
    // Expired: a completed proof that lived a millisecond.
    let services = s.w.deps.services_handle().unwrap().0;
    let r = crate::services::apply_tests::req(&widened(), &s.active().await, "");
    let (snapshot, k) = binding(&services, &r).await.unwrap();
    let CallerPrincipal::Principal { id, .. } = caller(1).principal else {
        unreachable!()
    };
    let old = complete_for(
        &services,
        id,
        ApplyPurpose::Apply,
        &snapshot,
        &k,
        Duration::from_millis(1),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(name(&old.to_string()).await, invalid("challenge_expired"));
}

// contract: API-013
#[tokio::test]
async fn api_013_consumed_proof_is_invalid() {
    let s = based().await;
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    apply_naming(&s, Who::User(1), &widened(), &p, &key())
        .await
        .unwrap();
    // Back to the base (an agent removed widens nothing), then the same widening again.
    apply_naming(&s, Who::User(1), &bundle(&["a"]), "", &key())
        .await
        .unwrap();
    let st = apply_naming(&s, Who::User(1), &widened(), &p, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid("challenge_consumed"));
}

// contract: API-013
#[tokio::test]
async fn api_013_wrong_purpose_for_the_caller_kind_is_invalid() {
    let s = based().await;
    grant_all(&s.w, 5);
    // A pre-approval from a human, an apply proof from a service account.
    let pre = proved(&s, Who::User(1), &widened(), Preapprove).await;
    let st = apply_naming(&s, Who::User(1), &widened(), &pre, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid("wrong_purpose"));
    let own = proved(&s, Who::User(1), &widened(), Apply).await;
    let st = apply_naming(&s, Who::User(5), &widened(), &own, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid("wrong_purpose"));
}

// contract: API-013
#[tokio::test]
async fn api_013_proof_for_another_bundle_base_digest_or_principal_is_invalid() {
    let s = based().await;
    grant_all(&s.w, 2);
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    // Another bundle.
    let other = with_agent(widened(), "sre", "c", "");
    let st = apply_naming(&s, Who::User(1), &other, &p, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid("binding_mismatch"));
    // Another principal: a human's proof is theirs alone.
    let st = apply_naming(&s, Who::User(2), &widened(), &p, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid("binding_mismatch"));
    // Another base: the active bundle moved (a description) after the proof was made.
    let moved = with_agent(projects(&["sre"]), "sre", "a", "description: moved\n");
    apply_naming(&s, Who::User(1), &moved, "", &key())
        .await
        .unwrap();
    let st = apply_naming(&s, Who::User(1), &widened(), &p, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid("binding_mismatch"));
}

// contract: API-013
#[tokio::test]
async fn api_013_tampered_row_is_binding_mismatch() {
    let s = based().await;
    let p = proved(&s, Who::User(1), &widened(), Apply).await;
    let id: fort_core::ChallengeId = p.parse().unwrap();
    assert!(
        s.store
            .tamper_apply_step_up(id, |r| r.summary_json.push(' '))
    );
    let st = apply_naming(&s, Who::User(1), &widened(), &p, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid("binding_mismatch"));
}

// contract: API-013
#[tokio::test]
async fn api_013_reasons_are_checked_in_a_fixed_order() {
    let s = based().await;
    grant_all(&s.w, 5);
    // Wrong purpose before binding: a pre-approval, for another bundle, named by a human.
    let pre = proved(&s, Who::User(1), &widened(), Preapprove).await;
    let other = with_agent(widened(), "sre", "c", "");
    let st = apply_naming(&s, Who::User(1), &other, &pre, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid("wrong_purpose"));
    // Binding before completion: a waiting challenge, named for another bundle.
    let waiting = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let st = apply_naming(&s, Who::User(1), &other, &waiting.challenge_id, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid("binding_mismatch"));
    // Binding before consumption: a proof already spent, named for another bundle.
    let used = proved(&s, Who::User(1), &widened(), Apply).await;
    apply_naming(&s, Who::User(1), &widened(), &used, &key())
        .await
        .unwrap();
    let st = apply_naming(&s, Who::User(1), &other, &used, &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), invalid("binding_mismatch"));
    // Unknown before everything.
    let st = apply_naming(
        &s,
        Who::User(5),
        &other,
        "01JB8Z5Q3W4X6Y7Z8A9BCDEFZZ",
        &key(),
    )
    .await
    .unwrap_err();
    assert_eq!(refused(&st), invalid("unknown_challenge"));
}

// contract: API-013
#[tokio::test]
async fn api_013_oversized_snapshot_is_step_up_required() {
    // 1,012 new agents: more widenings than a 64 KiB snapshot holds, which no proof can cover.
    let names: Vec<String> = (0..11).map(|i| format!("big{i:02}")).collect();
    let all: Vec<&str> = names.iter().map(String::as_str).collect();
    let mut files = projects(&all);
    for p in &names {
        for i in 0..92 {
            files = with_agent(files, p, &format!("a{i:03}"), "");
        }
    }
    let s = based().await;
    for n in [5u8, 6] {
        grant_all(&s.w, n);
    }
    let before = s.active().await;
    for who in [Who::User(1), Who::User(5), Who::User(6)] {
        let st = apply_naming(&s, who, &files, "", &key()).await.unwrap_err();
        assert_eq!(
            refused(&st),
            (
                Code::FailedPrecondition,
                ErrorCode::StepUpRequired,
                "summary_too_large".to_owned()
            ),
            "{who:?}"
        );
        assert!(st.message().contains("split it into smaller applies"));
    }
    assert_eq!(s.active().await, before, "nothing was applied");
}
