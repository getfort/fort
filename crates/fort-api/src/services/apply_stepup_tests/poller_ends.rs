//! How the apply poller ends a challenge it cannot complete (AUTH-019): a proof that is not an
//! OIDC proof, and a store that keeps failing until the challenge expires.

use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::{ChallengeState, StepUpFailure};
use fort_core::local_auth::CredentialEpoch;
use fort_core::stepup::StepUpEvidence;
use fort_core::{Clock, TimestampMs};
use fort_proto::v1::ApplyStepUpPurpose::Apply;
use fort_proto::v1::ChallengeState as Shown;
use fort_testkit::clock::TestClock;

use super::{Who, sw_with_clock, widened};
use crate::services::apply_tests::{apply, bundle, grant_all};
use crate::services::approval_tests::fakes::proof;

/// Waits (up to a few seconds) until the device flow no longer holds `id`: its poller ended.
async fn ended(s: &super::Sw, id: fort_core::ChallengeId) {
    for _ in 0..100 {
        if !s.idp.holds(id) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the poller never ended");
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_non_oidc_proof_ends_the_apply_challenge() {
    let s = super::based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let c = s.idp.last();
    let row = s.row(&r.challenge_id).await;
    // The right binding, but not an OIDC proof: `complete` refuses it (`apply_step_up_method`).
    let mut p = proof(&c, row.binding_digest, fort_core::SystemClock.now());
    p.evidence = StepUpEvidence::LocalPassword {
        credential_epoch: CredentialEpoch::new(1).unwrap(),
    };
    s.idp.resolve(c.id, Ok(p));
    let got = s.settled(Who::User(1), &r.challenge_id).await;
    assert_eq!(
        (got.state(), got.failure.as_str()),
        (Shown::Failed, "ineligible")
    );
    ended(&s, c.id).await;
    // It never completed, and nothing can use it.
    let after = s.row(&r.challenge_id).await;
    assert_eq!(
        (after.state, after.evidence.is_some()),
        (ChallengeState::Failed, false)
    );
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_repeated_store_faults_end_the_challenge_as_expired() {
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(1_800_000_000_000)));
    let s = sw_with_clock(Some(clock.clone())).await;
    grant_all(&s.w, 1);
    apply(&s.w, &bundle(&["a"]), "").await.unwrap();
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let c = s.idp.last();
    // The store fails the first two completion attempts: the first is retried a second later, and
    // by then the challenge has expired.
    for _ in 0..2 {
        s.store.fail_next_write(fort_store::StoreError::Busy);
    }
    s.idp.approve(&c);
    // Let the poller try once, then move the clock past the challenge's expiry: the second
    // attempt fails again and the challenge ends as expired instead of retrying for ever.
    tokio::time::sleep(Duration::from_millis(300)).await;
    clock.advance(Duration::from_hours(1));
    ended(&s, c.id).await;
    let row = s.row(&r.challenge_id).await;
    assert_eq!(
        (row.state, row.failure, row.evidence.is_some()),
        (ChallengeState::Failed, Some(StepUpFailure::Expired), false)
    );
}
