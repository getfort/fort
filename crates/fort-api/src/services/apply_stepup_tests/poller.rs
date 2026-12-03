//! The apply poller: completion through `ApplyStepUpRepo`, failure, cancel, and that no RPC
//! completes a challenge.

use std::time::Duration;

use fort_core::approval::ChallengeState;
use fort_core::stepup::StepUpError;
use fort_proto::v1::ApplyStepUpPurpose::{Apply, Preapprove};
use fort_proto::v1::ChallengeState as Shown;
use fort_store::repos::{ApplyStepUpRepo, LedgerOutboxRepo};
use tonic::Code;

use super::{Who, based, widened};

// contract: AUTH-019
#[tokio::test]
async fn auth_019_poller_completes_apply_and_preapprove_challenges() {
    let s = based().await;
    let before = s.store.pending(500).await.unwrap().len();
    let a = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    s.idp.approve(&s.idp.last());
    let got = s.settled(Who::User(1), &a.challenge_id).await;
    assert_eq!(got.state(), Shown::Completed);
    let row = s.row(&a.challenge_id).await;
    let ttl = s.approvals.inner.config.step_up.apply.proof_ttl.get();
    assert_eq!(
        row.valid_until,
        row.completed_at.map(|t| t.saturating_add(ttl))
    );
    assert!(row.evidence.is_some());
    // An apply proof writes no ledger row; a pre-approval writes `bundle_preapproved`.
    assert_eq!(s.store.pending(500).await.unwrap().len(), before);
    let p = s.begin(Who::User(1), &widened(), Preapprove).await.unwrap();
    s.idp.approve(&s.idp.last());
    assert_eq!(
        s.settled(Who::User(1), &p.challenge_id).await.state(),
        Shown::Completed
    );
    let row = s.row(&p.challenge_id).await;
    let ttl = s.approvals.inner.config.step_up.apply.preapproval_ttl.get();
    assert_eq!(
        row.valid_until,
        row.completed_at.map(|t| t.saturating_add(ttl))
    );
    let kinds: Vec<_> = s
        .store
        .pending(500)
        .await
        .unwrap()
        .iter()
        .map(|i| i.draft.kind().as_str())
        .collect();
    assert_eq!(kinds.last(), Some(&"bundle_preapproved"));
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_idp_failure_fails_the_challenge() {
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    s.idp.resolve(s.idp.last().id, Err(StepUpError::IdpDenied));
    let got = s.settled(Who::User(1), &r.challenge_id).await;
    assert_eq!(
        (got.state(), got.failure.as_str()),
        (Shown::Failed, "access_denied")
    );
    assert_eq!(s.row(&r.challenge_id).await.state, ChallengeState::Failed);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_a_proof_for_another_binding_ends_the_challenge() {
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let c = s.idp.last();
    let wrong = crate::services::approval_tests::fakes::proof(
        &c,
        fort_core::approval::BindingDigest::from_bytes([9; 32]),
        fort_core::Clock::now(&fort_core::SystemClock),
    );
    s.idp.resolve(c.id, Ok(wrong));
    let got = s.settled(Who::User(1), &r.challenge_id).await;
    assert_eq!(
        (got.state(), got.failure.as_str()),
        (Shown::Failed, "ineligible")
    );
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_cancel_ends_the_poller_and_forgets_the_device_code() {
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let c = s.idp.last();
    assert!(s.idp.holds(c.id));
    let st = s.cancel(Who::User(1), &r.challenge_id).await.unwrap();
    assert_eq!(st.state(), Shown::Cancelled);
    assert!(!s.idp.holds(c.id));
    // A proof arriving afterwards completes nothing.
    s.idp.approve(&c);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        s.row(&r.challenge_id).await.state,
        ChallengeState::Cancelled
    );
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_no_rpc_completes_a_challenge() {
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    // Reading, long-polling and another caller's cancel decide nothing: it stays WAITING.
    let got = s
        .get(
            Who::User(1),
            &r.challenge_id,
            Some(Duration::from_millis(200)),
        )
        .await
        .unwrap();
    assert_eq!(got.state(), Shown::Waiting);
    let st = s.cancel(Who::User(2), &r.challenge_id).await.unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    let st = s
        .get(Who::BreakGlass, &r.challenge_id, None)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    assert_eq!(s.row(&r.challenge_id).await.state, ChallengeState::Waiting);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_a_store_fault_retries_until_the_challenge_completes() {
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    // The first completion attempt hits a store fault; the poller retries and completes.
    s.store.fail_next_write(fort_store::StoreError::Busy);
    s.idp.approve(&s.idp.last());
    let got = s.settled(Who::User(1), &r.challenge_id).await;
    assert_eq!(got.state(), Shown::Completed);
    assert!(s.row(&r.challenge_id).await.evidence.is_some());
}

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
async fn auth_019_a_row_no_longer_waiting_ends_the_poller_without_a_retry() {
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let c = s.idp.last();
    // The row ends behind the poller's back (not through the API, so nothing cancels it).
    let now = fort_core::Clock::now(&fort_core::SystemClock);
    s.store.cancel(c.id, now).await.unwrap();
    s.idp.approve(&c);
    ended(&s, c.id).await;
    assert_eq!(
        s.row(&r.challenge_id).await.state,
        ChallengeState::Cancelled
    );
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_shutdown_ends_the_pollers() {
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let c = s.idp.last();
    assert!(s.idp.holds(c.id));
    s.approvals.inner.parts.shutdown.cancel();
    ended(&s, c.id).await;
    // Nothing completed: the row stays waiting for the next start's abandon.
    assert_eq!(s.row(&r.challenge_id).await.state, ChallengeState::Waiting);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_get_refuses_a_tampered_row() {
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let id = r.challenge_id.parse().unwrap();
    assert!(
        s.store
            .tamper_apply_step_up(id, |row| row.summary_json.push(' '))
    );
    let st = s
        .get(Who::User(1), &r.challenge_id, None)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::Internal);
}
