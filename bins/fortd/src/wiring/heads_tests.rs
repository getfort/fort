//! Unit tests of the SEC-007 heads wiring: which heads are compared, and that the test seams
//! are a no-op when unset.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;

use fort_core::ledger::{CheckpointRef, Hash32, Seq, StreamId};
use fort_ledger::startup::HeadsCheck;
use fort_store::repos::{CheckpointHeadRepo, LedgerRepo};
use fort_testkit::repos::FakeStore;

use super::{EVERY, Heads, Seams, compared};

fn head() -> CheckpointRef {
    CheckpointRef {
        stream_id: StreamId::new("system").unwrap(),
        head_seq: Seq::new(3).unwrap(),
        head_hash: Hash32::ZERO,
    }
}

// contract: SEC-007
#[test]
fn sec_007_stale_head_after_recovery_not_compared() {
    // A recovered ledger (its `ledger_recovered` names the saved epoch): nothing is compared and
    // nothing flags, so the first save replaces the stale heads (fort-ledger pins the rule).
    assert_eq!(compared(HeadsCheck::Recovered), (Vec::new(), false));
    // Control: the same heads within the epoch are compared.
    assert_eq!(
        compared(HeadsCheck::Compare(vec![head()])),
        (vec![head()], false)
    );
}

// contract: SEC-007
#[test]
fn sec_007_earlier_epoch_compared_and_flagged() {
    assert_eq!(
        compared(HeadsCheck::EarlierEpoch(vec![head()])),
        (vec![head()], true)
    );
}

#[test]
fn heads_wrap_none_uses_the_store() {
    let store = Arc::new(FakeStore::new());
    let repo: Arc<dyn CheckpointHeadRepo> = store;
    let used = Seams::default().heads(Arc::clone(&repo));
    assert!(std::ptr::addr_eq(Arc::as_ptr(&used), Arc::as_ptr(&repo)));
}

#[test]
fn ledger_wrap_none_writes_straight_through() {
    let store = Arc::new(FakeStore::new());
    let repo: Arc<dyn LedgerRepo> = store;
    let used = Seams::default().ledger(Arc::clone(&repo));
    assert!(std::ptr::addr_eq(Arc::as_ptr(&used), Arc::as_ptr(&repo)));
    assert_eq!(Seams::default().every(), EVERY);
}

// contract: SEC-007
#[tokio::test]
async fn sec_007_saver_resumes_after_the_flag_is_cleared() {
    use fort_core::OrgId;
    use fort_core::TimestampMs;
    use fort_testkit::TestClock;

    let store = Arc::new(FakeStore::new());
    let org = OrgId::default();
    let t0 = TimestampMs::from_millis(1_700_000_000_000);
    store.replace_all(&org, 1, &[head()], t0).await.unwrap();
    store.mark_rollback_suspected(t0).await.unwrap();
    let heads = Heads::new(
        store.clone(),
        store.clone(),
        Arc::new(TestClock::new(t0)),
        3,
        EVERY,
        true,
    );
    // Flagged, it saves nothing: the evidence stays.
    heads.save().await;
    assert_eq!(store.saved(&org).await.unwrap().epoch, Some(1));
    // The operator accepts the ledger (`fort ledger accept-heads`): the flag is cleared in the
    // store, and the running saver takes it up at its next tick, without a restart.
    store.accept_heads(&org, 2, &[head()], t0).await.unwrap();
    assert_eq!(store.rollback_suspected().await.unwrap(), None);
    heads.save().await;
    assert_eq!(
        store.saved(&org).await.unwrap().epoch,
        Some(3),
        "the saver resumed under its own epoch"
    );
}
