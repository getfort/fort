//! `saved_heads_check` (SEC-007, SPA-466): which saved checkpoint heads the start-up check
//! compares, by the epoch they were saved under against `ledger.db`'s (the fixture's is 1).

#![allow(clippy::unwrap_used)]

#[path = "support/fixture.rs"]
mod fixture;
mod support;

use fixture::Fx;
use fort_core::Clock;
use fort_core::ledger::payload::{EntryBody, LedgerRecovered, RecoveryReason};
use fort_core::ledger::{Actor, CheckpointRef, DurableSink, LedgerRecord, StreamRef};
use fort_ledger::startup::{HeadsCheck, saved_heads_check};
use fort_store::types::SavedHeads;
use support::{WAIT, system};

async fn heads(fx: &Fx) -> Vec<CheckpointRef> {
    vec![fx.checkpoint(&system()).await]
}

async fn check(fx: &Fx, epoch: Option<u32>) -> HeadsCheck {
    let saved = SavedHeads {
        epoch,
        heads: heads(fx).await,
    };
    saved_heads_check(fx.repo.as_ref(), saved).await.unwrap()
}

/// `ledger_recovered` on `system`, naming `previous_epoch`.
async fn recovered(fx: &Fx, previous_epoch: u32) {
    let body = EntryBody::LedgerRecovered(LedgerRecovered {
        previous_epoch,
        reason: RecoveryReason::Corrupt,
        quarantined_file_sha256: None,
        last_known_heads: Vec::new(),
    });
    let now = fx.clock.now();
    let r = LedgerRecord::new(StreamRef::System, now, Actor::System {}, None, body, None).unwrap();
    fx.writer.record_durable(r, WAIT).await.unwrap();
}

// contract: SEC-007
#[tokio::test(start_paused = true)]
async fn saved_heads_check_same_epoch() {
    let fx = Fx::standard().await;
    let want = HeadsCheck::Compare(heads(&fx).await);
    assert_eq!(check(&fx, Some(1)).await, want);
}

// contract: SEC-007 — rows saved before SPA-466 have no epoch: they count as the current one.
#[tokio::test(start_paused = true)]
async fn saved_heads_check_no_epoch_key() {
    let fx = Fx::standard().await;
    let want = HeadsCheck::Compare(heads(&fx).await);
    assert_eq!(check(&fx, None).await, want);
}

// contract: SEC-007 — `ledger.db`'s epoch is later and records the recovery from the heads'
// epoch: they are a recovery's old heads, compared with nothing.
#[tokio::test(start_paused = true)]
async fn saved_heads_check_recovered() {
    let fx = Fx::standard().await;
    recovered(&fx, 0).await;
    assert_eq!(check(&fx, Some(0)).await, HeadsCheck::Recovered);
}

// contract: SEC-007 — a later epoch with no recovery from the heads' epoch (none, or one from
// another) is not trusted: the heads are compared, so another chain flags.
#[tokio::test(start_paused = true)]
async fn saved_heads_check_recovery_unmatched() {
    let fx = Fx::standard().await;
    let want = HeadsCheck::Compare(heads(&fx).await);
    assert_eq!(check(&fx, Some(0)).await, want);
    recovered(&fx, 7).await;
    let want = HeadsCheck::Compare(heads(&fx).await);
    assert_eq!(check(&fx, Some(0)).await, want);
}

// contract: SEC-007 — heads of a later epoch than `ledger.db`'s: an older copy was put back.
#[tokio::test(start_paused = true)]
async fn saved_heads_check_earlier_epoch() {
    let fx = Fx::standard().await;
    let want = HeadsCheck::EarlierEpoch(heads(&fx).await);
    assert_eq!(check(&fx, Some(2)).await, want);
}

// SPA-466: the writer bumps its checkpoint counter after each committed checkpoint, a forced
// one and the close's own, so fortd saves its heads after export, purge and shutdown too.
#[tokio::test(start_paused = true)]
async fn writer_checkpoints_notify_each_commit() {
    let fx = Fx::standard().await;
    let rx = fx.writer.checkpoints();
    let start = *rx.borrow();
    fx.add(&system(), 1).await;
    fx.checkpoint(&system()).await;
    let forced = *rx.borrow();
    assert!(forced > start, "a forced checkpoint is seen");
    fx.add(&system(), 1).await;
    fx.writer.close().await;
    assert!(*rx.borrow() > forced, "the close's checkpoint is seen");
}
