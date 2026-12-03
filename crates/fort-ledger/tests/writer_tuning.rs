//! `LedgerWriter::start_with` (SPA-464): the outbox poll interval a test may set, and the
//! default `start` keeps.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::LedgerError;
use fort_ledger::writer::WriterTuning;
use support::{Rig, cfg, sys_draft, try_start};

const MS: Duration = Duration::from_millis(1);

/// Lets the writer task run whatever is due at the (paused) current time.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test(start_paused = true)]
async fn start_drains_the_outbox_every_250ms_by_default() {
    assert_eq!(WriterTuning::default().outbox_every, 250 * MS);
    let r = Rig::new(cfg()).await;
    settle().await; // the first poll runs at once, and finds nothing
    for round in 1..=2 {
        r.outbox.push(sys_draft(round));
        tokio::time::advance(249 * MS).await;
        settle().await;
        assert_eq!(r.outbox.len(), 1, "round {round}: not drained at 249 ms");
        tokio::time::advance(MS).await;
        settle().await;
        assert_eq!(r.outbox.len(), 0, "round {round}: drained at 250 ms");
    }
}

#[tokio::test(start_paused = true)]
async fn start_with_refuses_a_zero_interval() {
    let r = Rig::new(cfg()).await;
    let zero = WriterTuning {
        outbox_every: Duration::ZERO,
    };
    let (repo, outbox) = (Arc::clone(&r.repo), Arc::clone(&r.outbox));
    let got = try_start(&repo, &outbox, &r.clock, &r.key, &r.cfg, Some(zero)).await;
    assert!(matches!(got, Err(LedgerError::Invalid(_))));
}

#[tokio::test(start_paused = true)]
async fn start_with_long_interval_drains_only_on_wake() {
    let hour = WriterTuning {
        outbox_every: Duration::from_hours(1),
    };
    let r = Rig::tuned(cfg(), hour).await;
    settle().await;
    r.outbox.push(sys_draft(1));
    tokio::time::advance(Duration::from_mins(10)).await;
    settle().await;
    assert_eq!(r.outbox.len(), 1, "nothing polls within the hour");
    r.writer.wake_outbox();
    settle().await;
    assert_eq!(r.outbox.len(), 0, "a wake drains it");
}
