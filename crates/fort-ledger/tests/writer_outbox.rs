//! The outbox drain: LED-017 idempotence.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::ledger::{DecisionSink, DurableSink, SourceRef};
use fort_store::repos::LedgerRepo;
use support::{Rig, WAIT, cfg, core, draft_of, sys, sys_draft, sys_ref, system};

/// Waits until the outbox holds `n` rows.
async fn until_outbox(r: &Rig, n: usize) {
    r.writer.wake_outbox();
    while r.outbox.len() != n {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(start_paused = true)]
async fn led_017_outbox_idempotent() {
    // contract: LED-017 — a crash between the ledger commit and the outbox delete, then a
    // re-drain, adds no duplicate; rows of one stream land in id order.
    let mut r = Rig::new(cfg()).await;
    r.outbox.fail_delete.store(u32::MAX, Ordering::SeqCst);
    r.outbox.push(sys_draft(1));
    r.outbox.push(sys_draft(2));
    r.writer.wake_outbox();
    while r.repo.entries(&system()).await.len() < 2 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Committed, but every delete failed: the rows are still there across a restart.
    r.restart().await;
    assert_eq!(r.outbox.len(), 2);
    r.outbox.fail_delete.store(0, Ordering::SeqCst);
    until_outbox(&r, 0).await;
    let stored = r.repo.entries(&system()).await;
    assert_eq!(stored.len(), 2, "a re-drain adds nothing");
    assert!(
        stored[0].core.ts < stored[1].core.ts,
        "rows land in id order"
    );
    // The next record continues the chain.
    assert_eq!(
        r.writer
            .record_durable(sys(3), WAIT)
            .await
            .unwrap()
            .seq
            .get(),
        3
    );
}

#[tokio::test(start_paused = true)]
async fn led_017_replay_beside_a_decision() {
    // contract: LED-017 — a replayed row and a same-stream decision in flight together: no
    // stall, no duplicate, the decision lands at head + 1.
    let mut r = Rig::new(cfg()).await;
    r.outbox.fail_delete.store(u32::MAX, Ordering::SeqCst);
    r.outbox.push(sys_draft(1));
    r.writer.wake_outbox();
    while r.repo.entries(&system()).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Restarted with the row still in the outbox: the new writer replays it (the store skips
    // it), while a decision on the same stream commits and a checkpoint barrier re-reads it.
    r.restart().await;
    let t = r.writer.try_record(sys(2)).unwrap();
    assert_eq!(t.durable(WAIT).await.unwrap().seq.get(), 2);
    r.outbox.fail_delete.store(0, Ordering::SeqCst);
    let cp = r.writer.force_checkpoint(&system(), WAIT).await.unwrap();
    assert_eq!(cp.head_seq.get(), 2);
    until_outbox(&r, 0).await;
    assert_eq!(r.repo.entries(&system()).await.len(), 2);
}

#[tokio::test(start_paused = true)]
async fn led_017_direct_source_ref_stripped() {
    // contract: LED-017 — only the outbox drain uses source refs: a direct record that names an
    // already-stored key is appended, and its caller gets the entry actually stored.
    let r = Rig::new(cfg()).await;
    let id = r.outbox.push(sys_draft(1));
    until_outbox(&r, 0).await;
    let key = SourceRef::new(format!("outbox:{id}")).unwrap();
    let durable = r
        .writer
        .record_durable(sys_ref(2, Some(key.clone())), WAIT)
        .await
        .unwrap();
    let ticket = r.writer.try_record(sys_ref(3, Some(key))).unwrap();
    let queued = ticket.durable(WAIT).await.unwrap();
    let stored = r.repo.entries(&system()).await;
    assert_eq!((durable.seq.get(), queued.seq.get()), (2, 3));
    assert_eq!(stored.len(), 3);
    assert_eq!(stored[1].hash, durable.hash);
    assert_eq!(stored[2].hash, queued.hash);
}

#[tokio::test(start_paused = true)]
async fn led_017_outbox_respects_batch_limits() {
    // contract: LED-017 — the drain keeps the configured batch limits: with one entry per
    // batch, rows of two streams commit in two batches.
    let mut c = cfg();
    c.batch_max_entries = 1;
    let r = Rig::new(c).await;
    r.outbox.push(sys_draft(1));
    r.outbox.push(draft_of(&core("e3")));
    until_outbox(&r, 0).await;
    let sizes: Vec<usize> = r.repo.batches().iter().map(|b| b.entries.len()).collect();
    assert_eq!(sizes, vec![1, 1]);
}

#[tokio::test(start_paused = true)]
async fn led_017_key_replay_idempotent() {
    // contract: LED-017 — replaying a stored `key_introduced` row neither duplicates the entry
    // nor its `ledger_keys` row, and the writer does not stall on it.
    let mut r = Rig::new(cfg()).await;
    r.outbox.fail_delete.store(u32::MAX, Ordering::SeqCst);
    r.outbox.push(support::key_draft(&r.key, 0));
    r.writer.wake_outbox();
    while r.repo.entries(&system()).await.is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    r.restart().await;
    r.outbox.fail_delete.store(0, Ordering::SeqCst);
    until_outbox(&r, 0).await;
    assert_eq!(r.repo.entries(&system()).await.len(), 1);
    let keys = r.repo.store.snapshot().await.unwrap().keys().await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(
        r.writer
            .record_durable(sys(5), WAIT)
            .await
            .unwrap()
            .seq
            .get(),
        2
    );
}

#[tokio::test(start_paused = true)]
async fn led_017_close_drains_whole_outbox() {
    // contract: LED-017 — close drains every row, however many rounds that takes.
    let r = Rig::new(cfg()).await;
    for i in 0..1100 {
        r.outbox.push(sys_draft(i));
    }
    r.writer.close().await;
    assert_eq!(r.outbox.len(), 0);
    assert_eq!(r.repo.entries(&system()).await.len(), 1100);
}

#[tokio::test(start_paused = true)]
async fn led_017_close_retries_failed_outbox_reads() {
    // contract: LED-017 — a failed outbox read at close is retried, not taken as drained.
    let r = Rig::new(cfg()).await;
    for i in 0..10 {
        r.outbox.push(sys_draft(i));
    }
    r.outbox.fail_pending.store(5, Ordering::SeqCst);
    r.writer.close().await;
    assert_eq!(r.outbox.fail_pending.load(Ordering::SeqCst), 0);
    assert_eq!(r.outbox.len(), 0);
    assert_eq!(r.repo.entries(&system()).await.len(), 10);
}

#[tokio::test(start_paused = true)]
async fn led_017_close_drains_past_undeleted_rows() {
    // contract: LED-017 — a full page of rows appended but not yet deleted does not end the
    // drain at close: the rows behind it are appended too.
    let r = Rig::new(cfg()).await;
    for i in 0..300 {
        r.outbox.push(sys_draft(i));
    }
    // More failed deletes than the 256 rows of the first page take.
    r.outbox.fail_delete.store(400, Ordering::SeqCst);
    r.writer.close().await;
    assert_eq!(r.repo.entries(&system()).await.len(), 300);
}
