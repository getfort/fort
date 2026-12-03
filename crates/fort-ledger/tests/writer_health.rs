//! The writer's health for `GetStats` (FU-SPA-461; design/04 §2.7, §3.2, §4): each state, the
//! decision-queue depth, and when the oldest entry not covered by a checkpoint committed.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_config::ledger::LedgerRetention;
use fort_core::Clock as _;
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{
    DecisionSink, DurableSink, LedgerError, LedgerUnavailable, WriterHealth, WriterHealthSource,
    WriterState,
};
use fort_ledger::retention::{PurgeOutcome, run_once};
use fort_ledger::seal::{self, Head, StreamHeads};
use fort_ledger::writer::LedgerWriter;
use fort_store::repos::LedgerRepo;
use fort_store::types::{AppendBatch, TimestampMs};
use support::{Rig, T0, WAIT, agent, agent_rec, cfg, sys, system};

const MIB: u64 = 1 << 20;
const SEC: Duration = Duration::from_secs(1);
const DAY: Duration = Duration::from_hours(24);

fn health(r: &Rig) -> WriterHealth {
    r.writer.writer_health().unwrap()
}

fn state(r: &Rig) -> WriterState {
    health(r).state
}

fn oldest(r: &Rig) -> Option<TimestampMs> {
    health(r).oldest_uncovered
}

fn at(d: Duration) -> TimestampMs {
    T0.saturating_add(d)
}

/// One more disk check (every 5 s); the wall clock does not move.
async fn next_check() {
    tokio::time::sleep(Duration::from_millis(5_100)).await;
}

/// Lets the writer finish what it is doing without moving the wall clock.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

/// A writer that checkpoints every entry as it commits.
async fn every_entry() -> Rig {
    let mut c = cfg();
    c.checkpoint_every_entries = 1;
    Rig::new(c).await
}

#[tokio::test(start_paused = true)]
async fn health_ok_when_idle() {
    let r = Rig::new(cfg()).await;
    let want = WriterHealth {
        state: WriterState::Ok,
        decision_queue_depth: 0,
        decision_queue_capacity: r.cfg.decision_queue_capacity,
        oldest_uncovered: None,
    };
    assert_eq!(health(&r), want);
    // A minute of nothing to do: the writer's own turns keep it from reading as stalled.
    for _ in 0..12 {
        r.advance(5 * SEC).await;
        assert_eq!(health(&r), want);
    }
}

#[tokio::test(start_paused = true)]
async fn health_degraded_while_commits_fail_then_ok() {
    let r = Rig::new(cfg()).await;
    r.repo.append_fails.store(true, Ordering::SeqCst);
    let t = r.writer.try_record(sys(0)).unwrap();
    // The first attempt failed; the retry waits 100 ms.
    settle().await;
    assert_eq!(state(&r), WriterState::Degraded);
    r.repo.append_fails.store(false, Ordering::SeqCst);
    t.durable(WAIT).await.unwrap();
    assert_eq!(state(&r), WriterState::Ok);
}

#[tokio::test(start_paused = true)]
async fn health_disk_levels() {
    let r = Rig::new(cfg()).await;
    r.repo.store.set_ledger_free_bytes(512 * MIB);
    next_check().await;
    assert_eq!(state(&r), WriterState::DiskLow);
    r.repo.store.set_ledger_free_bytes(100 * MIB);
    next_check().await;
    assert_eq!(state(&r), WriterState::DiskCritical);
    r.repo.store.set_ledger_free_bytes(4096 * MIB);
    next_check().await;
    assert_eq!(state(&r), WriterState::Ok);
    // A level that cannot be read is critical.
    r.repo.free_fails.store(true, Ordering::SeqCst);
    next_check().await;
    assert_eq!(state(&r), WriterState::DiskCritical);
    r.repo.free_fails.store(false, Ordering::SeqCst);
    next_check().await;
    assert_eq!(state(&r), WriterState::Ok);
    // The store said full: critical at once, before the next measurement.
    r.repo.append_full.store(true, Ordering::SeqCst);
    let t = r.writer.try_record(sys(0)).unwrap();
    settle().await;
    assert_eq!(state(&r), WriterState::DiskCritical);
    r.repo.append_full.store(false, Ordering::SeqCst);
    t.durable(WAIT).await.unwrap();
    next_check().await;
    assert_eq!(state(&r), WriterState::Ok);
}

#[tokio::test(start_paused = true)]
async fn health_degraded_when_the_store_blocks() {
    let r = Rig::new(cfg()).await;
    r.repo.pause();
    drop(r.writer.try_record(sys(0)).unwrap());
    r.repo.until_blocked().await;
    assert_eq!(state(&r), WriterState::Ok, "blocked, not yet for long");
    r.advance(16 * SEC).await;
    assert_eq!(state(&r), WriterState::Degraded);
    r.repo.resume();
    r.advance(SEC).await;
    assert_eq!(state(&r), WriterState::Ok);
}

#[tokio::test(start_paused = true)]
async fn health_queue_depth_counts_waiting_and_reserved_slots() {
    let r = Rig::new(cfg()).await;
    r.repo.pause();
    drop(r.writer.try_record(sys(0)).unwrap());
    r.repo.until_blocked().await;
    // The batch in flight has left the queue.
    assert_eq!(health(&r).decision_queue_depth, 0);
    let waiting: Vec<_> = (1..=3)
        .map(|i| r.writer.try_record(sys(i)).unwrap())
        .collect();
    let slot = r.writer.try_reserve().unwrap();
    assert_eq!(health(&r).decision_queue_depth, 4);
    drop(slot);
    assert_eq!(health(&r).decision_queue_depth, 3);
    r.repo.resume();
    for t in waiting {
        t.durable(WAIT).await.unwrap();
    }
    assert_eq!(health(&r).decision_queue_depth, 0);
}

#[tokio::test(start_paused = true)]
async fn health_oldest_uncovered_tracks_the_first_uncovered_entry() {
    let r = Rig::new(cfg()).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    assert_eq!(oldest(&r), Some(T0));
    r.advance(10 * SEC).await;
    r.writer.record_durable(sys(10_000), WAIT).await.unwrap();
    assert_eq!(oldest(&r), Some(T0), "still the first one");
    r.writer.force_checkpoint(&system(), WAIT).await.unwrap();
    assert_eq!(oldest(&r), None);
    r.advance(5 * SEC).await;
    r.writer.record_durable(sys(15_000), WAIT).await.unwrap();
    assert_eq!(oldest(&r), Some(at(15 * SEC)));
}

#[tokio::test(start_paused = true)]
async fn health_oldest_uncovered_is_published_while_its_checkpoint_is_blocked() {
    // The entry commits, then its checkpoint (due by count) keeps failing inside the same turn.
    let r = every_entry().await;
    r.repo.checkpoint_fails.store(true, Ordering::SeqCst);
    r.writer
        .try_record(sys(0))
        .unwrap()
        .durable(WAIT)
        .await
        .unwrap();
    assert_eq!(oldest(&r), Some(T0), "uncovered, never `None`");
    assert!(r.repo.checkpoints(&system()).await.is_empty());
    r.advance(30 * SEC).await;
    assert_eq!(oldest(&r), Some(T0));
    let age = r.clock.now().as_millis() - oldest(&r).unwrap().as_millis();
    assert_eq!(age, 30_000, "the age grows while the checkpoint waits");
    // The single task is still inside the checkpoint: a second record waits behind it.
    let second = r.writer.try_record(sys(30_000)).unwrap();
    let second = tokio::spawn(second.durable(WAIT));
    settle().await;
    assert!(!second.is_finished());
    assert_eq!(oldest(&r), Some(T0));
    r.repo.checkpoint_fails.store(false, Ordering::SeqCst);
    second.await.unwrap().unwrap();
    settle().await;
    assert_eq!(r.repo.checkpoints(&system()).await.len(), 2);
    assert_eq!(oldest(&r), None);
}

#[tokio::test(start_paused = true)]
async fn health_oldest_uncovered_is_published_when_a_purge_entry_checkpoint_fails() {
    // Three checkpointed entries at T0; forty days later the retention run purges up to seq 2.
    let r = every_entry().await;
    for _ in 0..3 {
        r.writer.record_durable(agent_rec(), WAIT).await.unwrap();
    }
    settle().await;
    assert_eq!(oldest(&r), None);
    r.clock.set_wall(at(40 * DAY));
    r.repo.checkpoint_fails.store(true, Ordering::SeqCst);
    let (w, repo, clock) = (r.writer.clone(), Arc::clone(&r.repo), r.clock.clone());
    let retention = LedgerRetention {
        max_age_days: 30,
        run_every_secs: 86_400,
        max_delete_per_run: 1_000_000,
    };
    let run = tokio::spawn(async move { run_once(&w, repo.as_ref(), &clock, &retention).await });
    // The purge entry commits (`purge_prefix`); the checkpoint it makes due keeps failing.
    let mut purge = None;
    for _ in 0..500 {
        let stored = r.repo.entries(&agent()).await;
        purge = stored
            .into_iter()
            .find(|e| matches!(e.core.body, EntryBody::Purge(_)));
        if purge.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let purge = purge.unwrap();
    settle().await;
    assert!(!run.is_finished());
    assert_eq!(oldest(&r), Some(purge.core.ts));
    r.repo.checkpoint_fails.store(false, Ordering::SeqCst);
    let out = run.await.unwrap();
    assert!(matches!(out[..], [PurgeOutcome::Purged(_)]), "{out:?}");
    settle().await;
    assert_eq!(oldest(&r), None);
}

#[tokio::test(start_paused = true)]
async fn health_oldest_uncovered_survives_a_restart() {
    let mut r = Rig::new(cfg()).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    r.writer.force_checkpoint(&system(), WAIT).await.unwrap();
    r.writer.close().await;
    // An unclean stop: two entries committed after the checkpoint, never covered.
    let meta = r.repo.store.meta().await.unwrap();
    let mut heads = StreamHeads::new(meta.ledger_id, meta.epoch);
    let first = r.repo.entries(&system()).await[0].clone();
    let head = Head {
        seq: first.core.seq,
        hash: first.hash,
        ts: first.core.ts,
    };
    heads.set(system(), head);
    let entries = [sys(10_000), sys(20_000)]
        .into_iter()
        .map(|rec| seal::seal(&mut heads, rec).unwrap())
        .collect();
    let batch = AppendBatch {
        entries,
        ..AppendBatch::default()
    };
    r.repo.store.append_batch(&batch).await.unwrap();
    // An hour later; the new writer's time checkpoint cannot commit yet.
    r.clock.set_wall(at(3_600 * SEC));
    r.repo.checkpoint_fails.store(true, Ordering::SeqCst);
    r.restart().await;
    assert_eq!(oldest(&r), Some(at(10 * SEC)), "the stored entry's time");
    settle().await;
    assert_eq!(oldest(&r), Some(at(10 * SEC)));
    r.repo.checkpoint_fails.store(false, Ordering::SeqCst);
    r.advance(6 * SEC).await;
    assert_eq!(oldest(&r), None);
}

#[tokio::test(start_paused = true)]
async fn health_down_while_close_is_still_draining() {
    let r = Rig::new(cfg()).await;
    r.repo.pause();
    let accepted = r.writer.try_record(sys(0)).unwrap();
    r.repo.until_blocked().await;
    let w = r.writer.clone();
    let closing = tokio::spawn(async move { w.close().await });
    settle().await;
    // Still draining: the task has not ended, so only `closed` can say `Down`.
    assert!(!closing.is_finished());
    assert_eq!(state(&r), WriterState::Down);
    assert_eq!(
        r.writer.try_record(sys(1)).unwrap_err(),
        LedgerUnavailable::Stopped
    );
    r.repo.resume();
    closing.await.unwrap();
    accepted.durable(WAIT).await.unwrap();
    assert_eq!(state(&r), WriterState::Down);
}

#[tokio::test(start_paused = true)]
async fn health_oldest_uncovered_is_the_minimum_across_streams() {
    let r = Rig::new(cfg()).await;
    r.writer.record_durable(agent_rec(), WAIT).await.unwrap();
    r.advance(20 * SEC).await;
    r.writer.record_durable(sys(20_000), WAIT).await.unwrap();
    assert_eq!(oldest(&r), Some(T0), "the agent stream's");
    r.writer.force_checkpoint(&agent(), WAIT).await.unwrap();
    assert_eq!(oldest(&r), Some(at(20 * SEC)), "now the system stream's");
    r.writer.force_checkpoint(&system(), WAIT).await.unwrap();
    assert_eq!(oldest(&r), None);
}

#[tokio::test(start_paused = true)]
async fn health_down_after_close_and_when_stopped() {
    let r = Rig::new(cfg()).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    assert_eq!(oldest(&r), Some(T0));
    r.writer.close().await;
    let h = health(&r);
    assert_eq!(h.state, WriterState::Down);
    // The close checkpointed every stream, and nothing runs after it to publish that.
    assert_eq!(h.oldest_uncovered, None);
    let stopped = LedgerWriter::stopped().writer_health().unwrap();
    assert_eq!(stopped.state, WriterState::Down);
    assert_eq!(
        stopped.decision_queue_capacity,
        cfg().decision_queue_capacity
    );
}

/// The writer task panics inside its own commit with the handle open: no `close`, so `closed`
/// stays false, and the heartbeat is fresh. The first panic is restarted once (FU-SPA-504):
/// the caller is refused and the writer comes back `Ok`. Only the second panic is final.
async fn panic_the_task(r: &Rig) {
    r.repo.append_panics_left.store(1, Ordering::SeqCst);
    let t = r.writer.try_record(sys(0)).unwrap();
    let err = t.durable(WAIT).await.unwrap_err();
    assert_eq!(err, LedgerError::Unavailable(LedgerUnavailable::Stopped));
    for _ in 0..100 {
        if state(r) == WriterState::Ok {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(state(r), WriterState::Ok, "restarted after the first panic");
    // The second one is final: `Down` at once, with the heartbeat still fresh.
    r.repo.append_panics.store(true, Ordering::SeqCst);
    let t = r.writer.try_record(sys(1)).unwrap();
    let err = t.durable(WAIT).await.unwrap_err();
    assert_eq!(err, LedgerError::Unavailable(LedgerUnavailable::Stopped));
    tokio::task::yield_now().await;
    assert!(
        r.writer.heartbeat().age() < 15 * SEC,
        "not through the stall"
    );
    assert_eq!(state(r), WriterState::Down);
    assert_eq!(
        r.writer.try_record(sys(2)).unwrap_err(),
        LedgerUnavailable::Stopped
    );
}

#[tokio::test(start_paused = true)]
async fn health_down_at_once_when_the_writer_task_panics_with_the_handle_open() {
    let r = Rig::new(cfg()).await;
    panic_the_task(&r).await;
    // A writer idle past the stall bound is still `Ok` (its turns keep it fresh); then the panic.
    let r = Rig::new(cfg()).await;
    for _ in 0..4 {
        r.advance(4 * SEC).await;
    }
    assert_eq!(state(&r), WriterState::Ok);
    panic_the_task(&r).await;
}
