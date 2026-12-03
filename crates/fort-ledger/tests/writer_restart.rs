//! The writer's single supervised restart (FU-SPA-504; design/04 §4): a panic in the writer task
//! with the handle open restarts it once, from the store; a second failure, a failed rebuild, a
//! panic after a close and the end of every handle are final. During the restart window every
//! caller is refused (LED-005), and the heartbeat stops after the final failure (OPS-012).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::ledger::{
    DecisionSink, DurableSink, IngestError, LedgerError, LedgerUnavailable, WriterHealthSource,
    WriterState,
};
use fort_ledger::writer::IngestJob;
use support::{Rig, WAIT, agent_rec, cfg, sys, sys_draft, system};

const SEC: Duration = Duration::from_secs(1);

fn state(r: &Rig) -> WriterState {
    r.writer.writer_health().unwrap().state
}

fn stopped() -> LedgerError {
    LedgerError::Unavailable(LedgerUnavailable::Stopped)
}

fn job() -> IngestJob {
    IngestJob {
        records: vec![agent_rec()],
        ocsf_seen: vec![],
        bytes: 10,
    }
}

/// Waits (paused time) until the writer reads `want`.
async fn until(r: &Rig, want: WriterState) {
    for _ in 0..2_000 {
        if state(r) == want {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(state(r), want, "the writer never reached the state");
}

/// One record whose commit panics: its caller is refused, as the batch never committed.
async fn panic_once(r: &Rig, ms: i64) {
    r.repo.append_panics_left.store(1, Ordering::SeqCst);
    let t = r.writer.try_record(sys(ms)).unwrap();
    assert_eq!(t.durable(WAIT).await.unwrap_err(), stopped());
}

/// Every door refuses: decisions, durable calls, checkpoints and ingest.
async fn assert_refused(r: &Rig) {
    assert_eq!(
        r.writer.try_record(sys(900)).unwrap_err(),
        LedgerUnavailable::Stopped
    );
    assert_eq!(
        r.writer.record_durable(sys(900), WAIT).await.unwrap_err(),
        stopped()
    );
    assert_eq!(
        r.writer
            .force_checkpoint(&system(), WAIT)
            .await
            .unwrap_err(),
        stopped()
    );
    assert_eq!(
        r.writer.try_ingest(job()).unwrap_err(),
        IngestError::Unavailable
    );
}

#[tokio::test(start_paused = true)]
async fn led_005_first_panic_restarts_and_refuses_in_the_window() {
    // contract: LED-005 — after the first panic every caller is refused while the writer
    // restarts, and the reading is `Degraded`; the restarted writer then commits again.
    let r = Rig::new(cfg()).await;
    r.repo.pause_rebuild();
    panic_once(&r, 0).await;
    r.repo.until_rebuild_blocked().await;
    assert_eq!(state(&r), WriterState::Degraded, "restarting, not down");
    assert_refused(&r).await;
    r.repo.resume_rebuild();
    until(&r, WriterState::Ok).await;
    let e = r.writer.record_durable(sys(1), WAIT).await.unwrap();
    assert_eq!(e.seq.get(), 1, "the panicked batch never committed");
    assert_eq!(r.repo.entries(&system()).await.len(), 1);
    assert_eq!(r.repo.heads_reads.load(Ordering::SeqCst), 2, "one restart");
}

#[tokio::test(start_paused = true)]
async fn led_010_restart_continues_from_the_stored_head() {
    // contract: LED-010 — the restarted writer rebuilds its heads from the store: the next
    // entry is the stored head's seq + 1 and chains from its hash.
    let r = Rig::new(cfg()).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    let head = r.writer.record_durable(sys(1), WAIT).await.unwrap();
    panic_once(&r, 2).await;
    until(&r, WriterState::Ok).await;
    let next = r.writer.record_durable(sys(3), WAIT).await.unwrap();
    assert_eq!(next.seq.get(), head.seq.get() + 1);
    let stored = r.repo.entries(&system()).await;
    assert_eq!(stored.len(), 3);
    assert_eq!(stored[2].core.prev_hash, head.hash, "chains from the head");
}

#[tokio::test(start_paused = true)]
async fn led_005_panic_after_commit_neither_duplicates_nor_revives() {
    // contract: LED-005 — a panic after the batch committed: the entry is stored once, its
    // caller got an error, and the restarted writer's head is the stored one (no stale head).
    let r = Rig::new(cfg()).await;
    r.repo
        .append_commits_then_panics
        .store(true, Ordering::SeqCst);
    let t = r.writer.try_record(sys(0)).unwrap();
    assert_eq!(t.durable(WAIT).await.unwrap_err(), stopped());
    until(&r, WriterState::Ok).await;
    let next = r.writer.record_durable(sys(1), WAIT).await.unwrap();
    assert_eq!(next.seq.get(), 2, "continues after the committed entry");
    let stored = r.repo.entries(&system()).await;
    assert_eq!(stored.len(), 2, "stored once, not twice");
    assert_eq!(stored[1].core.prev_hash, stored[0].hash);
}

#[tokio::test(start_paused = true)]
async fn led_005_second_panic_is_final() {
    // contract: LED-005 — one restart per process: a second panic is final. Every call is
    // `Stopped`, every ingest `Unavailable`, the reading `Down`, and `close` returns.
    let r = Rig::new(cfg()).await;
    panic_once(&r, 0).await;
    until(&r, WriterState::Ok).await;
    panic_once(&r, 1).await;
    until(&r, WriterState::Down).await;
    assert_refused(&r).await;
    tokio::time::timeout(WAIT, r.writer.close()).await.unwrap();
    assert_eq!(
        r.repo.heads_reads.load(Ordering::SeqCst),
        2,
        "no third start"
    );
}

#[tokio::test(start_paused = true)]
async fn led_005_failed_rebuild_is_final() {
    // contract: LED-005 — a rebuild that cannot read the store is final, not retried.
    let r = Rig::new(cfg()).await;
    r.repo.rebuild_errors.store(true, Ordering::SeqCst);
    panic_once(&r, 0).await;
    until(&r, WriterState::Down).await;
    assert_refused(&r).await;
    tokio::time::timeout(WAIT, r.writer.close()).await.unwrap();
    assert_eq!(r.repo.heads_reads.load(Ordering::SeqCst), 2, "tried once");
}

#[tokio::test(start_paused = true)]
async fn led_005_panic_in_the_rebuild_fails_closed() {
    // contract: LED-005 — a panic inside the rebuild unwinds the supervisor itself: nothing
    // is left running, every caller is refused, and `close` still returns.
    let r = Rig::new(cfg()).await;
    r.repo.rebuild_panics.store(true, Ordering::SeqCst);
    panic_once(&r, 0).await;
    until(&r, WriterState::Down).await;
    assert_refused(&r).await;
    tokio::time::timeout(WAIT, r.writer.close()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn ops_012_heartbeat_stops_after_the_final_failure() {
    // contract: OPS-012 — the watchdog trips on the final failure: the heartbeat ages without
    // limit, while before it (and after a restart) it stays fresh.
    let r = Rig::new(cfg()).await;
    r.advance(4 * SEC).await;
    assert!(r.writer.heartbeat().age() < 5 * SEC, "fresh while running");
    panic_once(&r, 0).await;
    until(&r, WriterState::Ok).await;
    r.advance(4 * SEC).await;
    assert!(
        r.writer.heartbeat().age() < 5 * SEC,
        "fresh after a restart"
    );
    panic_once(&r, 1).await;
    until(&r, WriterState::Down).await;
    r.advance(30 * SEC).await;
    assert!(
        r.writer.heartbeat().age() >= 30 * SEC,
        "nothing ticks after the final failure"
    );
}

#[tokio::test(start_paused = true)]
async fn led_017_outbox_drains_once_across_a_restart() {
    // contract: LED-017 — rows committed just before a panic are skipped by their source_ref
    // after the restart (no duplicate), and the outbox empties.
    let r = Rig::new(cfg()).await;
    r.outbox.push(sys_draft(1));
    r.outbox.push(sys_draft(2));
    r.repo
        .append_commits_then_panics
        .store(true, Ordering::SeqCst);
    r.writer.wake_outbox();
    until(&r, WriterState::Ok).await;
    for _ in 0..500 {
        r.writer.wake_outbox();
        if r.outbox.len() == 0 && r.repo.heads_reads.load(Ordering::SeqCst) == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(r.outbox.len(), 0, "drained after the restart");
    assert_eq!(r.repo.heads_reads.load(Ordering::SeqCst), 2, "one restart");
    assert_eq!(r.repo.entries(&system()).await.len(), 2, "each row once");
}

#[tokio::test(start_paused = true)]
async fn led_005_a_slot_reserved_before_the_panic_is_honoured() {
    // contract: LED-005 — the queues survive the restart: a slot reserved before the panic is
    // still good afterwards, and its record commits on the new task.
    let r = Rig::new(cfg()).await;
    let slot = r.writer.try_reserve().unwrap();
    panic_once(&r, 0).await;
    until(&r, WriterState::Ok).await;
    let e = slot.record(sys(5)).durable(WAIT).await.unwrap();
    assert_eq!(e.seq.get(), 1);
}

#[tokio::test(start_paused = true)]
async fn led_005_close_after_a_restart_flushes_everything() {
    // contract: LED-005 — after a restart a close still commits what was accepted and
    // checkpoints the streams, then the reading is `Down`.
    let r = Rig::new(cfg()).await;
    panic_once(&r, 0).await;
    until(&r, WriterState::Ok).await;
    let t = r.writer.try_record(sys(1)).unwrap();
    tokio::time::timeout(WAIT, r.writer.close()).await.unwrap();
    assert_eq!(t.durable(WAIT).await.unwrap().seq.get(), 1);
    assert_eq!(state(&r), WriterState::Down);
    assert!(!r.repo.checkpoints(&system()).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn led_005_panic_during_close_is_final_and_close_returns() {
    // contract: LED-005 — a panic after the close signal fired is final (no restart), and
    // `close` returns instead of waiting on a signal that already fired.
    let r = Rig::new(cfg()).await;
    r.repo.pause();
    let t = r.writer.try_record(sys(0)).unwrap();
    r.repo.until_blocked().await;
    r.repo.append_panics_left.store(1, Ordering::SeqCst);
    let w = r.writer.clone();
    let closing = tokio::spawn(async move { w.close().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    r.repo.resume();
    tokio::time::timeout(WAIT, closing).await.unwrap().unwrap();
    assert_eq!(t.durable(WAIT).await.unwrap_err(), stopped());
    assert_eq!(state(&r), WriterState::Down);
    assert_eq!(r.repo.heads_reads.load(Ordering::SeqCst), 1, "no restart");
}

#[tokio::test(start_paused = true)]
async fn led_005_dropped_handles_end_without_a_restart() {
    // contract: LED-005 — when every handle is dropped the writer ends by itself and nothing
    // restarts: the supervisor does not keep the writer alive.
    let r = Rig::new(cfg()).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    let Rig { repo, writer, .. } = r;
    drop(writer);
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(repo.heads_reads.load(Ordering::SeqCst), 1, "no restart");
    // The final checkpoint of a clean end is stored.
    assert!(!repo.checkpoints(&system()).await.is_empty());
}

#[tokio::test(start_paused = true)]
async fn led_005_panic_with_every_handle_dropped_is_final() {
    // contract: LED-005 — the last handle is dropped with a commit in flight and a record
    // queued behind it: the commit panics, which is final (no restart, however the writer was
    // winding down) and leaves no task behind.
    let r = Rig::new(cfg()).await;
    r.repo.pause();
    drop(r.writer.try_record(sys(0)).unwrap());
    r.repo.until_blocked().await;
    drop(r.writer.try_record(sys(1)).unwrap());
    r.repo.append_panics_left.store(1, Ordering::SeqCst);
    let Rig { repo, writer, .. } = r;
    drop(writer);
    repo.resume();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(repo.heads_reads.load(Ordering::SeqCst), 1, "no restart");
}

#[tokio::test(start_paused = true)]
async fn led_005_close_during_the_restart_window_is_final() {
    // contract: LED-005 — `close` called while the rebuild is held open: once the rebuild is
    // released the new task flushes and ends; `close` returns and nothing restarts again.
    let r = Rig::new(cfg()).await;
    r.repo.pause_rebuild();
    panic_once(&r, 0).await;
    r.repo.until_rebuild_blocked().await;
    let w = r.writer.clone();
    let closing = tokio::spawn(async move { w.close().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    r.repo.resume_rebuild();
    tokio::time::timeout(WAIT, closing).await.unwrap().unwrap();
    assert_eq!(state(&r), WriterState::Down);
    assert_eq!(r.repo.heads_reads.load(Ordering::SeqCst), 2, "one restart");
}

#[tokio::test(start_paused = true)]
async fn led_005_restart_resets_the_failing_health_reading() {
    // contract: LED-005 — a writer that was failing its commits before the panic does not
    // report the old failure after the restart.
    let r = Rig::new(cfg()).await;
    r.repo.append_fails.store(true, Ordering::SeqCst);
    drop(r.writer.try_record(sys(0)).unwrap());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(state(&r), WriterState::Degraded, "failing before the panic");
    r.repo.append_fails.store(false, Ordering::SeqCst);
    r.repo.append_panics_left.store(1, Ordering::SeqCst);
    until(&r, WriterState::Ok).await;
    assert_eq!(r.repo.heads_reads.load(Ordering::SeqCst), 2, "restarted");
    r.writer.record_durable(sys(1), WAIT).await.unwrap();
}
