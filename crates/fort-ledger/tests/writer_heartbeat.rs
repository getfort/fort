//! The ledger writer's heartbeat (OPS-012, M08i3): an idle or degraded writer is fresh, one
//! blocked inside a store write is not, and a long checkpoint drain that keeps committing is.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::ledger::{DecisionSink, DurableSink};
use support::{Rig, WAIT, cfg, sys, sys_draft, system};

/// The watchdog's limit for the ledger writer.
const LIMIT: Duration = Duration::from_secs(15);

const SEC: Duration = Duration::from_secs(1);

#[tokio::test(start_paused = true)]
async fn heartbeat_ledger_writer_idle_is_fresh() {
    let r = Rig::new(cfg()).await;
    let beat = r.writer.heartbeat();
    // A minute of nothing to do: the writer's own turns keep it fresh.
    for _ in 0..12 {
        r.advance(5 * SEC).await;
        assert!(beat.age() <= LIMIT, "{:?}", beat.age());
    }
}

#[tokio::test(start_paused = true)]
async fn heartbeat_ledger_writer_blocked_store_goes_stale() {
    let r = Rig::new(cfg()).await;
    let beat = r.writer.heartbeat();
    r.repo.pause();
    drop(r.writer.try_record(sys(0)).unwrap());
    r.repo.until_blocked().await;
    // The store write never returns: the beat's age grows without bound.
    r.advance(LIMIT + SEC).await;
    assert!(beat.age() > LIMIT, "{:?}", beat.age());
    // More callers arriving does not refresh it.
    drop(r.writer.try_record(sys(1)));
    r.advance(5 * SEC).await;
    assert!(beat.age() > LIMIT);
    // The store answers again: the writer is fresh at once.
    r.repo.resume();
    r.advance(SEC).await;
    assert!(beat.age() <= LIMIT, "{:?}", beat.age());
}

#[tokio::test(start_paused = true)]
async fn heartbeat_ledger_writer_failing_store_still_ticks() {
    // A store that keeps answering with an error leaves the writer degraded (callers are
    // refused, LED-005), but alive: its retry loop keeps turning.
    let r = Rig::new(cfg()).await;
    let beat = r.writer.heartbeat();
    r.repo.append_fails.store(true, Ordering::SeqCst);
    drop(r.writer.try_record(sys(0)).unwrap());
    for _ in 0..8 {
        r.advance(5 * SEC).await;
        assert!(beat.age() <= LIMIT, "{:?}", beat.age());
    }
}

#[tokio::test(start_paused = true)]
async fn heartbeat_ledger_writer_barrier_drain() {
    // A checkpoint barrier drains many outbox rows, one commit per round, without returning to
    // the writer's loop: 30 rounds of 2 s is a minute, four windows, and the beat stays fresh.
    let r = Rig::new(cfg()).await;
    let beat = r.writer.heartbeat();
    *r.repo.append_delay.lock().unwrap() = 2 * SEC;
    for i in 0..30 {
        r.outbox.push(sys_draft(i));
    }
    let w = r.writer.clone();
    let forced = tokio::spawn(async move { w.force_checkpoint(&system(), 10 * WAIT).await });
    for _ in 0..20 {
        r.advance(3 * SEC).await;
        assert!(beat.age() <= LIMIT, "{:?}", beat.age());
        if forced.is_finished() {
            break;
        }
    }
    forced.await.unwrap().unwrap();
}
