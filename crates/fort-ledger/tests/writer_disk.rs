//! Free-disk thresholds: LED-019.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fort_core::ledger::{DecisionSink, DurableSink, IngestError, LedgerError, LedgerUnavailable};
use fort_ledger::writer::IngestJob;
use support::{Rig, WAIT, agent_rec, cfg, sys};

const MIB: u64 = 1 << 20;

/// One more disk check (every 5 s), with decisions flowing.
async fn next_check() {
    tokio::time::sleep(Duration::from_millis(5_100)).await;
}

fn job() -> IngestJob {
    IngestJob {
        records: vec![agent_rec()],
        ocsf_seen: vec![],
        bytes: 10,
    }
}

#[tokio::test(start_paused = true)]
async fn led_019_thresholds() {
    // contract: LED-019 — below the critical level decisions are refused (`arc_fail_ledger_disk`);
    // below the minimum only ingest is; an unreadable level counts as critical.
    let r = Rig::new(cfg()).await;
    let on = Arc::new(AtomicBool::new(true));
    let (w, go) = (r.writer.clone(), Arc::clone(&on));
    let flood = tokio::spawn(async move {
        while go.load(Ordering::SeqCst) {
            drop(w.try_record(sys(0)));
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    r.repo.store.set_ledger_free_bytes(100 * MIB);
    next_check().await;
    let refused = r.writer.try_reserve().unwrap_err();
    assert_eq!(refused, LedgerUnavailable::DiskCritical);
    assert_eq!(refused.reason_code().as_str(), "arc_fail_ledger_disk");
    assert_eq!(
        r.writer.try_record(sys(1)).unwrap_err(),
        LedgerUnavailable::DiskCritical
    );
    let durable = r.writer.record_durable(sys(2), WAIT).await.unwrap_err();
    assert_eq!(
        durable,
        LedgerError::Unavailable(LedgerUnavailable::DiskCritical)
    );
    assert_eq!(
        r.writer.try_ingest(job()).unwrap_err(),
        IngestError::Unavailable
    );

    r.repo.store.set_ledger_free_bytes(512 * MIB);
    next_check().await;
    r.writer
        .try_record(sys(3))
        .unwrap()
        .durable(WAIT)
        .await
        .unwrap();
    assert_eq!(
        r.writer.try_ingest(job()).unwrap_err(),
        IngestError::Unavailable
    );

    r.repo.store.set_ledger_free_bytes(4096 * MIB);
    next_check().await;
    assert_eq!(
        r.writer
            .try_ingest(job())
            .unwrap()
            .committed(WAIT)
            .await
            .unwrap(),
        1
    );

    r.repo.free_fails.store(true, Ordering::SeqCst);
    next_check().await;
    assert_eq!(
        r.writer.try_reserve().unwrap_err(),
        LedgerUnavailable::DiskCritical
    );
    on.store(false, Ordering::SeqCst);
    flood.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn led_019_disk_checked_during_barrier() {
    // contract: LED-019 — free disk is re-measured between the batches of a long checkpoint
    // barrier, so decisions are refused once it falls below the critical level.
    let r = Rig::new(cfg()).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    for i in 0..40 {
        r.outbox.push(support::sys_draft(i + 1));
    }
    *r.repo.append_delay.lock().unwrap() = Duration::from_millis(500);
    let w = r.writer.clone();
    let forced = tokio::spawn(async move { w.force_checkpoint(&support::system(), WAIT).await });
    tokio::time::sleep(Duration::from_secs(1)).await;
    r.repo.store.set_ledger_free_bytes(100 * MIB);
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert!(!forced.is_finished(), "the barrier is still draining");
    assert_eq!(
        r.writer.try_reserve().unwrap_err(),
        LedgerUnavailable::DiskCritical
    );
    assert_eq!(forced.await.unwrap().unwrap().head_seq.get(), 41);
}

#[tokio::test(start_paused = true)]
async fn led_019_disk_checked_while_commits_fail() {
    // contract: LED-019 — free disk is re-measured while a failing commit keeps retrying, so
    // decisions are refused once it falls below the critical level.
    let r = Rig::new(cfg()).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    r.repo.append_fails.store(true, Ordering::SeqCst);
    let stalled = r.writer.try_record(sys(1)).unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    r.repo.store.set_ledger_free_bytes(100 * MIB);
    next_check().await;
    next_check().await;
    assert_eq!(
        r.writer.try_reserve().unwrap_err(),
        LedgerUnavailable::DiskCritical
    );
    r.repo.append_fails.store(false, Ordering::SeqCst);
    assert_eq!(stalled.durable(WAIT).await.unwrap().seq.get(), 2);
}

#[tokio::test(start_paused = true)]
async fn led_019_store_full_refuses_at_once() {
    // contract: LED-019 — a commit that fails with SQLITE_FULL marks the disk critical before
    // the retry delay, so decisions are refused at once.
    let r = Rig::new(cfg()).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    r.repo.append_full.store(true, Ordering::SeqCst);
    let stalled = r.writer.try_record(sys(1)).unwrap();
    // Past the first attempt (after the 2 ms linger), well inside the first 100 ms retry delay.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        r.writer.try_reserve().unwrap_err(),
        LedgerUnavailable::DiskCritical
    );
    r.repo.append_full.store(false, Ordering::SeqCst);
    assert_eq!(stalled.durable(WAIT).await.unwrap().seq.get(), 2);
}
