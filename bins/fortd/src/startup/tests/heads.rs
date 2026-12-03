//! SEC-007 across start-up and shutdown (SPA-466): the heads saved in `state.db`, the durable
//! rollback flag, and the seal of `ledger_rollback_suspected`.

use std::sync::Arc;
use std::time::Duration;

use fort_core::OrgId;
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{CheckpointRef, DurableSink, Hash32, Seq, StreamId};
use fort_store::repos::CheckpointHeadRepo;
use fort_store::sqlite::{Db, SqliteDb, SqliteLedger, SqliteOptions};
use fort_store::types::{SavedHeads, TimestampMs};

use super::seed::Seeded;
use super::support::{Install, stop};
use super::wrap::{Call, Fault, Knobs};
use crate::startup::{Running, StartOptions};

const TICK: Option<Duration> = Some(Duration::from_millis(100));

/// `ledger.db`'s checkpoint heads and epoch, read while fortd is stopped.
async fn ledger_heads(install: &Install) -> (Vec<CheckpointRef>, u32) {
    use fort_store::repos::LedgerRepo;
    let path = install.path("data/ledger.db");
    let db = SqliteDb::open_read_only(Db::Ledger, &path, &SqliteOptions::default()).await;
    let db = Arc::new(db.unwrap());
    let repo = SqliteLedger::new(db.clone()).unwrap();
    let heads = fort_ledger::startup::checkpoint_heads(&repo).await.unwrap();
    let epoch = repo.meta().await.unwrap().epoch;
    db.close().await;
    (heads, epoch)
}

/// `state.db`'s saved heads and rollback flag, read while fortd is stopped.
async fn state(install: &Install) -> (SavedHeads, Option<TimestampMs>) {
    let s = Seeded::open(&install.path("data")).await;
    let saved = s.store.saved(&OrgId::default()).await.unwrap();
    let flag = s.store.rollback_suspected().await.unwrap();
    s.close().await;
    (saved, flag)
}

/// Writes `heads` at `epoch` into `state.db` while fortd is stopped.
async fn put(install: &Install, epoch: u32, heads: &[CheckpointRef]) {
    let s = Seeded::open(&install.path("data")).await;
    let (org, at) = (OrgId::default(), super::support::now());
    s.store.replace_all(&org, epoch, heads, at).await.unwrap();
    s.close().await;
}

/// Each head moved 5 entries past `ledger.db`'s, so `ledger.db` is behind (a rollback).
fn ahead(heads: &[CheckpointRef]) -> Vec<CheckpointRef> {
    let moved = |h: &CheckpointRef| CheckpointRef {
        head_seq: Seq::new(h.head_seq.get() + 5).unwrap(),
        head_hash: Hash32::ZERO,
        ..h.clone()
    };
    heads.iter().map(moved).collect()
}

/// The `ledger_rollback_suspected` entries in `system`.
async fn rollback_entries(install: &Install) -> usize {
    let entries = install.system().await;
    let is = |b: &&EntryBody| matches!(b, EntryBody::LedgerRollbackSuspected(_));
    entries.iter().filter(is).count()
}

fn with(install: &Install, knobs: &Arc<Knobs>) -> StartOptions {
    StartOptions {
        seams: knobs.seams(TICK),
        ..install.options()
    }
}

async fn start(install: &Install, opts: StartOptions) -> Running {
    let running = crate::startup::start(install.config(), opts).await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    running
}

/// Ticks, a forced checkpoint of `system`, and the shutdown: every point the heads are saved.
async fn exercise_and_stop(running: Running) {
    tokio::time::sleep(Duration::from_millis(350)).await;
    let system = StreamId::new("system").unwrap();
    let w = &running.writer;
    w.force_checkpoint(&system, Duration::from_secs(5))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(250)).await;
    stop(running).await;
}

/// An install stopped once, its saved heads moved ahead of `ledger.db`.
async fn rolled_back() -> (Install, Vec<CheckpointRef>) {
    let install = Install::new().await;
    install.cycle().await;
    let (heads, epoch) = ledger_heads(&install).await;
    assert!(!heads.is_empty());
    let saved = ahead(&heads);
    put(&install, epoch, &saved).await;
    (install, saved)
}

// contract: SEC-007
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_007_rollback_flagged_at_start() {
    let (install, _) = rolled_back().await;
    stop(start(&install, install.options()).await).await;
    assert!(state(&install).await.1.is_some(), "flag not set");
    assert_eq!(rollback_entries(&install).await, 1);
}

// contract: SEC-007
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_007_never_save_while_rollback_suspected() {
    let (install, saved) = rolled_back().await;
    let (_, epoch) = ledger_heads(&install).await;
    let knobs = Knobs::new();
    exercise_and_stop(start(&install, with(&install, &knobs)).await).await;
    assert_eq!(knobs.replaced(), 0, "replace_all reached while flagged");
    let (after, flag) = state(&install).await;
    assert!(flag.is_some());
    assert_eq!((after.epoch, after.heads), (Some(epoch), saved));
}

// contract: SEC-007
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_007_flag_survives_restart_with_matching_heads() {
    let install = Install::new().await;
    install.cycle().await;
    let (heads, epoch) = ledger_heads(&install).await;
    let first = TimestampMs::from_millis(1_700_000_000_000);
    let s = Seeded::open(&install.path("data")).await;
    s.store.mark_rollback_suspected(first).await.unwrap();
    s.close().await;
    assert_eq!(
        state(&install).await.0.heads,
        heads,
        "heads match before the start"
    );
    let knobs = Knobs::new();
    exercise_and_stop(start(&install, with(&install, &knobs)).await).await;
    assert_eq!(knobs.replaced(), 0);
    let (after, flag) = state(&install).await;
    assert_eq!(flag, Some(first), "the first time is kept");
    assert_eq!((after.epoch, after.heads), (Some(epoch), heads));
}

// contract: SEC-007
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_007_earlier_epoch_restored_flagged() {
    let install = Install::new().await;
    install.cycle().await;
    let (heads, epoch) = ledger_heads(&install).await;
    // Saved at a later epoch: each head's hash is that epoch's, so none matches ledger.db's.
    let later: Vec<_> = heads
        .iter()
        .map(|h| CheckpointRef {
            head_hash: Hash32::ZERO,
            ..h.clone()
        })
        .collect();
    put(&install, epoch + 1, &later).await;
    stop(start(&install, install.options()).await).await;
    let (after, flag) = state(&install).await;
    assert!(flag.is_some(), "flag not set");
    assert_eq!(rollback_entries(&install).await, 1);
    assert_eq!((after.epoch, after.heads), (Some(epoch + 1), later));
}

// contract: SEC-007
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_007_pre_upgrade_heads_still_compared() {
    let install = Install::new().await;
    // The first run saves nothing, so state.db has no epoch key, as before the upgrade.
    let knobs = Knobs::new();
    knobs.set(Call::ReplaceAll, Fault::Fail);
    stop(start(&install, with(&install, &knobs)).await).await;
    while install.notified(Duration::from_millis(50)).is_some() {}
    let (heads, _) = ledger_heads(&install).await;
    let s = Seeded::open(&install.path("data")).await;
    let at = super::support::now();
    let old = ahead(&heads);
    s.store.save(&OrgId::default(), &old, at).await.unwrap();
    s.close().await;
    assert_eq!(state(&install).await.0.epoch, None);
    stop(start(&install, install.options()).await).await;
    assert!(
        state(&install).await.1.is_some(),
        "rows with no epoch not compared"
    );
    assert_eq!(rollback_entries(&install).await, 1);
}

// contract: SEC-007
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_007_flag_write_failure_never_ready() {
    let (install, saved) = rolled_back().await;
    for fault in [Fault::Fail, Fault::Stall] {
        let knobs = Knobs::new();
        knobs.set(Call::Mark, fault);
        let f = install.refused(with(&install, &knobs)).await;
        assert_eq!((f.step, f.exit), ("ledger_rollback_flag", 1), "{fault:?}");
        assert_eq!(knobs.replaced(), 0);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (after, flag) = state(&install).await;
        assert_eq!((flag, after.heads), (None, saved.clone()));
        assert_eq!(
            rollback_entries(&install).await,
            0,
            "sealed without the flag"
        );
    }
    stop(start(&install, install.options()).await).await;
    assert!(state(&install).await.1.is_some(), "the next start flags");
}

// contract: SEC-007
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_007_seal_failure_never_ready() {
    let (install, _) = rolled_back().await;
    for fault in [Fault::Fail, Fault::Stall] {
        // Fresh knobs each time: the refused start's writer keeps retrying through its own.
        let knobs = Knobs::new();
        knobs.set(Call::AppendBatch, fault);
        let f = install.refused(with(&install, &knobs)).await;
        assert_eq!((f.step, f.exit), ("ledger_rollback_record", 1), "{fault:?}");
        assert!(state(&install).await.1.is_some(), "the flag stays set");
    }
}

// contract: SEC-007
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_007_unverified_when_heads_unreadable() {
    let install = Install::new().await;
    install.cycle().await;
    let before = state(&install).await.0;
    let knobs = Knobs::new();
    knobs.set(Call::Saved, Fault::Fail);
    exercise_and_stop(start(&install, with(&install, &knobs)).await).await;
    assert_eq!(knobs.replaced(), 0, "saved while the check could not run");
    let (after, flag) = state(&install).await;
    assert!(flag.is_some(), "an unreadable check flags");
    assert_eq!(after, before);
    // Nothing to name: the flag alone records it.
    assert_eq!(rollback_entries(&install).await, 0);
    while install.notified(Duration::from_millis(50)).is_some() {}
    let knobs = Knobs::new();
    knobs.set(Call::Flag, Fault::Fail);
    let f = install.refused(with(&install, &knobs)).await;
    assert_eq!((f.step, f.exit), ("ledger_rollback_flag", 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heads_saved_after_start_checkpoint_and_shutdown() {
    let install = Install::new().await;
    let knobs = Knobs::new();
    let running = start(&install, with(&install, &knobs)).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while knobs.replaced() == 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let at_start = knobs.replaced();
    assert!(at_start >= 1, "not saved after start");
    exercise_and_stop(running).await;
    assert!(
        knobs.replaced() > at_start,
        "not saved after the checkpoint and shutdown"
    );
    let (heads, epoch) = ledger_heads(&install).await;
    let (saved, flag) = state(&install).await;
    assert_eq!(flag, None);
    assert_eq!((saved.epoch, saved.heads), (Some(epoch), heads));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn final_save_covers_the_shutdown_checkpoints() {
    // SPA-478: the saver's first save holds heads read at start-up. It is let through only
    // once shutdown cancels the ledger group, which happens after the writer has closed, so
    // the saver then ends at the stop. Only `final_save` can save the shutdown's heads.
    let install = Install::new().await;
    let knobs = Knobs::new();
    knobs.set(Call::ReplaceAll, Fault::HoldOnce);
    let opts = StartOptions {
        seams: knobs.seams(None),
        ..install.options()
    };
    let running = start(&install, opts).await;
    // The saver's first save is held before shutdown starts.
    let held = tokio::time::timeout(Duration::from_secs(5), knobs.held.cancelled()).await;
    assert!(
        held.is_ok(),
        "the saver's first save never reached the store"
    );
    let (ledger, release) = (running.groups.ledger.token.clone(), knobs.release.clone());
    tokio::spawn(async move {
        ledger.cancelled().await;
        release.cancel();
    });
    stop(running).await;
    assert_eq!(knobs.replaced(), 2, "the held save and the final save");
    let (heads, epoch) = ledger_heads(&install).await;
    let (saved, _) = state(&install).await;
    assert_eq!((saved.epoch, saved.heads), (Some(epoch), heads));
}
