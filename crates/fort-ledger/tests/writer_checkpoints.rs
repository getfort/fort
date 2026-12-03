//! Checkpoints: LED-003 cadence and TRU-004 `force_checkpoint`.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fort_core::ledger::{CheckpointBody, DecisionSink, DurableSink, LedgerError};
use fort_ledger::hash;
use fort_ledger::writer::IngestJob;
use support::{Rig, T0, WAIT, agent, agent_rec, cfg, sys, sys_draft, system, verifies};

/// Keeps decisions flowing on the agent stream until the flag is cleared.
fn flood(r: &Rig) -> Arc<AtomicBool> {
    let on = Arc::new(AtomicBool::new(true));
    let (w, go) = (r.writer.clone(), Arc::clone(&on));
    tokio::spawn(async move {
        while go.load(Ordering::SeqCst) {
            drop(w.try_record(agent_rec()));
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    on
}

#[tokio::test(start_paused = true)]
async fn led_003_checkpoint_cadence() {
    // contract: LED-003 — a checkpoint every 1,000 entries, or 60 s after the previous one when
    // entries are uncovered, none for an idle stream; each signed and chained.
    let r = Rig::new(cfg()).await;
    let tickets: Vec<_> = (0..1000)
        .map(|i| r.writer.try_record(sys(i)).unwrap())
        .collect();
    for t in tickets {
        t.durable(WAIT).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(10)).await;
    let cps = r.repo.checkpoints(&system()).await;
    assert_eq!(
        cps.iter().map(|c| c.seq.get()).collect::<Vec<_>>(),
        vec![1000]
    );
    let flooding = flood(&r);
    r.advance(Duration::from_secs(59)).await;
    assert_eq!(r.repo.checkpoints(&system()).await.len(), 1);
    r.writer.record_durable(sys(59_000), WAIT).await.unwrap();
    // The wall clock reaches 60 s after the first checkpoint; the next 1 s tick seals.
    r.clock.advance(Duration::from_secs(1));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let cps = r.repo.checkpoints(&system()).await;
    assert_eq!(
        cps.iter().map(|c| c.seq.get()).collect::<Vec<_>>(),
        vec![1000, 1001]
    );
    let first: CheckpointBody = serde_json::from_slice(&cps[0].checkpoint_jcs).unwrap();
    let second: CheckpointBody = serde_json::from_slice(&cps[1].checkpoint_jcs).unwrap();
    assert!(first.prev_checkpoint.is_none());
    let prev = second.prev_checkpoint.unwrap();
    assert_eq!(prev.seq.get(), 1000);
    assert_eq!(prev.digest, hash::checkpoint_digest(&first).unwrap());
    assert_eq!(second.ts.as_millis() - first.ts.as_millis(), 60_000);
    assert!(second.ts.as_millis() >= T0.as_millis() + 60_000);
    assert!(cps.iter().all(|c| verifies(&r.key, c)));
    // Idle: no new system checkpoint, however long.
    r.advance(Duration::from_mins(2)).await;
    assert_eq!(r.repo.checkpoints(&system()).await.len(), 2);
    flooding.store(false, Ordering::SeqCst);
}

#[tokio::test(start_paused = true)]
async fn tru_004_force_checkpoint_covers_head() {
    // contract: TRU-004 — the checkpoint covers every record accepted before the call, on every
    // path, and is committed and signed.
    let r = Rig::new(cfg()).await;
    r.repo.pause();
    let durable: Vec<_> = (0..2)
        .map(|i| {
            let w = r.writer.clone();
            tokio::spawn(async move { w.record_durable(sys(i), WAIT).await })
        })
        .collect();
    r.repo.until_blocked().await;
    for i in 0..3 {
        drop(r.writer.try_record(sys(10 + i)).unwrap());
    }
    let job = IngestJob {
        records: vec![sys(20)],
        ocsf_seen: vec![],
        bytes: 10,
    };
    drop(r.writer.try_ingest(job).unwrap());
    r.outbox.push(sys_draft(30));
    let w = r.writer.clone();
    let forced = tokio::spawn(async move { w.force_checkpoint(&system(), WAIT).await });
    tokio::time::sleep(Duration::from_millis(200)).await;
    r.repo.resume();
    let cp = forced.await.unwrap().unwrap();
    for d in durable {
        d.await.unwrap().unwrap();
    }
    assert_eq!(cp.head_seq.get(), 7);
    let entries = r.repo.entries(&system()).await;
    assert_eq!(entries.len(), 7);
    assert_eq!(cp.head_hash, entries[6].hash);
    let stored = r.repo.checkpoints(&system()).await;
    let row = stored.iter().find(|c| c.seq == cp.head_seq).unwrap();
    assert!(verifies(&r.key, row));
    // Nothing new: the same checkpoint.
    assert_eq!(
        r.writer.force_checkpoint(&system(), WAIT).await.unwrap(),
        cp
    );
    // A stream with no entries.
    let none = r.writer.force_checkpoint(&agent(), WAIT).await.unwrap_err();
    assert!(matches!(none, LedgerError::Invalid(_)));
}

#[tokio::test(start_paused = true)]
async fn tru_004_force_checkpoint_is_bounded() {
    // contract: TRU-004 — newer ingest never extends the barrier, decisions keep committing,
    // and a row written while the wall clock was set back is still covered.
    let r = Rig::new(cfg()).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    let on = Arc::new(AtomicBool::new(true));
    let (w, go) = (r.writer.clone(), Arc::clone(&on));
    let refill = tokio::spawn(async move {
        while go.load(Ordering::SeqCst) {
            let job = IngestJob {
                records: vec![agent_rec()],
                ocsf_seen: vec![],
                bytes: 10,
            };
            drop(w.try_ingest(job));
            tokio::task::yield_now().await;
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    });
    r.clock
        .set_wall(fort_store::types::TimestampMs::from_millis(
            T0.as_millis() - 3_600_000,
        ));
    r.outbox.push(sys_draft(-3_600_000));
    let decision = r.writer.try_record(sys(1)).unwrap();
    let cp = r.writer.force_checkpoint(&system(), WAIT).await.unwrap();
    assert!(cp.head_seq.get() >= 3);
    decision.durable(WAIT).await.unwrap();
    on.store(false, Ordering::SeqCst);
    refill.await.unwrap();
    assert_eq!(r.outbox.len(), 0);
}

#[tokio::test(start_paused = true)]
async fn led_003_no_checkpoint_before_key_introduced() {
    // contract: LED-003 — on a first start, no checkpoint is signed (or timestamped) before
    // the signing key's `key_introduced` commits, even with a checkpoint after every entry.
    let mut c = cfg();
    c.checkpoint_every_entries = 1;
    let r = Rig::unkeyed(c).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    r.advance(Duration::from_secs(2)).await;
    assert!(r.repo.checkpoints(&system()).await.is_empty());
    assert_eq!(
        r.writer
            .force_checkpoint(&system(), WAIT)
            .await
            .unwrap_err(),
        LedgerError::Invalid("checkpoint key not introduced")
    );
    let key = support::key_rec(&r.key, 2_000);
    r.writer.record_durable(key, WAIT).await.unwrap();
    let cp = r.writer.force_checkpoint(&system(), WAIT).await.unwrap();
    assert_eq!(cp.head_seq.get(), 2);
    let stored = r.repo.checkpoints(&system()).await;
    assert!(!stored.is_empty());
    let introduced = T0.as_millis() + 2_000;
    assert!(stored.iter().all(|c| c.ts.as_millis() >= introduced));
}

#[tokio::test(start_paused = true)]
async fn led_003_restart_keeps_key_introduction_time() {
    // contract: LED-003 — after a restart and a wall clock stepped back, a checkpoint is still
    // not timestamped before its key's stored `key_introduced`.
    let mut c = cfg();
    c.checkpoint_every_entries = 1;
    let mut r = Rig::unkeyed(c).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    r.advance(Duration::from_secs(10)).await;
    let key = support::key_rec(&r.key, 10_000);
    r.writer.record_durable(key, WAIT).await.unwrap();
    r.restart().await;
    r.clock.set_wall(T0);
    r.writer.record_durable(sys(20_000), WAIT).await.unwrap();
    let stored = r.repo.checkpoints(&system()).await;
    assert_eq!(stored.last().unwrap().seq.get(), 3);
    let introduced = T0.as_millis() + 10_000;
    assert!(stored.iter().all(|c| c.ts.as_millis() >= introduced));
}
