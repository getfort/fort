//! The writer's queues and commits: LED-005 backpressure, LED-006 decision fields, LED-010
//! heads that move only on commit, LED-013 ingest priority.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::time::Duration;

use fort_core::ledger::{
    DecisionSink, DurableSink, IngestError, LedgerRecord, LedgerUnavailable, StreamRef,
};
use fort_ledger::writer::IngestJob;
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use support::{Rig, WAIT, agent, agent_rec, cfg, core, draft_of, record_of, sys, system};

#[tokio::test(start_paused = true)]
async fn led_005_backpressure() {
    // contract: LED-005 — a full decision queue refuses with backpressure; a reserved slot
    // always records.
    let mut c = cfg();
    c.decision_queue_capacity = 4;
    let r = Rig::new(c).await;
    r.repo.pause();
    let first = r.writer.try_record(sys(0)).unwrap();
    r.repo.until_blocked().await;
    let mut slots: Vec<_> = (0..4).map(|_| r.writer.try_reserve().unwrap()).collect();
    let full = r.writer.try_reserve().unwrap_err();
    assert_eq!(full, LedgerUnavailable::QueueFull);
    assert_eq!(full.reason_code().as_str(), "arc_fail_ledger_backpressure");
    assert_eq!(
        r.writer.try_record(sys(1)).unwrap_err(),
        LedgerUnavailable::QueueFull
    );
    drop(slots.pop());
    slots.push(r.writer.try_reserve().unwrap());
    let tickets: Vec<_> = slots
        .into_iter()
        .enumerate()
        .map(|(i, s)| s.record(sys(10 + i64::try_from(i).unwrap())))
        .collect();
    r.repo.resume();
    assert_eq!(first.durable(WAIT).await.unwrap().seq.get(), 1);
    for (i, t) in tickets.into_iter().enumerate() {
        assert_eq!(t.durable(WAIT).await.unwrap().seq.get(), 2 + i as u64);
    }
    assert_eq!(r.repo.entries(&system()).await.len(), 5);
}

#[tokio::test(start_paused = true)]
async fn led_006_decision_fields() {
    // contract: LED-006 — gate entries reach the store with bundle hash, engine id and rule ids,
    // through the direct path and the outbox; a gate kind without a decision never gets built.
    let r = Rig::new(cfg()).await;
    let e2 = core("e2");
    r.writer
        .record_durable(record_of(&e2, None), WAIT)
        .await
        .unwrap();
    r.outbox.push(draft_of(&e2));
    r.writer.wake_outbox();
    while r.outbox.len() > 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let stored = r.repo.entries(&e2.stream_id).await;
    assert_eq!(stored.len(), 2);
    for e in &stored {
        let d = e.core.decision.as_ref().unwrap();
        assert_eq!(d, e2.decision.as_ref().unwrap());
        assert!(!d.rule_ids.is_empty());
        assert_eq!(d.bundle_hash, e2.decision.as_ref().unwrap().bundle_hash);
        assert_eq!(d.engine_id, e2.decision.as_ref().unwrap().engine_id);
    }
    let undecided = LedgerRecord::new(
        StreamRef::from(&e2.stream_id),
        e2.ts,
        e2.actor.clone(),
        None,
        e2.body.clone(),
        None,
    );
    assert!(undecided.is_err());
}

#[tokio::test(start_paused = true)]
async fn led_010_heads_advance_only_on_commit() {
    // contract: LED-010 — failed commits move no head and skip or reuse no seq.
    let r = Rig::new(cfg()).await;
    for _ in 0..3 {
        r.repo.store.fail_next_write(StoreError::Io);
    }
    let tickets: Vec<_> = (0..3)
        .map(|i| r.writer.try_record(sys(i)).unwrap())
        .collect();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(r.repo.store.heads().await.unwrap().is_empty());
    for (i, t) in tickets.into_iter().enumerate() {
        assert_eq!(t.durable(WAIT).await.unwrap().seq.get(), 1 + i as u64);
    }
    let next = r.writer.record_durable(sys(9), WAIT).await.unwrap();
    assert_eq!(next.seq.get(), 4);
    let seqs: Vec<u64> = r
        .repo
        .entries(&system())
        .await
        .iter()
        .map(|e| e.core.seq.get())
        .collect();
    assert_eq!(seqs, vec![1, 2, 3, 4]);
    r.repo.store.quick_check().await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn led_010_close_retries_stalled_batch() {
    // contract: LED-010 — closing never drops a batch the store has not yet taken.
    let r = Rig::new(cfg()).await;
    r.repo.store.fail_next_write(StoreError::Io);
    r.repo.store.fail_next_write(StoreError::Busy);
    drop(r.writer.try_record(sys(0)).unwrap());
    drop(r.writer.try_record(sys(1)).unwrap());
    tokio::time::sleep(Duration::from_millis(10)).await;
    r.writer.close().await;
    assert_eq!(r.repo.entries(&system()).await.len(), 2);
    assert_eq!(
        r.writer.try_reserve().unwrap_err(),
        LedgerUnavailable::Stopped
    );
}

#[tokio::test(start_paused = true)]
async fn led_013_ingest_flood_does_not_block_decisions() {
    // contract: LED-013 — a full ingest queue never refuses a decision, and queued decisions
    // commit before the ingest jobs queued ahead of them.
    let mut c = cfg();
    c.ingest_queue_requests = 8;
    c.batch_max_entries = 4;
    let r = Rig::new(c).await;
    let job = || IngestJob {
        records: vec![agent_rec()],
        ocsf_seen: vec![],
        bytes: 100,
    };
    r.repo.pause();
    let first = r.writer.try_ingest(job()).unwrap();
    r.repo.until_blocked().await;
    let queued: Vec<_> = (0..8)
        .map(|_| r.writer.try_ingest(job()).unwrap())
        .collect();
    assert_eq!(r.writer.try_ingest(job()).unwrap_err(), IngestError::Busy);
    let decisions: Vec<_> = (0..3)
        .map(|i| r.writer.try_record(sys(i)).unwrap())
        .collect();
    r.repo.resume();
    for t in decisions {
        t.durable(WAIT).await.unwrap();
    }
    first.committed(WAIT).await.unwrap();
    for w in queued {
        assert_eq!(w.committed(WAIT).await.unwrap(), 1);
    }
    let batches = r.repo.batches();
    let streams: Vec<Vec<_>> = batches
        .iter()
        .filter(|b| !b.entries.is_empty())
        .map(|b| {
            b.entries
                .iter()
                .map(|(e, _)| e.core.stream_id.clone())
                .collect()
        })
        .collect();
    // The batch that followed the first job's holds the three decisions, ahead of any job.
    assert_eq!(streams[0], vec![agent()]);
    assert_eq!(streams[1][..3], [system(), system(), system()]);
    assert_eq!(r.repo.entries(&agent()).await.len(), 9);
}

#[tokio::test(start_paused = true)]
async fn led_005_slot_reserved_before_close_is_recorded() {
    // contract: LED-005 — a reserved slot always records, even when the writer closes before
    // the record is sent into it.
    let r = Rig::new(cfg()).await;
    let slot = r.writer.try_reserve().unwrap();
    let w = r.writer.clone();
    let closing = tokio::spawn(async move { w.close().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!closing.is_finished(), "close waits for the reserved slot");
    let ticket = slot.record(sys(0));
    closing.await.unwrap();
    assert_eq!(ticket.durable(WAIT).await.unwrap().seq.get(), 1);
    assert_eq!(r.repo.entries(&system()).await.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn led_013_ingest_bytes_held_until_commit() {
    // contract: LED-013 — a job's share of the ingest byte budget is held until its batch has
    // committed, so a stalled writer cannot be handed more than the budget.
    let mut c = cfg();
    c.ingest_queue_max_bytes = 100;
    let r = Rig::new(c).await;
    let job = || IngestJob {
        records: vec![agent_rec()],
        ocsf_seen: vec![],
        bytes: 100,
    };
    r.repo.pause();
    let first = r.writer.try_ingest(job()).unwrap();
    r.repo.until_blocked().await;
    assert_eq!(r.writer.try_ingest(job()).unwrap_err(), IngestError::Busy);
    r.repo.resume();
    first.committed(WAIT).await.unwrap();
    r.writer
        .try_ingest(job())
        .unwrap()
        .committed(WAIT)
        .await
        .unwrap();
}

#[tokio::test(start_paused = true)]
async fn led_010_every_close_waits_for_the_flush() {
    // contract: LED-010 — concurrent closes, and a close after a cancelled one, all wait until
    // every accepted record is committed.
    let r = Rig::new(cfg()).await;
    let slot = r.writer.try_reserve().unwrap();
    let (a, b) = (r.writer.clone(), r.writer.clone());
    let first = tokio::spawn(async move { a.close().await });
    let second = tokio::spawn(async move { b.close().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    first.abort();
    let c = r.writer.clone();
    let third = tokio::spawn(async move { c.close().await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!second.is_finished() && !third.is_finished());
    let ticket = slot.record(sys(0));
    second.await.unwrap();
    third.await.unwrap();
    assert_eq!(ticket.durable(WAIT).await.unwrap().seq.get(), 1);
    assert_eq!(r.repo.entries(&system()).await.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn led_013_decisions_before_job_carried_past_barrier() {
    // contract: LED-013 — an ingest job held back by a checkpoint barrier does not overtake
    // the decisions queued behind it.
    let mut c = cfg();
    c.batch_max_entries = 2;
    let r = Rig::new(c).await;
    r.writer.record_durable(sys(0), WAIT).await.unwrap();
    let job = || IngestJob {
        records: vec![agent_rec(), agent_rec()],
        ocsf_seen: vec![],
        bytes: 100,
    };
    r.repo.pause();
    let first = r.writer.try_ingest(job()).unwrap();
    r.repo.until_blocked().await;
    // The barrier's fence covers `first` only; `carried` is accepted after it, then a decision.
    let w = r.writer.clone();
    let forced = tokio::spawn(async move { w.force_checkpoint(&system(), WAIT).await });
    for _ in 0..3 {
        tokio::task::yield_now().await;
    }
    let carried = r.writer.try_ingest(job()).unwrap();
    let decision = r.writer.try_record(sys(1)).unwrap();
    r.repo.resume();
    assert_eq!(forced.await.unwrap().unwrap().head_seq.get(), 1);
    assert_eq!(decision.durable(WAIT).await.unwrap().seq.get(), 2);
    first.committed(WAIT).await.unwrap();
    carried.committed(WAIT).await.unwrap();
    let batches = r.repo.batches();
    let has = |b: &fort_store::types::AppendBatch, s: &fort_core::ledger::StreamId, seq: u64| {
        b.entries
            .iter()
            .any(|(e, _)| &e.core.stream_id == s && e.core.seq.get() == seq)
    };
    let at = |s: fort_core::ledger::StreamId, seq: u64| {
        batches.iter().position(|b| has(b, &s, seq)).unwrap()
    };
    assert!(
        at(system(), 2) < at(agent(), 3),
        "the decision commits before the carried job"
    );
}
