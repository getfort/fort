//! `LedgerRepo` beyond its conformance suite: purge boundaries, the chain check, snapshots and
//! query order, paging and refusals.

use fort_core::TimestampMs;
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{
    Actor, ENTRY_VERSION, EntryCore, Hash32, KeyId, SealedEntry, Seq, StreamId,
};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{AppendBatch, Checkpoint, EntryQuery};

use super::FakeStore;

const T0: i64 = 1_700_000_000_000;

fn at(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

fn entry(seq: u8, prev: u8, ts: i64) -> SealedEntry {
    let core = EntryCore {
        v: ENTRY_VERSION,
        payload_version: 1,
        stream_id: StreamId::new("system").unwrap(),
        seq: Seq::new(u64::from(seq)).unwrap(),
        ts: at(ts),
        prev_hash: Hash32::from_bytes([prev; 32]),
        actor: Actor::System {},
        decision: None,
        body: EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {}),
    };
    SealedEntry {
        jcs: serde_json::to_vec(&core).unwrap(),
        core,
        hash: Hash32::from_bytes([seq; 32]),
    }
}

fn checkpoint(seq: u8) -> Checkpoint {
    Checkpoint {
        stream_id: StreamId::new("system").unwrap(),
        seq: Seq::new(u64::from(seq)).unwrap(),
        head_hash: Hash32::from_bytes([seq; 32]),
        checkpoint_jcs: vec![],
        signature: vec![0; 64],
        key_id: KeyId::new(format!("ed25519:{}", "ab".repeat(16))).unwrap(),
        ts: at(T0),
    }
}

#[tokio::test]
async fn purge_needs_a_covering_checkpoint_and_keeps_the_chain() {
    let s = FakeStore::new();
    let entries = (1..=4)
        .map(|n| (entry(n, n - 1, T0 + i64::from(n)), None))
        .collect();
    let batch = AppendBatch {
        entries,
        checkpoints: vec![checkpoint(2)],
        ..AppendBatch::default()
    };
    s.append_batch(&batch).await.unwrap();
    let system = StreamId::new("system").unwrap();
    let seq = |n| Seq::new(n).unwrap();
    let past = s.purge_prefix(&system, seq(3), &entry(5, 4, T0 + 5)).await;
    assert_eq!(past, Err(StoreError::Constraint("purge_boundary")));
    assert_eq!(
        s.purge_prefix(&system, seq(2), &entry(5, 4, T0 + 5)).await,
        Ok(2)
    );
    s.quick_check().await.unwrap();
    let summary = s.streams().await.unwrap();
    assert_eq!(
        (summary[0].first_seq, summary[0].last_checkpoint_seq),
        (seq(3), Some(seq(2)))
    );
    let snapshot = s.snapshot().await.unwrap();
    assert_eq!(
        snapshot.range(&system, seq(1), seq(9)).await.unwrap().len(),
        3
    );
}

#[tokio::test]
async fn query_orders_pages_and_refuses_what_it_cannot_derive() {
    let s = FakeStore::new();
    let entries = (1..=3)
        .map(|n| (entry(n, n - 1, T0 + i64::from(n)), None))
        .collect();
    s.append_batch(&AppendBatch {
        entries,
        ..AppendBatch::default()
    })
    .await
    .unwrap();
    let q = EntryQuery {
        descending: true,
        limit: 2,
        ..EntryQuery::default()
    };
    let page = s.query(&q).await.unwrap();
    let seqs: Vec<u64> = page.entries.iter().map(|e| e.core.seq.get()).collect();
    assert_eq!(seqs, [3, 2]);
    let next = EntryQuery {
        after: page.next,
        ..q.clone()
    };
    let rest: Vec<u64> = s
        .query(&next)
        .await
        .unwrap()
        .entries
        .iter()
        .map(|e| e.core.seq.get())
        .collect();
    assert_eq!(rest, [1]);
    let from_seq = EntryQuery {
        from_seq: Some(Seq::new(2).unwrap()),
        ..EntryQuery::default()
    };
    assert_eq!(
        s.query(&from_seq).await,
        Err(StoreError::Constraint("from_seq"))
    );
    let ocsf = EntryQuery {
        ocsf_class_uid: Some(4001),
        ..EntryQuery::default()
    };
    assert_eq!(s.query(&ocsf).await, Err(StoreError::NotImplemented));
}
