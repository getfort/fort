use std::time::Duration;

use fort_core::TimestampMs;
use fort_core::ledger::payload::{EntryBody, EntryKind, GlobalPolicyCleared};
use fort_core::ledger::{
    Actor, DecisionSink, DurableSink, LedgerError, LedgerRecord, LedgerUnavailable, Seq, StreamRef,
};

use super::FakeLedger;

const WAIT: Duration = Duration::from_secs(1);

fn record() -> LedgerRecord {
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    let ts = TimestampMs::from_millis(1_700_000_000_000);
    LedgerRecord::new(StreamRef::System, ts, Actor::System {}, None, body, None).unwrap()
}

#[tokio::test]
async fn records_every_sink_in_order_with_gapless_seqs() {
    let l = FakeLedger::new();
    let first = l.try_record(record()).unwrap().durable(WAIT).await.unwrap();
    let slot = l.try_reserve().unwrap();
    let second = slot.record(record()).durable(WAIT).await.unwrap();
    let third = l.record_durable(record(), WAIT).await.unwrap();
    let seqs: Vec<u64> = [first, second, third].iter().map(|e| e.seq.get()).collect();
    assert_eq!(seqs, vec![1, 2, 3]);
    assert_eq!(l.kinds(), vec![EntryKind::GlobalPolicyCleared; 3]);
    assert_eq!(l.stream(&StreamRef::System.id()).len(), 3);
    assert_eq!(l.entries().len(), l.records().len());
}

#[tokio::test]
async fn fail_next_append_refuses_that_many_then_recovers() {
    // design/06 V25: a refused append must make the caller skip the write.
    let l = FakeLedger::new();
    l.fail_next_append(2);
    assert_eq!(
        l.try_record(record()).err(),
        Some(LedgerUnavailable::Stopped)
    );
    let durable = l.record_durable(record(), WAIT).await;
    assert_eq!(
        durable.err(),
        Some(LedgerError::Unavailable(LedgerUnavailable::Stopped))
    );
    assert!(l.try_reserve().is_ok());
    assert!(l.records().is_empty());
}

#[tokio::test]
async fn backpressure_refuses_until_turned_off() {
    // contract: LED-005
    let l = FakeLedger::new();
    l.set_backpressure(true);
    assert_eq!(l.try_reserve().err(), Some(LedgerUnavailable::QueueFull));
    assert_eq!(
        l.try_record(record()).err(),
        Some(LedgerUnavailable::QueueFull)
    );
    l.set_backpressure(false);
    assert!(l.try_record(record()).is_ok());
}

#[tokio::test]
async fn an_unused_slot_records_nothing() {
    let l = FakeLedger::new();
    drop(l.try_reserve().unwrap());
    assert!(l.records().is_empty());
}

#[tokio::test]
async fn force_checkpoint_covers_the_head() {
    let l = FakeLedger::new();
    let system = StreamRef::System.id();
    let empty = l.force_checkpoint(&system, WAIT).await;
    assert!(matches!(empty, Err(LedgerError::Invalid(_))));
    l.record_durable(record(), WAIT).await.unwrap();
    let head = l.record_durable(record(), WAIT).await.unwrap();
    let cp = l.force_checkpoint(&system, WAIT).await.unwrap();
    assert_eq!(
        (cp.head_seq, cp.head_hash),
        (Seq::new(2).unwrap(), head.hash)
    );
    assert_eq!(l.checkpoints(), vec![cp]);
}

#[tokio::test]
async fn the_refusal_reason_is_scriptable() {
    // contract: LED-019
    let l = FakeLedger::new();
    l.fail_next_append_with(LedgerUnavailable::DiskCritical, 1);
    assert_eq!(l.try_reserve().err(), Some(LedgerUnavailable::DiskCritical));
}

#[tokio::test]
async fn an_accepted_record_can_fail_its_durability_wait() {
    let l = FakeLedger::new();
    l.fail_next_durable(&LedgerError::Timeout, 2);
    let ticket = l.try_record(record()).unwrap();
    assert_eq!(ticket.durable(WAIT).await, Err(LedgerError::Timeout));
    let durable = l.record_durable(record(), WAIT).await;
    assert_eq!(durable, Err(LedgerError::Timeout));
    assert_eq!(l.records().len(), 2);
    assert!(l.try_record(record()).unwrap().durable(WAIT).await.is_ok());
}

#[tokio::test]
async fn backpressure_is_the_decision_queue_only() {
    let l = FakeLedger::new();
    l.set_backpressure(true);
    assert!(l.record_durable(record(), WAIT).await.is_ok());
}
