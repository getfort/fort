use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::{IntentsFull, WriteIntent, WriteIntents, WriteKind};
use crate::clock::Clock;
use crate::runtime::OpId;
use crate::time::{MonotonicInstant, TimestampMs};

const SECOND: u64 = 1_000_000_000;

/// Monotonic time set by the test (the testkit clock is M01g's).
#[derive(Default)]
struct StepClock(AtomicU64);

impl Clock for StepClock {
    fn now(&self) -> TimestampMs {
        TimestampMs::EPOCH
    }

    fn monotonic(&self) -> MonotonicInstant {
        MonotonicInstant(self.0.load(Ordering::SeqCst))
    }
}

fn registry() -> (WriteIntents, Arc<StepClock>) {
    let clock = Arc::new(StepClock::default());
    (
        WriteIntents::new(
            WriteIntents::DEFAULT_TTL,
            WriteIntents::DEFAULT_CAPACITY,
            clock.clone(),
        ),
        clock,
    )
}

fn intent(id: OpId) -> WriteIntent {
    WriteIntent {
        kind: WriteKind::CreateSandbox,
        request_id: id,
        workspace: "sre".into(),
        target: "aabc".into(),
        fingerprint: "sha256:00".into(),
        sandbox_id: String::new(),
        registered_at: MonotonicInstant(u64::MAX),
    }
}

fn create(r: &WriteIntents, id: OpId) -> bool {
    r.consume(WriteKind::CreateSandbox, id, "sre", "aabc", "sha256:00")
}

#[test]
fn intents_are_single_use_and_match_every_field() {
    let (r, _) = registry();
    let id = OpId::from_random([1; 16]);
    r.register(intent(id)).unwrap();
    let k = WriteKind::CreateSandbox;
    assert!(!r.consume(WriteKind::UpdatePolicy, id, "sre", "aabc", "sha256:00"));
    assert!(!r.consume(k, id, "ops", "aabc", "sha256:00"));
    assert!(!r.consume(k, id, "sre", "other", "sha256:00"));
    assert!(!r.consume(k, id, "sre", "aabc", "sha256:ff"));
    assert!(!create(&r, OpId::from_random([2; 16])));
    assert!(create(&r, id));
    assert!(!create(&r, id));
    assert!(r.is_empty());
}

#[test]
fn expired_intents_admit_nothing() {
    let (r, clock) = registry();
    assert_eq!(WriteIntents::DEFAULT_TTL, Duration::from_secs(30));
    let (a, b) = (OpId::from_random([1; 16]), OpId::from_random([2; 16]));
    r.register(intent(a)).unwrap();
    clock.0.store(20 * SECOND, Ordering::SeqCst);
    r.register(intent(b)).unwrap();
    clock.0.store(31 * SECOND, Ordering::SeqCst);
    assert!(!create(&r, a));
    r.sweep(MonotonicInstant(31 * SECOND));
    assert_eq!(r.len(), 1);
    assert!(create(&r, b));
}

#[test]
fn a_retry_replaces_the_intent() {
    let (r, clock) = registry();
    let id = OpId::from_random([3; 16]);
    r.register(intent(id)).unwrap();
    clock.0.store(40 * SECOND, Ordering::SeqCst);
    r.register(intent(id)).unwrap();
    assert_eq!(r.len(), 1);
    clock.0.store(41 * SECOND, Ordering::SeqCst);
    assert!(create(&r, id));
}

/// Op `n`; the counter sits in the last bytes, clear of the UUID's version and variant bits.
fn id(n: u64) -> OpId {
    let mut b = [0; 16];
    b[8..].copy_from_slice(&n.to_be_bytes());
    OpId::from_random(b)
}

#[test]
fn write_intents_capacity() {
    let (r, clock) = registry();
    assert_eq!(WriteIntents::DEFAULT_CAPACITY, 4096);
    for n in 0..4096 {
        r.register(intent(id(n))).unwrap();
    }
    // The 4,097th new id is refused and not stored; a retry of a held id still replaces.
    assert_eq!(r.register(intent(id(5000))), Err(IntentsFull));
    assert!(!create(&r, id(5000)));
    r.register(intent(id(7))).unwrap();
    assert_eq!(r.len(), WriteIntents::DEFAULT_CAPACITY);
    // Once they expire, register drops them itself (no sweep) and accepts again.
    clock.0.store(31 * SECOND, Ordering::SeqCst);
    r.register(intent(id(5000))).unwrap();
    assert_eq!(r.len(), 1);
    assert!(create(&r, id(5000)));
}

// contract: ICP-008 (an allowed delete carries the sandbox id its intent named: the post-commit
// has only that id to be attributed by)
#[test]
fn consume_intent_returns_the_matched_intent_once_and_consume_is_unchanged() {
    let (r, _) = registry();
    let id = OpId::from_random([3; 16]);
    let mut i = intent(id);
    i.kind = WriteKind::DeleteSandbox;
    i.fingerprint = String::new();
    i.sandbox_id = "sbx-1".into();
    r.register(i).unwrap();
    let k = WriteKind::DeleteSandbox;
    // A mismatch returns nothing and leaves the intent in place.
    assert!(r.consume_intent(k, id, "ops", "aabc", "").is_none());
    let got = r.consume_intent(k, id, "sre", "aabc", "").unwrap();
    assert_eq!((got.request_id, got.sandbox_id.as_str()), (id, "sbx-1"));
    // Single use, as `consume` has always been.
    assert!(r.consume_intent(k, id, "sre", "aabc", "").is_none());
    assert!(!r.consume(k, id, "sre", "aabc", ""));
    // `consume` still answers a bool, whatever the intent's sandbox id is.
    let other = OpId::from_random([4; 16]);
    let mut i = intent(other);
    i.kind = WriteKind::DeleteSandbox;
    i.fingerprint = String::new();
    i.sandbox_id = "sbx-2".into();
    r.register(i).unwrap();
    assert!(r.consume(k, other, "sre", "aabc", ""));
}
