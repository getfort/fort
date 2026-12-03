use fort_core::BundleHash;
use fort_core::ledger::LedgerError;
use fort_core::ledger_payload::{EntryKind, ProbeAttempt, ProbeFrom, ProbeId, ProbeOutcome};
use fort_testkit::ledger::FakeLedger;

use super::*;

fn run() -> ProbeRun {
    ProbeRun {
        probe_id: ProbeId::from_ulid(ulid::Ulid::generate()),
        bundle_hash: BundleHash::from_bytes([3; 32]),
        image_digest: "sha256:aa".into(),
        attempts: vec![ProbeAttempt {
            id: "P01_unknown_host".into(),
            from: ProbeFrom::Sandbox,
            target: "example.com:443".into(),
            outcome: ProbeOutcome::Blocked,
            evidence: "EACCES".into(),
        }],
        blocked: 1,
        succeeded: 0,
        errors: 0,
        exit_code: 0,
        duration_ms: 1200,
    }
}

const TIMEOUT: Duration = Duration::from_secs(5);

// contract: TRU-004
#[tokio::test]
async fn tru_004_probe_run_ledgered_and_checkpointed() {
    let ledger = FakeLedger::new();
    let got = record(
        &ledger,
        TimestampMs::from_millis(1_000),
        Actor::System {},
        run(),
        TIMEOUT,
    )
    .await;
    assert!(got.complete());
    assert_eq!(ledger.kinds(), vec![EntryKind::ProbeRun]);
    let system = ledger.stream(&StreamRef::System.id());
    assert_eq!(system.len(), 1, "one probe_run entry on the system stream");
    let cps = ledger.checkpoints();
    assert_eq!(cps.len(), 1);
    assert_eq!(cps[0].stream_id, StreamRef::System.id());
    assert_eq!(got.ledger_seq, 1);
    assert!(
        got.checkpoint_seq >= got.ledger_seq,
        "the checkpoint covers the entry"
    );
    assert_eq!(got.checkpoint_seq, cps[0].head_seq.get());
}

/// A sink whose entries land but whose checkpoints fail.
struct NoCheckpoint(FakeLedger);

#[async_trait::async_trait]
impl DurableSink for NoCheckpoint {
    async fn record_durable(
        &self,
        rec: LedgerRecord,
        timeout: Duration,
    ) -> Result<fort_core::ledger::EntryRef, LedgerError> {
        self.0.record_durable(rec, timeout).await
    }

    async fn force_checkpoint(
        &self,
        _stream: &fort_core::ledger::StreamId,
        _timeout: Duration,
    ) -> Result<fort_core::ledger::CheckpointRef, LedgerError> {
        Err(LedgerError::Storage)
    }
}

// contract: TRU-004
#[tokio::test]
async fn a_failing_ledger_is_unrecorded_never_a_recorded_pass() {
    let ledger = FakeLedger::new();
    ledger.fail_next_durable(&LedgerError::Invalid("disk"), 1);
    let got = record(
        &ledger,
        TimestampMs::from_millis(1),
        Actor::System {},
        run(),
        TIMEOUT,
    )
    .await;
    assert_eq!(
        got,
        Recorded {
            ledger_seq: 0,
            checkpoint_seq: 0
        }
    );
    assert!(!got.complete());
    assert!(ledger.checkpoints().is_empty());
    // The entry landed but no checkpoint covers it: its seq is kept, and it is still incomplete.
    let got = record(
        &NoCheckpoint(FakeLedger::new()),
        TimestampMs::from_millis(1),
        Actor::System {},
        run(),
        TIMEOUT,
    )
    .await;
    assert_eq!((got.ledger_seq, got.checkpoint_seq), (1, 0));
    assert!(!got.complete());
}

#[tokio::test]
async fn the_actor_is_whoever_the_caller_passes_in() {
    let ledger = FakeLedger::new();
    record(
        &ledger,
        TimestampMs::from_millis(1),
        Actor::BreakGlass { uid: 0 },
        run(),
        TIMEOUT,
    )
    .await;
    let recs = ledger.records();
    assert_eq!(recs.len(), 1);
}
