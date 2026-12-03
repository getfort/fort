//! When a hold's correction may be waived (impl-plan §9.7): only for a drift that can never be
//! decided, once the held sandbox went through the journal after the Stop was issued.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use fort_core::ledger::payload::{DriftDetected, DriftKind, EntryBody};
use fort_core::ledger::{Actor, DurableSink, Hash32, LedgerRecord, StreamRef};
use fort_core::runtime::{OpId, SandboxRef};
use fort_store::repos::SandboxMapRepo;
use fort_store::types::{
    StopEvidenceIdentity, StopOrigin, StopOwner, StopTargetIdentity, WorkerStopPurpose,
};
use fort_testkit::{FakeLedger, LedgerReader};

use super::*;
use crate::support::exec::ExecWorld;

/// A ledger whose agent stream holds two hold-correctable detections of `sbx` before `issued`:
/// the lookup can never pick one.
async fn ambiguous(agent: fort_core::AgentId, sbx: &fort_core::SandboxId) -> Arc<LedgerReader> {
    let ledger = FakeLedger::new();
    for (ts, drift) in [
        (100, DriftKind::ImageChanged),
        (200, DriftKind::ProvidersChanged),
    ] {
        let body = EntryBody::DriftDetected(DriftDetected {
            generation: fort_core::Generation::FIRST,
            bundle_hash: fort_core::BundleHash::from_bytes([1; 32]),
            intent_hash: Hash32::from_bytes([2; 32]),
            sandbox_id: sbx.clone(),
            drift,
            expected: "a".into(),
            observed: "b".into(),
        });
        let at = TimestampMs::from_millis(ts);
        let rec = LedgerRecord::new(
            StreamRef::Agent(agent),
            at,
            Actor::System {},
            None,
            body,
            None,
        )
        .unwrap();
        ledger
            .record_durable(rec, std::time::Duration::from_secs(1))
            .await
            .unwrap();
    }
    Arc::new(LedgerReader::new(ledger))
}

#[tokio::test]
async fn rtm_011_undecidable_hold_correction_waived_only_after_the_sandbox_went() {
    // contract: RTM-011
    // contract: ENF-011
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let row = x.live(agents[0].id).await;
    let mut deps = x.w.deps.clone();
    deps.ledger_read = ambiguous(row.agent_id, &row.sandbox_id).await;
    let context = StopContextV1 {
        lifetime: OpId::from_random([7; 16]),
        target: StopTargetIdentity {
            agent: row.agent_id,
            generation: row.generation,
            sandbox: SandboxRef {
                workspace: row.workspace.clone(),
                name: row.name.clone(),
                id: Some(row.sandbox_id.clone()),
            },
            origin: StopOrigin::Mapped,
            probe: None,
            agent_row: true,
        },
        owner: StopOwner::Worker {
            purpose: WorkerStopPurpose::DriftHold,
            predecessor: None,
        },
        evidence: Some(StopEvidenceIdentity {
            bundle_hash: row.bundle_hash,
            intent_hash: Hash32::from_bytes(row.hashes.intent_hash),
        }),
    };
    let op = OpId::from_random([8; 16]);
    let issued = TimestampMs::from_millis(1_000);
    let stopped = StopSettlementBasis::ObservedStopped { at: issued };
    // Down but still there: the record stays owed.
    assert!(
        correct_hold(&deps, &context, op, issued, &stopped)
            .await
            .is_err()
    );
    // Its row ended after the Stop (removed, recreated or seen gone): waived.
    x.w.store
        .end(&row.sandbox_id, TimestampMs::from_millis(2_000))
        .await
        .unwrap();
    correct_hold(&deps, &context, op, issued, &stopped)
        .await
        .unwrap();
    // An unreadable ledger is never undecidable, whatever the sandbox did.
    let down = Arc::new(LedgerReader::new(FakeLedger::new()));
    down.set_down(true);
    deps.ledger_read = down;
    assert!(
        correct_hold(&deps, &context, op, issued, &stopped)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn rtm_011_hold_stop_stays_open_on_a_stale_listing() {
    // contract: RTM-011
    // contract: ENF-011
    // Evidence older than the Stop proves nothing about the held sandbox after it: an absent read
    // taken before the Stop, or a row that ended before it, never waives the correction.
    let x = ExecWorld::new();
    let (agents, _h) = x.running(&["worker"]).await;
    let row = x.live(agents[0].id).await;
    let mut deps = x.w.deps.clone();
    deps.ledger_read = ambiguous(row.agent_id, &row.sandbox_id).await;
    let context = StopContextV1 {
        lifetime: OpId::from_random([7; 16]),
        target: StopTargetIdentity {
            agent: row.agent_id,
            generation: row.generation,
            sandbox: SandboxRef {
                workspace: row.workspace.clone(),
                name: row.name.clone(),
                id: Some(row.sandbox_id.clone()),
            },
            origin: StopOrigin::Mapped,
            probe: None,
            agent_row: true,
        },
        owner: StopOwner::Worker {
            purpose: WorkerStopPurpose::DriftHold,
            predecessor: None,
        },
        evidence: Some(StopEvidenceIdentity {
            bundle_hash: row.bundle_hash,
            intent_hash: Hash32::from_bytes(row.hashes.intent_hash),
        }),
    };
    let op = OpId::from_random([8; 16]);
    let issued = TimestampMs::from_millis(1_000);
    let stale = StopSettlementBasis::ObservedAbsent {
        at: TimestampMs::from_millis(999),
    };
    assert!(
        correct_hold(&deps, &context, op, issued, &stale)
            .await
            .is_err(),
        "an absent read from before the Stop"
    );
    x.w.store
        .end(&row.sandbox_id, TimestampMs::from_millis(500))
        .await
        .unwrap();
    let stopped = StopSettlementBasis::ObservedStopped { at: issued };
    assert!(
        correct_hold(&deps, &context, op, issued, &stopped)
            .await
            .is_err(),
        "a row that ended before the Stop"
    );
    // A fresh absent read is evidence: waived.
    let fresh = StopSettlementBasis::ObservedAbsent { at: issued };
    correct_hold(&deps, &context, op, issued, &fresh)
        .await
        .unwrap();
}
