//! Which drift an op corrects: the pure choice, and the window read from the ledger.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use fort_core::ledger::payload::{DriftAction, DriftCorrected, DriftDetected};
use fort_core::ledger::{Actor, DurableSink, Hash32, LedgerRecord};
use fort_core::runtime::OpId;
use fort_core::{AgentId, BundleHash, Generation};
use fort_store::types::TimestampMs;
use fort_testkit::{FakeLedger, LedgerReader};

use super::*;
use crate::support::exec::ExecWorld;

const K: [DriftKind; 5] = [
    DriftKind::PolicyChanged,
    DriftKind::PolicyUnattributed,
    DriftKind::ProvidersChanged,
    DriftKind::ImageChanged,
    DriftKind::StopViolation,
];

#[test]
fn rtm_010_pick_table() {
    // contract: RTM-010
    use Correctable::{Hold, Update};
    let [policy, unattributed, providers, image, violation] = K;
    // Nothing, or nothing the correction can be for: not a correction.
    assert_eq!(pick(&[], Update), Resolved::NotACorrection);
    assert_eq!(pick(&[providers], Update), Resolved::NotACorrection);
    assert_eq!(pick(&[violation], Hold), Resolved::NotACorrection);
    // The newest policy kind wins (newest first), also over spec kinds.
    assert_eq!(
        pick(&[unattributed, policy], Update),
        Resolved::Kind(unattributed)
    );
    assert_eq!(pick(&[image, policy], Hold), Resolved::Kind(policy));
    // A hold takes exactly one distinct spec kind, however often it was detected.
    assert_eq!(pick(&[image, image], Hold), Resolved::Kind(image));
    assert_eq!(pick(&[image, providers], Hold), Resolved::Unresolved);
}

fn detected(sandbox: &str, drift: DriftKind) -> EntryBody {
    EntryBody::DriftDetected(DriftDetected {
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        intent_hash: Hash32::from_bytes([2; 32]),
        sandbox_id: SandboxId::new(sandbox).unwrap(),
        drift,
        expected: "a".into(),
        observed: "b".into(),
    })
}

fn corrected(sandbox: &str, drift: DriftKind) -> EntryBody {
    EntryBody::DriftCorrected(DriftCorrected {
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        intent_hash: Hash32::from_bytes([2; 32]),
        op_id: OpId::from_random([3; 16]),
        sandbox_id: SandboxId::new(sandbox).unwrap(),
        drift,
        action: DriftAction::UpdatePolicy,
    })
}

/// Resolves over a ledger holding `rows` (time, body), in a world whose reader reads it.
async fn resolve_in(rows: Vec<(i64, EntryBody)>, c: Correctable) -> Resolved {
    let x = ExecWorld::new();
    let agent = AgentId::from_ulid(ulid::Ulid::from_parts(5, 5));
    let ledger = FakeLedger::new();
    for (ts, body) in rows {
        let rec = LedgerRecord::new(
            StreamRef::Agent(agent),
            TimestampMs::from_millis(ts),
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
    let mut deps = x.w.deps.clone();
    deps.ledger_read = Arc::new(LedgerReader::new(ledger));
    resolve(
        &deps,
        agent,
        &SandboxId::new("sbx").unwrap(),
        TimestampMs::from_millis(1_000),
        c,
    )
    .await
}

#[tokio::test]
async fn rtm_010_the_window_ends_at_the_newest_earlier_correction_of_this_sandbox() {
    // contract: RTM-010
    use Correctable::Update;
    let [policy, _, providers, ..] = K;
    // A correction of this sandbox ends the window: only the newer detection counts.
    let rows = vec![
        (100, detected("sbx", providers)),
        (200, corrected("sbx", providers)),
        (300, detected("sbx", policy)),
    ];
    assert_eq!(resolve_in(rows, Update).await, Resolved::Kind(policy));
    // Another sandbox's records, and anything at or after the op, do not count.
    let rows = vec![
        (100, detected("other", policy)),
        (900, corrected("other", policy)),
        (1_001, detected("sbx", policy)),
    ];
    assert_eq!(resolve_in(rows, Update).await, Resolved::NotACorrection);
    // The window is read across pages (pages here hold three).
    let rows = (1..=7).map(|i| (i * 10, detected("sbx", policy))).collect();
    assert_eq!(resolve_in(rows, Update).await, Resolved::Kind(policy));
}

#[tokio::test]
async fn rtm_010_an_unreadable_or_unboundable_window_is_unreadable() {
    // contract: RTM-010
    let x = ExecWorld::new();
    let reader = Arc::new(LedgerReader::new(FakeLedger::new()));
    reader.set_down(true);
    let mut deps = x.w.deps.clone();
    deps.ledger_read = reader;
    let agent = AgentId::from_ulid(ulid::Ulid::from_parts(5, 5));
    let sbx = SandboxId::new("sbx").unwrap();
    let at = TimestampMs::from_millis(1_000);
    assert_eq!(
        resolve(&deps, agent, &sbx, at, Correctable::Update).await,
        Resolved::Unreadable
    );
    // An op time that cannot be bounded is never read as "nothing".
    let max = TimestampMs::from_millis(i64::MAX);
    assert_eq!(
        resolve(&deps, agent, &sbx, max, Correctable::Update).await,
        Resolved::Unreadable
    );
}
