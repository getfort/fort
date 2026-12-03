//! `loss` entries (design/04 §2.5): OpenShell's gap records, and the records Fort rejected,
//! merged per (origin, sandbox, cause) within one request (D2). Loss entries are never deduped
//! (D3): a retried request can repeat one, which overstates loss and never hides it.

use std::collections::HashMap;

use fort_core::TimestampMs;
use fort_core::ids::SandboxId;
use fort_core::ledger::payload::{EntryBody, LossCause, LossPayload, LossSource, OcsfOrigin};
use fort_core::ledger::{Actor, Hash32, LedgerError, LedgerRecord, U53};
use fort_core::runtime::SandboxIndex;

use super::routing::route_loss;

/// One rejected record, at its position in the request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Rejected {
    /// Its index in the request.
    pub(crate) at: usize,
    pub(crate) origin: OcsfOrigin,
    pub(crate) sandbox_id: Option<SandboxId>,
    pub(crate) cause: LossCause,
    /// SHA-256 of its body.
    pub(crate) sample: Hash32,
}

/// The rejected records of one group, counted exactly.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Merged {
    /// The index of the group's first record: where its entry is placed.
    pub(crate) at: usize,
    pub(crate) origin: OcsfOrigin,
    pub(crate) sandbox_id: Option<SandboxId>,
    pub(crate) cause: LossCause,
    /// How many records the group holds.
    pub(crate) dropped: u64,
    /// The first record's sample.
    pub(crate) sample: Hash32,
}

/// Groups `items` by (origin, sandbox, cause), in order of first appearance: every rejected
/// record is counted in exactly one group, and none twice.
pub(crate) fn merge(items: &[Rejected]) -> Vec<Merged> {
    let mut groups: Vec<Merged> = Vec::new();
    let mut by_key: HashMap<(OcsfOrigin, Option<&SandboxId>, LossCause), usize> = HashMap::new();
    for r in items {
        let key = (r.origin, r.sandbox_id.as_ref(), r.cause);
        if let Some(g) = by_key.get(&key).and_then(|i| groups.get_mut(*i)) {
            g.dropped = g.dropped.saturating_add(1);
            g.at = g.at.min(r.at);
            continue;
        }
        by_key.insert(key, groups.len());
        groups.push(Merged {
            at: r.at,
            origin: r.origin,
            sandbox_id: r.sandbox_id.clone(),
            cause: r.cause,
            dropped: 1,
            sample: r.sample,
        });
    }
    groups
}

/// A gap record (`openshell.ocsf.gap`): OpenShell's own count, exactly as reported.
pub(crate) struct Gap<'a> {
    pub(crate) origin: OcsfOrigin,
    pub(crate) sandbox_id: Option<&'a SandboxId>,
    pub(crate) gateway_name: Option<&'a String>,
    pub(crate) dropped: U53,
    pub(crate) since_unix_ms: Option<U53>,
}

/// The `loss` entry of a gap: `openshell_otlp`, `openshell_reported`, by the runtime.
pub(crate) fn gap_record(
    index: &SandboxIndex,
    gap: &Gap<'_>,
    ts: TimestampMs,
) -> Result<LedgerRecord, LedgerError> {
    let payload = LossPayload {
        source: LossSource::OpenshellOtlp,
        cause: LossCause::OpenshellReported,
        origin: Some(gap.origin),
        sandbox_id: gap.sandbox_id.map(|s| s.as_str().to_owned()),
        gateway_name: gap.gateway_name.cloned(),
        dropped: gap.dropped,
        since_unix_ms: gap.since_unix_ms,
        sample_sha256: None,
    };
    let stream = route_loss(index, gap.origin, gap.sandbox_id);
    LedgerRecord::new(
        stream,
        ts,
        Actor::Runtime {},
        None,
        EntryBody::Loss(payload),
        None,
    )
}

/// The `loss` entry of a merged group: `fort_ingest`, by fortd, with the first sample.
pub(crate) fn merged_record(
    index: &SandboxIndex,
    m: &Merged,
    ts: TimestampMs,
) -> Result<LedgerRecord, LedgerError> {
    let dropped = U53::new(m.dropped).map_err(|_| LedgerError::Invalid("loss count too large"))?;
    let payload = LossPayload {
        source: LossSource::FortIngest,
        cause: m.cause,
        origin: Some(m.origin),
        sandbox_id: m.sandbox_id.as_ref().map(|s| s.as_str().to_owned()),
        gateway_name: None,
        dropped,
        since_unix_ms: None,
        sample_sha256: Some(m.sample),
    };
    let stream = route_loss(index, m.origin, m.sandbox_id.as_ref());
    LedgerRecord::new(
        stream,
        ts,
        Actor::System {},
        None,
        EntryBody::Loss(payload),
        None,
    )
}

#[cfg(test)]
#[path = "loss_tests.rs"]
mod tests;
