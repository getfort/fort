//! The records one request becomes (impl-plan steps 4 and 6): `ocsf` entries for its claimed
//! records, `loss` entries for its gaps and its rejected records (merged, D2), in request order,
//! and the job's full byte charge (D11).

use std::collections::HashSet;
use std::sync::atomic::Ordering;

use fort_core::TimestampMs;
use fort_core::ids::SandboxId;
use fort_core::ledger::payload::{EntryBody, LossCause, OcsfOrigin, OcsfPayload};
use fort_core::ledger::{
    Actor, Hash32, IngestError, IngestItem, LedgerError, LedgerRecord, OcsfRecord, StreamRef,
};
use fort_core::provider::ProviderHostLookup;
use fort_core::runtime::SandboxIndex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::IngestCounters;
use super::dedupe::ClaimGuard;
use super::loss::{self, Gap, Rejected};
use super::routing::route;
use super::summary::{fill_provider, summarize};

/// What each `ocsf` record is charged besides its body, and each `loss` record in all.
pub(crate) const RECORD_CHARGE: u64 = 512;

/// Builds an `ocsf` record. A seam, so a unit test can make `LedgerRecord::new` refuse one:
/// no input reaches that refusal for an `ocsf` record whose `loss` record would be accepted.
pub(crate) type MakeOcsf =
    fn(StreamRef, TimestampMs, OcsfPayload) -> Result<LedgerRecord, LedgerError>;

/// The checked `ocsf` record, written by the runtime.
pub(crate) fn make_ocsf(
    stream: StreamRef,
    ts: TimestampMs,
    payload: OcsfPayload,
) -> Result<LedgerRecord, LedgerError> {
    LedgerRecord::new(
        stream,
        ts,
        Actor::Runtime {},
        None,
        EntryBody::Ocsf(payload),
        None,
    )
}

/// What building a request's records needs.
pub(crate) struct Ctx<'a> {
    pub(crate) index: &'a SandboxIndex,
    pub(crate) ts: TimestampMs,
    pub(crate) max_body_bytes: usize,
    pub(crate) make: MakeOcsf,
    pub(crate) counters: &'a IngestCounters,
    pub(crate) provider_hosts: Option<&'a dyn ProviderHostLookup>,
}

/// One claimed record's `ocsf` entry.
struct OcsfEntry {
    at: usize,
    uid: String,
    origin: OcsfOrigin,
    sandbox_id: Option<SandboxId>,
    body_len: u64,
    sample: Hash32,
    record: LedgerRecord,
}

/// A request's records before assembly.
#[derive(Default)]
pub(crate) struct JobPlan {
    ocsf: Vec<OcsfEntry>,
    gaps: Vec<(usize, LedgerRecord)>,
    rejected: Vec<Rejected>,
}

/// The job's records in request order, and its charge.
pub(crate) struct Assembled {
    pub(crate) records: Vec<LedgerRecord>,
    /// The full charge: body + 512 per `ocsf` record, 512 per `loss` record; never reduced.
    pub(crate) charge: u64,
    /// `loss` records among `records`.
    pub(crate) loss: u64,
}

/// A `loss` record that cannot be built is a bug: the whole request fails, retried.
fn bug(_: LedgerError) -> IngestError {
    tracing::error!("OTLP ingest could not build a loss entry; request refused");
    IngestError::Unavailable
}

impl JobPlan {
    /// Step 4: every item, in order. A claimed `Ocsf` item becomes an entry or, if it cannot,
    /// a rejected record whose claim is released; an unclaimed one (a duplicate) is skipped.
    pub(crate) fn build(
        items: Vec<IngestItem>,
        fresh: &HashSet<String>,
        guard: &mut ClaimGuard,
        cx: &Ctx<'_>,
    ) -> Result<Self, IngestError> {
        let mut plan = Self::default();
        for (at, item) in items.into_iter().enumerate() {
            match item {
                IngestItem::Ocsf(r) if fresh.contains(&r.metadata_uid) => {
                    plan.add_ocsf(at, r, guard, cx);
                }
                IngestItem::Ocsf(_) => {}
                IngestItem::Gap {
                    origin,
                    sandbox_id,
                    gateway_name,
                    dropped,
                    since_unix_ms,
                } => {
                    let gap = Gap {
                        origin,
                        sandbox_id: sandbox_id.as_ref(),
                        gateway_name: gateway_name.as_ref(),
                        dropped,
                        since_unix_ms,
                    };
                    let rec = loss::gap_record(cx.index, &gap, cx.ts).map_err(bug)?;
                    plan.gaps.push((at, rec));
                }
                IngestItem::Rejected {
                    origin,
                    sandbox_id,
                    cause,
                    sample_sha256,
                } => plan.rejected.push(Rejected {
                    at,
                    origin,
                    sandbox_id,
                    cause,
                    sample: sample_sha256,
                }),
            }
        }
        Ok(plan)
    }

    fn add_ocsf(&mut self, at: usize, r: OcsfRecord, guard: &mut ClaimGuard, cx: &Ctx<'_>) {
        let sample = Hash32::from_bytes(Sha256::digest(r.body.0.as_bytes()).into());
        let body_len = u64::try_from(r.body.0.len()).unwrap_or(u64::MAX);
        let (uid, origin, sandbox_id) = (r.metadata_uid.clone(), r.origin, r.sandbox_id.clone());
        match ocsf_record(r, sample, cx) {
            Ok(record) => self.ocsf.push(OcsfEntry {
                at,
                uid,
                origin,
                sandbox_id,
                body_len,
                sample,
                record,
            }),
            Err(cause) => {
                guard.release(&uid);
                self.rejected.push(Rejected {
                    at,
                    origin,
                    sandbox_id,
                    cause,
                    sample,
                });
            }
        }
    }

    /// Step 6's conversion: every `ocsf` entry becomes an `oversized` rejected record, its claim
    /// released, so the uid is not marked seen and a smaller resend is still stored. The next
    /// [`Self::assemble`] merges them with the request's own rejected records.
    pub(crate) fn convert_to_loss(&mut self, guard: &mut ClaimGuard) {
        for e in self.ocsf.drain(..) {
            guard.release(&e.uid);
            self.rejected.push(Rejected {
                at: e.at,
                origin: e.origin,
                sandbox_id: e.sandbox_id,
                cause: LossCause::Oversized,
                sample: e.sample,
            });
        }
        self.rejected.sort_by_key(|r| r.at);
    }

    /// Nothing to record: every item was a duplicate.
    pub(crate) fn is_empty(&self) -> bool {
        self.ocsf.is_empty() && self.gaps.is_empty() && self.rejected.is_empty()
    }

    /// Rejected records in the plan (each counted once in a merged `loss` entry).
    pub(crate) fn rejected_count(&self) -> usize {
        self.rejected.len()
    }

    /// The full charge (D11): body + 512 per `ocsf` record, 512 per `loss` record (gaps and
    /// merged groups); never reduced.
    pub(crate) fn charge(&self) -> u64 {
        let ocsf = self.ocsf.iter().fold(0u64, |acc, e| {
            acc.saturating_add(e.body_len.saturating_add(RECORD_CHARGE))
        });
        let loss = self
            .gaps
            .len()
            .saturating_add(loss::merge(&self.rejected).len());
        let loss = u64::try_from(loss).unwrap_or(u64::MAX);
        ocsf.saturating_add(loss.saturating_mul(RECORD_CHARGE))
    }

    /// The records in request order (each merged entry where its group's first record was).
    pub(crate) fn assemble(
        self,
        index: &SandboxIndex,
        ts: TimestampMs,
    ) -> Result<Assembled, IngestError> {
        let charge = self.charge();
        let mut placed: Vec<(usize, LedgerRecord)> = Vec::new();
        for m in loss::merge(&self.rejected) {
            placed.push((m.at, loss::merged_record(index, &m, ts).map_err(bug)?));
        }
        placed.extend(self.gaps);
        let loss = u64::try_from(placed.len()).unwrap_or(u64::MAX);
        placed.extend(self.ocsf.into_iter().map(|e| (e.at, e.record)));
        placed.sort_by_key(|(at, _)| *at);
        Ok(Assembled {
            records: placed.into_iter().map(|(_, r)| r).collect(),
            charge,
            loss,
        })
    }
}

/// The routed `ocsf` record of `r`, or why it must become loss instead.
fn ocsf_record(r: OcsfRecord, sample: Hash32, cx: &Ctx<'_>) -> Result<LedgerRecord, LossCause> {
    // The mapper checked both; checked again, defensively.
    if r.body.0.len() > cx.max_body_bytes {
        return Err(LossCause::Oversized);
    }
    let Ok(parsed @ Value::Object(_)) = serde_json::from_str::<Value>(&r.body.0) else {
        return Err(LossCause::Malformed);
    };
    let to = route(
        cx.index,
        r.sandbox_id.as_ref(),
        r.sandbox_name.as_deref(),
        r.sandbox_id_source,
    );
    if to.unknown {
        cx.counters.unknown_sandbox.fetch_add(1, Ordering::Relaxed);
        let sandbox = r.sandbox_id.as_ref().map(SandboxId::as_str);
        tracing::warn!(
            sandbox_id = sandbox,
            "OCSF event from an unknown sandbox, filed on gateway"
        );
    }
    let mut summary = summarize(&parsed);
    fill_provider(&mut summary, &to.stream, cx.provider_hosts);
    let payload = OcsfPayload {
        origin: r.origin,
        routing: to.routing,
        sandbox_id: r.sandbox_id.map(String::from),
        metadata_uid: r.metadata_uid,
        class_uid: r.class_uid,
        activity_id: r.activity_id,
        severity_id: r.severity_id,
        time_ms: r.time_ms,
        observed_ms: r.observed_ms,
        summary,
        body: r.body,
        body_sha256: sample,
    };
    (cx.make)(to.stream, cx.ts, payload).map_err(|_| LossCause::Malformed)
}

#[cfg(test)]
#[path = "provider_tests.rs"]
mod provider_tests;
