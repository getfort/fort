//! `LedgerRepo::query` (design/04 §2.9). The fake derives `approval_id`, `reason_code` and
//! `call_hash` the way the `entries` query columns describe; the OCSF class and provider
//! filters need M06c's derivation and are `NotImplemented` here.

use std::fmt::Write as _;

use fort_core::ApprovalId;
use fort_core::ledger::{Hash32, SealedEntry};
use fort_store::StoreError;
use fort_store::types::{EntryPage, EntryQuery, MAX_ENTRY_PAGE};
use serde_json::Value;

use super::{LedgerTables, paged_by, ts_key, ts_key_desc};

/// `EntryQuery::limit` when the caller leaves it 0.
const DEFAULT_ENTRY_PAGE: u32 = 100;

/// `decision.approval_ids[0]`, else `payload.approval_id`.
fn approval_of(e: &SealedEntry) -> Option<ApprovalId> {
    if let Some(id) = e
        .core
        .decision
        .as_ref()
        .and_then(|d| d.approval_ids.first())
    {
        return Some(*id);
    }
    let body = serde_json::to_value(&e.core.body).ok()?;
    let text = body.get("payload")?.get("approval_id")?.as_str()?;
    ApprovalId::parse_upper(text).ok()
}

/// `decision.call_hash`, else the first `tools/call` item's `call_hash` (a batch is found by
/// its first call), as the `entries.call_hash` column (R59).
fn call_hash_of(e: &SealedEntry) -> Option<Hash32> {
    if let Some(h) = e.core.decision.as_ref().and_then(|d| d.call_hash) {
        return Some(h);
    }
    let body = serde_json::to_value(&e.core.body).ok()?;
    body.get("payload")?
        .get("items")?
        .as_array()?
        .iter()
        .find(|i| i.get("method").and_then(Value::as_str) == Some("tools/call"))?
        .get("call_hash")?
        .as_str()?
        .parse()
        .ok()
}

fn matches(q: &EntryQuery, e: &SealedEntry) -> bool {
    let c = &e.core;
    let decision = c.decision.as_ref();
    q.streams.as_ref().is_none_or(|s| s.contains(&c.stream_id))
        && (q.kinds.is_empty() || q.kinds.contains(&c.body.kind()))
        && q.from.is_none_or(|t| c.ts >= t)
        && q.to.is_none_or(|t| c.ts < t)
        && q.from_seq.is_none_or(|s| c.seq >= s)
        && q.reason_code
            .as_ref()
            .is_none_or(|r| decision.and_then(|d| d.reason_code.as_ref()) == Some(r))
        && q.call_hash.is_none_or(|h| call_hash_of(e) == Some(h))
        && q.approval_id.is_none_or(|a| approval_of(e) == Some(a))
}

impl LedgerTables {
    pub(crate) fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        if q.ocsf_class_uid.is_some() || q.provider.is_some() {
            return Err(StoreError::NotImplemented);
        }
        if q.from_seq.is_some() && q.streams.as_ref().is_none_or(|s| s.len() != 1) {
            return Err(StoreError::Constraint("from_seq"));
        }
        let mut rows: Vec<(String, SealedEntry)> = self
            .entries
            .values()
            .map(|(e, _)| e)
            .filter(|e| matches(q, e))
            .map(|e| (order_key(e, q.descending), e.clone()))
            .collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        let limit = match q.limit {
            0 => DEFAULT_ENTRY_PAGE,
            n => n.min(MAX_ENTRY_PAGE),
        };
        let page = paged_by(
            rows,
            q.after.as_ref(),
            usize::try_from(limit).unwrap_or(usize::MAX),
        )?;
        Ok(EntryPage {
            entries: page.items,
            next: page.next,
        })
    }
}

/// A key that sorts by `(ts, stream, seq)`, ascending or descending.
fn order_key(e: &SealedEntry, descending: bool) -> String {
    let (c, seq) = (&e.core, e.core.seq.get());
    if !descending {
        return format!("{}/{}/{seq:020}", ts_key(c.ts), c.stream_id.as_str());
    }
    // Each byte inverted, then a terminator above every inverted byte, so a stream id sorts
    // after every longer id it prefixes.
    let stream = c
        .stream_id
        .as_str()
        .bytes()
        .fold(String::new(), |mut out, b| {
            let _ = write!(out, "{:02x}", 255 - b);
            out
        });
    format!("{}/{stream}ff/{:020}", ts_key_desc(c.ts), u64::MAX - seq)
}
