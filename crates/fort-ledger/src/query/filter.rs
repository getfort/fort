//! A [`QueryFilter`] as the store's query, and the same filter applied to one entry in memory
//! (the single-stream path reads by seq, design/04 §3.11). The derived filters read the entry's
//! own bytes exactly as `ledger.db`'s query columns are derived from them (design/15 §2.3).

use fort_core::ledger::{Hash32, SealedEntry};
use fort_store::types::{EntryQuery, PageToken};
use serde_json::Value;

use super::QueryFilter;

/// The store's query for `q`'s streams, from `after`, at most `limit` entries.
pub(super) fn entry_query(q: &QueryFilter, after: Option<PageToken>, limit: u32) -> EntryQuery {
    EntryQuery {
        streams: Some(q.streams.clone()),
        kinds: q.kinds.clone(),
        from: q.from,
        to: q.to,
        from_seq: None,
        reason_code: q.reason_code.clone(),
        approval_id: q.approval_id,
        call_hash: q.call_hash,
        ocsf_class_uid: q.ocsf_class_uid,
        provider: q.provider.clone(),
        descending: q.descending,
        limit,
        after,
    }
}

/// Whether `e` passes every set filter but the streams.
pub(super) fn matches(q: &QueryFilter, e: &SealedEntry) -> bool {
    let c = &e.core;
    let plain = (q.kinds.is_empty() || q.kinds.contains(&c.body.kind()))
        && q.from.is_none_or(|t| c.ts >= t)
        && q.to.is_none_or(|t| c.ts < t)
        && q.from_seq.is_none_or(|s| c.seq >= s);
    let derived = q.reason_code.is_some()
        || q.approval_id.is_some()
        || q.call_hash.is_some()
        || q.ocsf_class_uid.is_some()
        || q.provider.is_some();
    plain && (!derived || derived_match(q, &e.jcs))
}

/// `approval_id`: `decision.approval_ids[0]`, else `payload.approval_id`; `call_hash`:
/// `decision.call_hash`, else the first `tools/call` item's; the OCSF class and provider of an
/// `ocsf` entry. Bytes that do not parse match nothing.
fn derived_match(q: &QueryFilter, jcs: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(jcs) else {
        return false;
    };
    let text = |p: &str| v.pointer(p).and_then(Value::as_str);
    let item_call = v
        .pointer("/payload/items")
        .and_then(Value::as_array)
        .and_then(|items| {
            items
                .iter()
                .find(|i| i.get("method").and_then(Value::as_str) == Some("tools/call"))
                .and_then(|i| i.get("call_hash")?.as_str())
        });
    let call = text("/decision/call_hash")
        .or(item_call)
        .and_then(|h| h.parse::<Hash32>().ok());
    let approval = text("/decision/approval_ids/0").or_else(|| text("/payload/approval_id"));
    let ocsf = text("/kind") == Some("ocsf");
    let class = v.pointer("/payload/class_uid").and_then(Value::as_i64);
    q.reason_code
        .as_ref()
        .is_none_or(|r| text("/decision/reason_code") == Some(r.as_str()))
        && q.approval_id
            .is_none_or(|a| approval == Some(a.to_string().as_str()))
        && q.call_hash.is_none_or(|h| call == Some(h))
        && q.ocsf_class_uid
            .is_none_or(|k| ocsf && class == Some(i64::from(k)))
        && q.provider
            .as_deref()
            .is_none_or(|p| ocsf && text("/payload/summary/provider") == Some(p))
}
