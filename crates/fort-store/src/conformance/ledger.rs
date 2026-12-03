//! `LedgerRepo`: per-stream `seq` is gapless and chained (LED-001, LED-010), and a drained
//! outbox fact is appended once (`entries_source_ref`, LED-017).

use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared};
use fort_core::ledger::{
    Actor, ENTRY_VERSION, EntryCore, Hash32, SealedEntry, Seq, SourceRef, StreamId, ts,
};
use serde_json::json;

use super::fixtures::{T0, at};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::LedgerRepo;
use crate::types::{AppendBatch, EntryQuery};

/// Runs every `LedgerRepo` case, each on a fresh store.
pub async fn run<S: LedgerRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    seq_is_gapless(&fresh().await).await?;
    query_orders_by_time_across_a_clock_step(&fresh().await).await?;
    stored_source_refs_are_skipped(&fresh().await).await?;
    query_finds_item_call_hashes(&fresh().await).await
}

/// System-stream entry `seq` whose hash is `[seq; 32]`, chained to `prev`.
pub(super) fn entry(seq: u8, prev: u8, case: &'static str) -> Result<SealedEntry, Failure> {
    entry_at(seq, prev, i64::from(seq), case)
}

/// [`entry`] recorded `ts_offset` ms after `T0`.
fn entry_at(seq: u8, prev: u8, ts_offset: i64, case: &'static str) -> Result<SealedEntry, Failure> {
    let core = EntryCore {
        v: ENTRY_VERSION,
        payload_version: 1,
        stream_id: StreamId::new("system").ctx(case)?,
        seq: Seq::new(u64::from(seq)).ctx(case)?,
        ts: at(T0 + ts_offset),
        prev_hash: Hash32::from_bytes([prev; 32]),
        actor: Actor::System {},
        decision: None,
        body: EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {}),
    };
    Ok(SealedEntry {
        jcs: serde_jcs::to_vec(&core).ctx(case)?,
        core,
        hash: Hash32::from_bytes([seq; 32]),
    })
}

fn batch(entries: Vec<(SealedEntry, Option<SourceRef>)>) -> AppendBatch {
    AppendBatch {
        entries,
        ..AppendBatch::default()
    }
}

async fn head(
    s: &impl LedgerRepo,
    case: &'static str,
) -> Result<Option<(Option<Seq>, Hash32)>, Failure> {
    Ok(s.heads()
        .await
        .ctx(case)?
        .into_iter()
        .next()
        .map(|h| (h.seq, h.hash)))
}

async fn seq_is_gapless(s: &impl LedgerRepo) -> Outcome {
    const CASE: &str = "ledger_seq_is_gapless";
    let first = batch(vec![(entry(1, 0, CASE)?, None), (entry(2, 1, CASE)?, None)]);
    check_eq(
        CASE,
        "appended",
        &s.append_batch(&first).await.ctx(CASE)?.appended,
        &2,
    )?;
    let at_two = head(s, CASE).await?;
    check_eq(
        CASE,
        "head",
        &at_two,
        &Some((Some(Seq::new(2).ctx(CASE)?), Hash32::from_bytes([2; 32]))),
    )?;
    let gapless = Err(StoreError::Constraint("entries_gapless"));
    for (what, e) in [
        ("seq gap", entry(4, 2, CASE)?),
        ("broken chain", entry(3, 9, CASE)?),
    ] {
        let got = s
            .append_batch(&batch(vec![(e, None)]))
            .await
            .map(|o| o.appended);
        check_eq(CASE, what, &got, &gapless)?;
        check_eq(
            CASE,
            &format!("{what}: head after"),
            &head(s, CASE).await?,
            &at_two,
        )?;
    }
    s.append_batch(&batch(vec![(entry(3, 2, CASE)?, None)]))
        .await
        .ctx(CASE)?;
    let stream = StreamId::new("system").ctx(CASE)?;
    let range = s
        .range(&stream, Seq::new(1).ctx(CASE)?, Seq::new(3).ctx(CASE)?)
        .await
        .ctx(CASE)?;
    let want: Vec<SealedEntry> = [(1, 0), (2, 1), (3, 2)]
        .into_iter()
        .map(|(n, p)| entry(n, p, CASE))
        .collect::<Result<_, _>>()?;
    check_eq(CASE, "range", &range, &want)?;
    query_scopes_streams(s, &want).await
}

/// `LedgerRepo::query` orders by `(ts, stream, seq)` for every call, a single stream included:
/// after a clock step back, the entry recorded after the step lists first. `range` is `seq`
/// order. (The API's single-stream `QueryLedger` reads by `seq` instead: design/04 §3.11.)
async fn query_orders_by_time_across_a_clock_step(s: &impl LedgerRepo) -> Outcome {
    const CASE: &str = "ledger_query_orders_by_time_across_a_clock_step";
    // Seq 2 was recorded after the clock stepped back: it is the earliest by time.
    let entries = [(1, 0, 10), (2, 1, 5), (3, 2, 20)]
        .into_iter()
        .map(|(n, p, t)| Ok((entry_at(n, p, t, CASE)?, None)))
        .collect::<Result<Vec<_>, Failure>>()?;
    s.append_batch(&batch(entries)).await.ctx(CASE)?;
    let stream = StreamId::new("system").ctx(CASE)?;
    let mut q = EntryQuery {
        streams: Some(vec![stream.clone()]),
        limit: 100,
        ..EntryQuery::default()
    };
    let seqs = |p: &crate::types::EntryPage| p.entries.iter().map(|e| e.core.seq.get()).collect();
    let by_time: Vec<u64> = seqs(&s.query(&q).await.ctx(CASE)?);
    check_eq(CASE, "ascending", &by_time, &vec![2, 1, 3])?;
    q.descending = true;
    let down: Vec<u64> = seqs(&s.query(&q).await.ctx(CASE)?);
    check_eq(CASE, "descending", &down, &vec![3, 1, 2])?;
    // One entry at a time, through the page tokens, visits the same order and ends.
    q.descending = false;
    q.limit = 1;
    let mut walked = Vec::new();
    for _ in 0..4 {
        let page = s.query(&q).await.ctx(CASE)?;
        walked.extend(seqs(&page));
        match page.next {
            Some(next) => q.after = Some(next),
            None => break,
        }
    }
    check_eq(CASE, "paged", &walked, &vec![2, 1, 3])?;
    let range = s
        .range(&stream, Seq::new(1).ctx(CASE)?, Seq::new(3).ctx(CASE)?)
        .await
        .ctx(CASE)?;
    let in_seq: Vec<u64> = range.iter().map(|e| e.core.seq.get()).collect();
    check_eq(CASE, "range", &in_seq, &vec![1, 2, 3])
}

/// An empty stream list matches nothing; only `None` means every stream.
async fn query_scopes_streams(s: &impl LedgerRepo, all: &[SealedEntry]) -> Outcome {
    const CASE: &str = "ledger_query_scopes_streams";
    let mut q = EntryQuery {
        streams: Some(vec![]),
        limit: 100,
        ..EntryQuery::default()
    };
    check_eq(
        CASE,
        "query of no streams",
        &s.query(&q).await.ctx(CASE)?.entries.len(),
        &0,
    )?;
    q.streams = None;
    check_eq(
        CASE,
        "query of every stream",
        &s.query(&q).await.ctx(CASE)?.entries.as_slice(),
        &all,
    )
}

async fn stored_source_refs_are_skipped(s: &impl LedgerRepo) -> Outcome {
    const CASE: &str = "led_017_source_ref_skipped";
    let source = SourceRef::new("outbox:01JBB3X7K2M9Q4R8S6T0V1W2Y3").ctx(CASE)?;
    let once = batch(vec![(entry(1, 0, CASE)?, Some(source.clone()))]);
    s.append_batch(&once).await.ctx(CASE)?;
    let again = batch(vec![(entry(2, 1, CASE)?, Some(source.clone()))]);
    let out = s.append_batch(&again).await.ctx(CASE)?;
    check_eq(
        CASE,
        "re-drain",
        &(out.appended, out.skipped),
        &(0, vec![source]),
    )?;
    let want = Some((Some(Seq::new(1).ctx(CASE)?), Hash32::from_bytes([1; 32])));
    check_eq(
        CASE,
        "head after the re-drain",
        &head(s, CASE).await?,
        &want,
    )
}

/// `tool_call_decided` entry `seq` on one agent stream, hash `[seq; 32]` chained to `prev`: its
/// one `tools/call` item has call hash `[item; 32]`, its decision `[decided; 32]` if given.
fn decided(
    seq: u8,
    prev: u8,
    decided: Option<u8>,
    item: u8,
    case: &'static str,
) -> Result<SealedEntry, Failure> {
    let hex = |b: u8| Hash32::from_bytes([b; 32]).to_string();
    let server = json!({"host": "h", "path": "/tools/ops/mcp", "port": 7450, "scheme": "http"});
    let call = json!({"arguments": {"namespace": "prod"}, "tool": "delete_namespace",
        "server": server});
    let mut decision = json!({"bundle_hash": hex(0xaa), "engine_id": "cedar@4.14.0",
        "layer": "fort_gate", "reason_code": "arc_deny_no_delete",
        "rule_ids": ["ops.deny-delete"], "verdict": "deny"});
    if let (Some(h), Some(d)) = (decided, decision.as_object_mut()) {
        d.insert("call_hash".to_owned(), json!(hex(h)));
    }
    let core = json!({"v": 1, "payload_version": 1,
        "stream_id": "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C", "seq": seq,
        "ts": ts::format(at(T0 + i64::from(seq))).ctx(case)?, "prev_hash": hex(prev),
        "actor": {"kind": "agent", "agent_id": "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C", "generation": 3,
                  "sandbox_id": "sbx-1"},
        "decision": decision, "kind": "tool_call_decided",
        "payload": {"batch": false, "decision_id": "01JB2K70000000000000000D01",
            "deployment_bundle_hash": hex(0xaa), "http_method": "POST", "latency_us": 840,
            "mcp_revision": "2025-11-25", "request_id": "r-1", "sandbox_id": "sbx-1",
            "server": server, "transport": "post",
            "items": [{"call": call, "call_bytes": 140, "call_hash": hex(item), "index": 0,
                "kind": "call", "method": "tools/call", "reason_code": "arc_deny_no_delete",
                "rule_ids": ["ops.deny-delete"], "tool": "delete_namespace", "verdict": "deny"}]}});
    let core: EntryCore = serde_json::from_value(core).ctx(case)?;
    Ok(SealedEntry {
        jcs: serde_jcs::to_vec(&core).ctx(case)?,
        core,
        hash: Hash32::from_bytes([seq; 32]),
    })
}

/// `EntryQuery::call_hash` matches `decision.call_hash`, else the first `tools/call` item's
/// (the `entries.call_hash` column, R59): an entry whose hash is only in its item is found.
async fn query_finds_item_call_hashes(s: &impl LedgerRepo) -> Outcome {
    const CASE: &str = "ledger_query_finds_item_call_hashes";
    let only_item = decided(1, 0, None, 0xcc, CASE)?;
    let both = decided(2, 1, Some(0xee), 0xdd, CASE)?;
    s.append_batch(&batch(vec![(only_item, None), (both, None)]))
        .await
        .ctx(CASE)?;
    for (what, hash, want) in [
        ("hash only in the item", 0xcc, vec![1]),
        ("decision hash", 0xee, vec![2]),
        ("item hash behind a decision hash", 0xdd, vec![]),
    ] {
        let q = EntryQuery {
            call_hash: Some(Hash32::from_bytes([hash; 32])),
            limit: 100,
            ..EntryQuery::default()
        };
        let page = s.query(&q).await.ctx(CASE)?;
        let seqs: Vec<u64> = page.entries.iter().map(|e| e.core.seq.get()).collect();
        check_eq(CASE, what, &seqs, &want)?;
    }
    Ok(())
}
