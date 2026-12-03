//! SPA-304: `LedgerRepo::query` seeks the index of its most selective filter, and pages
//! correctly past the first page in both directions, across time bounds and across more than
//! one (stream × kind) slice.
#![allow(
    clippy::disallowed_methods,
    reason = "the plan check runs EXPLAIN QUERY PLAN with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_core::ledger::payload::EntryKind;
use fort_core::ledger::{EntryCore, Hash32, SealedEntry, StreamId};
use fort_core::{ApprovalId, ReasonCode};
use fort_store::repos::LedgerRepo;
use fort_store::sqlite::{Db, SqliteDb, SqliteLedger, SqliteOptions};
use fort_store::types::{AppendBatch, EntryQuery, TimestampMs};
use serde_json::{Value, json};
use sqlx::migrate::Migrator;
use sqlx::{Row as _, SqlitePool};

static LEDGER: Migrator = sqlx::migrate!("migrations/ledger");

const SYSTEM: &str = "system";
const AGENT: &str = "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";
const GATEWAY: &str = "gateway";
const T0: i64 = 1_700_000_000_000;
const APPROVAL: &str = "01JB2K70000000000000000002";
const REASON: &str = "arc_deny_no_delete";

struct Harness {
    repo: SqliteLedger,
    raw: SqlitePool,
    dir: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn harness() -> Harness {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fort-spa304-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ledger.db");
    let db = SqliteDb::open(Db::Ledger, &path, &SqliteOptions::default())
        .await
        .unwrap();
    let raw = SqlitePool::connect(&format!("sqlite:{}", path.display()))
        .await
        .unwrap();
    LEDGER.run(&raw).await.unwrap();
    let repo = SqliteLedger::new(Arc::new(db)).unwrap();
    Harness { repo, raw, dir }
}

fn hex(b: u8) -> String {
    format!("{b:02x}").repeat(32)
}

fn ts(ms: i64) -> String {
    fort_core::ledger::ts::format(TimestampMs::from_millis(ms)).unwrap()
}

/// Entry `n` of `stream` at `T0 + n`, hash `[base + n; 32]`, chained to the one before.
fn entry(stream: &str, base: u8, n: u8, kind: &str, payload: &Value, more: &Value) -> SealedEntry {
    let mut core = json!({"v": 1, "payload_version": 1, "stream_id": stream, "seq": n,
        "ts": ts(T0 + i64::from(n)), "prev_hash": hex(if n == 1 { 0 } else { base + n - 1 }),
        "kind": kind, "payload": payload});
    for (k, v) in more.as_object().unwrap() {
        core[k] = v.clone();
    }
    let core: EntryCore = serde_json::from_value(core).unwrap();
    SealedEntry {
        jcs: serde_jcs::to_vec(&core).unwrap(),
        core,
        hash: Hash32::from_bytes([base + n; 32]),
    }
}

/// Six entries on each of three streams, sharing timestamps: `system` (one kind), the agent
/// (odd seqs decided with a reason and call hash `[0xcc; 32]`, even seqs one expired approval)
/// and `gateway` (OCSF class 4001).
fn entries() -> Vec<SealedEntry> {
    let server = json!({"host": "h", "path": "/tools/ops/mcp", "port": 7450, "scheme": "http"});
    let call = json!({"arguments": {}, "tool": "delete_namespace", "server": server});
    let agent =
        &json!({"kind": "agent", "agent_id": &AGENT[6..], "generation": 3, "sandbox_id": "s"});
    let mut out = Vec::new();
    for n in 1..=6_u8 {
        out.push(entry(
            SYSTEM,
            0,
            n,
            "global_policy_cleared",
            &json!({}),
            &json!({"actor": {"kind": "system"}}),
        ));
        out.push(if n % 2 == 1 {
            entry(
                AGENT,
                0x40,
                n,
                "tool_call_decided",
                &json!({"batch": false, "decision_id": "01JB2K70000000000000000D01",
                    "http_method": "POST", "latency_us": 1, "request_id": "r", "sandbox_id": "s",
                    "server": server, "transport": "post",
                    "items": [{"call": call, "call_bytes": 2, "call_hash": hex(0xcc), "index": 0,
                        "kind": "call", "method": "tools/call", "reason_code": REASON,
                        "rule_ids": ["r"], "tool": "delete_namespace", "verdict": "deny"}]}),
                &json!({"actor": agent, "decision": {"bundle_hash": hex(0xaa),
                    "engine_id": "cedar@4.14.0", "layer": "fort_gate", "reason_code": REASON,
                    "rule_ids": ["r"], "verdict": "deny"}}),
            )
        } else {
            entry(
                AGENT,
                0x40,
                n,
                "approval_expired",
                &json!({"approval_id": APPROVAL, "expired_at": ts(T0 + i64::from(n))}),
                &json!({"actor": {"kind": "system"}}),
            )
        });
        out.push(entry(
            GATEWAY,
            0x80,
            n,
            "ocsf",
            &json!({"origin": "gateway", "routing": "unknown_sandbox", "metadata_uid": "u",
                "class_uid": 4001, "activity_id": 6, "severity_id": 1, "time_ms": T0,
                "observed_ms": T0, "summary": {"provider": "anthropic"}, "body": "{}",
                "body_sha256": hex(0x33)}),
            &json!({"actor": {"kind": "runtime"}}),
        ));
    }
    out
}

async fn loaded() -> Harness {
    let h = harness().await;
    let batch = AppendBatch {
        entries: entries().into_iter().map(|e| (e, None)).collect(),
        ..AppendBatch::default()
    };
    h.repo.append_batch(&batch).await.unwrap();
    h
}

type Id = (String, u64);

/// Every page of `q` at `limit` 2, concatenated, and how many pages it took.
async fn paged(h: &Harness, q: &EntryQuery) -> (Vec<Id>, usize) {
    let mut page = EntryQuery {
        limit: 2,
        after: None,
        ..q.clone()
    };
    let (mut seen, mut pages) = (Vec::new(), 0);
    loop {
        let p = h.repo.query(&page).await.unwrap();
        pages += 1;
        seen.extend(
            p.entries
                .iter()
                .map(|e| (e.core.stream_id.as_str().to_owned(), e.core.seq.get())),
        );
        match p.next {
            Some(next) => page.after = Some(next),
            None => return (seen, pages),
        }
    }
}

/// The entries `keep` selects, in `(ts, stream, seq)` order (reversed if `descending`).
fn expected(keep: impl Fn(&SealedEntry) -> bool, descending: bool) -> Vec<Id> {
    let mut all: Vec<SealedEntry> = entries().into_iter().filter(|e| keep(e)).collect();
    all.sort_by_key(|e| {
        (
            e.core.ts,
            e.core.stream_id.as_str().to_owned(),
            e.core.seq.get(),
        )
    });
    if descending {
        all.reverse();
    }
    all.iter()
        .map(|e| (e.core.stream_id.as_str().to_owned(), e.core.seq.get()))
        .collect()
}

fn stream(s: &str) -> StreamId {
    StreamId::new(s).unwrap()
}

fn on(e: &SealedEntry, streams: &[&str]) -> bool {
    streams.contains(&e.core.stream_id.as_str())
}

fn odd_agent(e: &SealedEntry) -> bool {
    on(e, &[AGENT]) && e.core.seq.get() % 2 == 1
}

type Keep = Box<dyn Fn(&SealedEntry) -> bool>;

/// One query per index the slices seek, with the entries it selects.
fn cases() -> Vec<(&'static str, EntryQuery, Keep)> {
    let kinds = vec![EntryKind::GlobalPolicyCleared, EntryKind::ApprovalExpired];
    vec![
        (
            "every entry (entries_ts)",
            EntryQuery::default(),
            Box::new(|_| true),
        ),
        (
            "one stream (entries_stream_ts)",
            EntryQuery {
                streams: Some(vec![stream(AGENT)]),
                ..EntryQuery::default()
            },
            Box::new(|e| on(e, &[AGENT])),
        ),
        (
            "two streams × two kinds: four slices",
            EntryQuery {
                streams: Some(vec![stream(SYSTEM), stream(AGENT)]),
                kinds,
                ..EntryQuery::default()
            },
            Box::new(|e| on(e, &[SYSTEM]) || (on(e, &[AGENT]) && e.core.seq.get() % 2 == 0)),
        ),
        (
            "reason (entries_reason)",
            EntryQuery {
                reason_code: Some(ReasonCode::new(REASON).unwrap()),
                ..EntryQuery::default()
            },
            Box::new(odd_agent),
        ),
        (
            "call hash (entries_call)",
            EntryQuery {
                call_hash: Some(Hash32::from_bytes([0xcc; 32])),
                ..EntryQuery::default()
            },
            Box::new(odd_agent),
        ),
        (
            "approval (entries_approval)",
            EntryQuery {
                approval_id: Some(ApprovalId::parse_upper(APPROVAL).unwrap()),
                ..EntryQuery::default()
            },
            Box::new(|e| on(e, &[AGENT]) && e.core.seq.get() % 2 == 0),
        ),
        (
            "OCSF class (entries_class)",
            EntryQuery {
                ocsf_class_uid: Some(4001),
                ..EntryQuery::default()
            },
            Box::new(|e| on(e, &[GATEWAY])),
        ),
    ]
}

#[tokio::test]
async fn query_pages_every_index_both_directions() {
    let h = loaded().await;
    for (what, q, keep) in &cases() {
        for descending in [false, true] {
            let q = EntryQuery {
                descending,
                ..q.clone()
            };
            let (seen, pages) = paged(&h, &q).await;
            let want = expected(keep, descending);
            assert_eq!(seen, want, "{what}, descending {descending}");
            assert!(pages >= 2, "{what}: {pages} page(s)");
        }
    }
}

#[tokio::test]
async fn query_time_bounds_page_and_exclude_to() {
    let h = loaded().await;
    let (from, to) = (T0 + 2, T0 + 5);
    let in_window = |e: &SealedEntry| (from..to).contains(&e.core.ts.as_millis());
    for streams in [None, Some(vec![stream(SYSTEM)])] {
        for descending in [false, true] {
            let q = EntryQuery {
                streams: streams.clone(),
                from: Some(TimestampMs::from_millis(from)),
                to: Some(TimestampMs::from_millis(to)),
                descending,
                ..EntryQuery::default()
            };
            let (seen, _) = paged(&h, &q).await;
            let one_stream = streams.is_some();
            let want = expected(
                |e| in_window(e) && (!one_stream || on(e, &[SYSTEM])),
                descending,
            );
            assert_eq!(seen, want, "streams {streams:?}, descending {descending}");
            // `to` is exclusive: nothing at T0 + 5 or later.
            assert!(seen.iter().all(|(_, n)| *n < 5), "{seen:?}");
        }
    }
}

/// The committed `.sqlx` text of every slice statement, by the index it must seek.
fn slice_statements() -> BTreeMap<&'static str, Vec<String>> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.sqlx");
    let mut out: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for file in std::fs::read_dir(dir).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_none_or(|e| e != "json") {
            continue;
        }
        let meta: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let sql = meta["query"].as_str().unwrap().to_owned();
        if !sql.starts_with("SELECT ts_ms, stream_id, seq FROM entries") {
            continue;
        }
        let direct = |col: &str, n: u8| {
            let eq = format!("{col} = ?{n}");
            sql.contains(&eq) && !sql.contains(&format!("OR {eq}"))
        };
        let index = [
            ("entries_call", direct("call_hash", 8)),
            ("entries_approval", direct("approval_id", 7)),
            ("entries_stream_ts", direct("stream_id", 1)),
            ("entries_reason", direct("reason_code", 6)),
            ("entries_class", direct("ocsf_class_uid", 9)),
        ]
        .into_iter()
        .find_map(|(index, d)| d.then_some(index))
        .unwrap_or("entries_ts");
        out.entry(index).or_default().push(sql);
    }
    out
}

#[tokio::test]
async fn query_plans_seek_the_filter_index() {
    let h = harness().await;
    let statements = slice_statements();
    let indexes: Vec<&str> = statements.keys().copied().collect();
    assert_eq!(
        indexes,
        [
            "entries_approval",
            "entries_call",
            "entries_class",
            "entries_reason",
            "entries_stream_ts",
            "entries_ts"
        ]
    );
    for (index, sqls) in &statements {
        assert_eq!(sqls.len(), 2, "{index}: one statement per direction");
        for sql in sqls {
            let mut explain = sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN QUERY PLAN {sql}")));
            for _ in 0..14 {
                explain = explain.bind(None::<i64>);
            }
            let plan: Vec<String> = explain
                .fetch_all(&h.raw)
                .await
                .unwrap()
                .iter()
                .map(|r| r.get::<String, _>("detail"))
                .collect();
            let seek = format!("SEARCH entries USING INDEX {index} (");
            assert!(
                plan.iter().any(|d| d.starts_with(&seek)),
                "{index}: {plan:?}\n{sql}"
            );
        }
    }
}
