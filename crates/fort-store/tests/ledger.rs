//! M06c: the SQLite `LedgerRepo` over `ledger.db` (design/04 §2.8, design/15 §2.3).
#![allow(
    clippy::disallowed_methods,
    reason = "tests inject faults and read the file with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_core::ledger::payload::EntryKind;
use fort_core::ledger::{EntryCore, Hash32, KeyId, SealedEntry, Seq, SourceRef, StreamId};
use fort_core::{ApprovalId, ReasonCode};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::sqlite::{Db, SqliteDb, SqliteLedger, SqliteOptions};
use fort_store::types::{AppendBatch, Checkpoint, EntryQuery, PageToken, TimestampMs};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use sqlx::migrate::Migrator;

static LEDGER: Migrator = sqlx::migrate!("migrations/ledger");

const SYSTEM: &str = "system";
const AGENT: &str = "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";
const T0: i64 = 1_700_000_000_000;

/// A migrated `ledger.db` in its own directory, the repository over it, and a second
/// connection for raw SQL.
struct Harness {
    repo: SqliteLedger,
    db: Arc<SqliteDb>,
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
    let dir = std::env::temp_dir().join(format!("fort-m06c-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ledger.db");
    let db = Arc::new(
        SqliteDb::open(Db::Ledger, &path, &SqliteOptions::default())
            .await
            .unwrap(),
    );
    let raw = SqlitePool::connect(&format!("sqlite:{}", path.display()))
        .await
        .unwrap();
    LEDGER.run(&raw).await.unwrap();
    let repo = SqliteLedger::new(Arc::clone(&db)).unwrap();
    Harness { repo, db, raw, dir }
}

fn seq(n: u64) -> Seq {
    Seq::new(n).unwrap()
}

fn stream(s: &str) -> StreamId {
    StreamId::new(s).unwrap()
}

/// An entry from its JSON core, with hash `[h; 32]`.
fn sealed(core: Value, h: u8) -> SealedEntry {
    let core: EntryCore = serde_json::from_value(core).unwrap();
    SealedEntry {
        jcs: serde_jcs::to_vec(&core).unwrap(),
        core,
        hash: Hash32::from_bytes([h; 32]),
    }
}

fn ts(ms: i64) -> String {
    fort_core::ledger::ts::format(TimestampMs::from_millis(ms)).unwrap()
}

/// System-stream entry `n`, hash `[n; 32]`, chained to `prev`, at `T0 + n`.
fn sys(n: u8, prev: u8) -> SealedEntry {
    sealed(
        json!({"v": 1, "payload_version": 1, "stream_id": SYSTEM, "seq": n, "ts": ts(T0 + i64::from(n)),
               "prev_hash": hex(prev), "actor": {"kind": "system"},
               "kind": "global_policy_cleared", "payload": {}}),
        n,
    )
}

fn hex(b: u8) -> String {
    format!("{b:02x}").repeat(32)
}

fn batch(entries: Vec<SealedEntry>) -> AppendBatch {
    AppendBatch {
        entries: entries.into_iter().map(|e| (e, None)).collect(),
        ..AppendBatch::default()
    }
}

fn checkpoint(s: &str, n: u64, at: i64) -> Checkpoint {
    Checkpoint {
        stream_id: stream(s),
        seq: seq(n),
        head_hash: Hash32::from_bytes([1; 32]),
        checkpoint_jcs: b"{}".to_vec(),
        signature: vec![7; 64],
        key_id: KeyId::new(format!("ed25519:{}", "ab".repeat(16))).unwrap(),
        ts: TimestampMs::from_millis(at),
    }
}

fn seqs(entries: &[SealedEntry]) -> Vec<u64> {
    entries.iter().map(|e| e.core.seq.get()).collect()
}

async fn all(h: &Harness, s: &str) -> Vec<u64> {
    seqs(&h.repo.range(&stream(s), seq(1), seq(99)).await.unwrap())
}

// contract: conformance (engineering-standards §2)
#[tokio::test]
async fn conformance_ledger_sqlite() {
    let kept = std::sync::Mutex::new(Vec::new());
    let outcome = fort_store::conformance::ledger::run(async || {
        let h = harness().await;
        let repo = h.repo.clone();
        kept.lock().unwrap().push(h);
        repo
    })
    .await;
    assert_eq!(outcome, Ok(()));
}

#[tokio::test]
async fn led_002_store_immutability() {
    // contract: LED-002
    let h = harness().await;
    let mut first = batch(vec![sys(1, 0), sys(2, 1), sys(3, 2)]);
    first.checkpoints.push(checkpoint(SYSTEM, 2, T0));
    h.repo.append_batch(&first).await.unwrap();
    for sql in [
        "UPDATE entries SET kind = 'x'",
        "DELETE FROM entries",
        "UPDATE checkpoints SET ts_ms = 0",
        "DELETE FROM checkpoints",
    ] {
        assert!(sqlx::query(sql).execute(&h.raw).await.is_err(), "{sql}");
    }
    assert_eq!(all(&h, SYSTEM).await, [1, 2, 3]);
    // The retention purge is the one path that deletes, and it clears its flag again.
    let deleted = h
        .repo
        .purge_prefix(&stream(SYSTEM), seq(2), &sys(4, 3))
        .await;
    assert_eq!(deleted, Ok(2));
    assert_eq!(all(&h, SYSTEM).await, [3, 4]);
    let flag: String =
        sqlx::query_scalar("SELECT value FROM ledger_meta WHERE key = 'purge_in_progress'")
            .fetch_one(&h.raw)
            .await
            .unwrap();
    assert_eq!(flag, "0");
    assert_eq!(h.repo.streams().await.unwrap()[0].first_seq, seq(3));
    assert!(
        sqlx::query("DELETE FROM entries")
            .execute(&h.raw)
            .await
            .is_err()
    );
    assert_eq!(h.repo.quick_check().await, Ok(()));
}

#[tokio::test]
async fn led_010_batch_atomic() {
    // contract: LED-010
    let h = harness().await;
    let mut ok = batch(vec![sys(1, 0)]);
    ok.checkpoints.push(checkpoint(SYSTEM, 1, T0));
    h.repo.append_batch(&ok).await.unwrap();
    // The third entry breaks the chain: nothing of the batch is written.
    let mut broken = batch(vec![sys(2, 1), sys(3, 2), sys(5, 3)]);
    broken
        .ocsf_seen
        .push(("uid-1".to_owned(), TimestampMs::from_millis(T0)));
    broken.checkpoints.push(checkpoint(SYSTEM, 2, T0));
    let err = h.repo.append_batch(&broken).await;
    assert_eq!(err, Err(StoreError::Constraint("entries_gapless")));
    // A duplicate checkpoint fails the batch after its entries were inserted.
    let mut dup = batch(vec![sys(2, 1)]);
    dup.ocsf_seen
        .push(("uid-2".to_owned(), TimestampMs::from_millis(T0)));
    dup.checkpoints.push(checkpoint(SYSTEM, 1, T0));
    let err = h.repo.append_batch(&dup).await;
    assert_eq!(err, Err(StoreError::Constraint("checkpoints_pkey")));

    assert_eq!(all(&h, SYSTEM).await, [1]);
    let head = &h.repo.heads().await.unwrap()[0];
    assert_eq!(
        (head.seq, head.hash),
        (Some(seq(1)), Hash32::from_bytes([1; 32]))
    );
    assert!(
        h.repo
            .ocsf_seen(&["uid-1".to_owned(), "uid-2".to_owned()])
            .await
            .unwrap()
            .is_empty()
    );
    let cps = h
        .repo
        .checkpoints(&stream(SYSTEM), seq(1), seq(9))
        .await
        .unwrap();
    assert_eq!(cps.len(), 1);
    assert_eq!(h.repo.quick_check().await, Ok(()));
}

#[tokio::test]
async fn led_017_redrain_idempotent() {
    // contract: LED-017
    let h = harness().await;
    let refs: Vec<SourceRef> = [
        "outbox:01JBB3X7K2M9Q4R8S6T0V1W2Y1",
        "outbox:01JBB3X7K2M9Q4R8S6T0V1W2Y2",
    ]
    .iter()
    .map(|r| SourceRef::new(*r).unwrap())
    .collect();
    let drained = AppendBatch {
        entries: vec![
            (sys(1, 0), Some(refs[0].clone())),
            (sys(2, 1), Some(refs[1].clone())),
        ],
        ..AppendBatch::default()
    };
    assert_eq!(h.repo.append_batch(&drained).await.unwrap().appended, 2);
    // A crash between the ledger commit and the outbox delete: the same facts drain again.
    let again = h.repo.append_batch(&drained).await.unwrap();
    assert_eq!((again.appended, again.skipped), (0, refs));
    assert_eq!(all(&h, SYSTEM).await, [1, 2]);
}

/// `tool_call_decided` (reason code, call hash in its item), `approval_expired` (approval id in
/// its payload) on the agent stream, and an `ocsf` entry on `gateway`.
fn mixed() -> Vec<SealedEntry> {
    let call = json!({"arguments": {"namespace": "prod"}, "tool": "delete_namespace",
        "server": {"host": "h", "path": "/tools/ops/mcp", "port": 7450, "scheme": "http"}});
    let decided = json!({"v": 1, "payload_version": 1, "stream_id": AGENT, "seq": 1, "ts": ts(T0 + 10),
        "prev_hash": hex(0), "actor": {"kind": "agent", "agent_id": &AGENT[6..], "generation": 3, "sandbox_id": "sbx-1"},
        "decision": {"bundle_hash": hex(0xaa), "engine_id": "cedar@4.14.0", "layer": "fort_gate",
                     "reason_code": "arc_deny_no_delete", "rule_ids": ["ops.deny-delete"], "verdict": "deny"},
        "kind": "tool_call_decided",
        "payload": {"batch": false, "decision_id": "01JB2K70000000000000000D01", "deployment_bundle_hash": hex(0xaa),
            "http_method": "POST", "latency_us": 840, "mcp_revision": "2025-11-25",
            "request_id": "r-1", "sandbox_id": "sbx-1", "server": call["server"], "transport": "post",
            "items": [{"call": call, "call_bytes": 140, "call_hash": hex(0xcc), "index": 0, "kind": "call",
                "method": "tools/call", "reason_code": "arc_deny_no_delete", "rule_ids": ["ops.deny-delete"],
                "tool": "delete_namespace", "verdict": "deny"}]}});
    let expired = json!({"v": 1, "payload_version": 1, "stream_id": AGENT, "seq": 2, "ts": ts(T0 + 20),
        "prev_hash": hex(10), "actor": {"kind": "system"}, "kind": "approval_expired",
        "payload": {"approval_id": "01JB2K70000000000000000002", "expired_at": ts(T0 + 20)}});
    let ocsf = json!({"v": 1, "payload_version": 1, "stream_id": "gateway", "seq": 1, "ts": ts(T0 + 15),
        "prev_hash": hex(0), "actor": {"kind": "runtime"}, "kind": "ocsf",
        "payload": {"origin": "gateway", "routing": "unknown_sandbox", "metadata_uid": "8a1e", "class_uid": 4001,
            "activity_id": 6, "severity_id": 1, "time_ms": T0, "observed_ms": T0,
            "summary": {"provider": "anthropic"}, "body": "{}", "body_sha256": hex(0x33)}});
    vec![sealed(decided, 10), sealed(expired, 20), sealed(ocsf, 15)]
}

fn ids(es: &[SealedEntry]) -> Vec<(String, u64)> {
    es.iter()
        .map(|e| (e.core.stream_id.as_str().to_owned(), e.core.seq.get()))
        .collect()
}

async fn found(h: &Harness, q: EntryQuery) -> Vec<(String, u64)> {
    ids(&h.repo.query(&q).await.unwrap().entries)
}

/// The two system entries and [`mixed`], stored.
async fn loaded() -> Harness {
    let h = harness().await;
    let mut entries = vec![sys(1, 0), sys(2, 1)];
    entries.extend(mixed());
    h.repo.append_batch(&batch(entries)).await.unwrap();
    h
}

/// A query with `limit` 10 after `f`.
fn q(f: fn(&mut EntryQuery)) -> EntryQuery {
    let mut q = EntryQuery {
        limit: 10,
        ..EntryQuery::default()
    };
    f(&mut q);
    q
}

fn one(s: &str, n: u64) -> (String, u64) {
    (s.to_owned(), n)
}

#[tokio::test]
async fn query_orders_and_pages() {
    let h = loaded().await;
    // Time order across streams, then pages of two, both directions.
    let every = [
        one(SYSTEM, 1),
        one(SYSTEM, 2),
        one(AGENT, 1),
        one("gateway", 1),
        one(AGENT, 2),
    ];
    assert_eq!(found(&h, q(|_| ())).await, every);
    let mut page = EntryQuery {
        limit: 2,
        ..EntryQuery::default()
    };
    let mut seen = Vec::new();
    loop {
        let p = h.repo.query(&page).await.unwrap();
        seen.extend(ids(&p.entries));
        match p.next {
            Some(next) => page.after = Some(next),
            None => break,
        }
    }
    assert_eq!(seen, every);
    let newest = found(&h, q(|q| (q.descending, q.limit) = (true, 2))).await;
    assert_eq!(newest, [one(AGENT, 2), one("gateway", 1)]);
    // Stream × kind lists (one listed twice is one filter), and an empty stream list.
    let picked = found(
        &h,
        q(|q| {
            q.streams = Some(vec![stream(SYSTEM), stream(AGENT), stream(SYSTEM)]);
            q.kinds = [EntryKind::ApprovalExpired, EntryKind::GlobalPolicyCleared].repeat(2);
        }),
    )
    .await;
    assert_eq!(picked, [one(SYSTEM, 1), one(SYSTEM, 2), one(AGENT, 2)]);
    assert!(found(&h, q(|q| q.streams = Some(vec![]))).await.is_empty());
}

#[tokio::test]
async fn query_derived_filters_and_refusals() {
    let h = loaded().await;
    // The derived columns.
    let reason = found(
        &h,
        q(|q| q.reason_code = Some(ReasonCode::new("arc_deny_no_delete").unwrap())),
    )
    .await;
    assert_eq!(reason, [one(AGENT, 1)]);
    let call = found(
        &h,
        q(|q| q.call_hash = Some(Hash32::from_bytes([0xcc; 32]))),
    )
    .await;
    assert_eq!(call, [one(AGENT, 1)]);
    let approval = found(
        &h,
        q(|q| {
            q.approval_id = Some(ApprovalId::parse_upper("01JB2K70000000000000000002").unwrap());
        }),
    )
    .await;
    assert_eq!(approval, [one(AGENT, 2)]);
    assert_eq!(
        found(&h, q(|q| q.ocsf_class_uid = Some(4001))).await,
        [one("gateway", 1)]
    );
    assert_eq!(
        found(&h, q(|q| q.provider = Some("anthropic".into()))).await,
        [one("gateway", 1)]
    );
    let from = found(
        &h,
        q(|q| (q.streams, q.from_seq) = (Some(vec![stream(SYSTEM)]), Some(seq(2)))),
    )
    .await;
    assert_eq!(from, [one(SYSTEM, 2)]);
    // What it refuses.
    let no_stream = h.repo.query(&q(|q| q.from_seq = Some(seq(2)))).await;
    assert_eq!(no_stream, Err(StoreError::Constraint("from_seq")));
    let bad = h
        .repo
        .query(&q(|q| q.after = Some(PageToken::from_wire("nonsense"))))
        .await;
    assert_eq!(bad, Err(StoreError::Constraint("page_token")));
    // Bytes that aren't the entry's own core are never stored.
    let mut forged = sys(3, 2);
    forged.jcs = sys(4, 3).jcs;
    let refused = h.repo.append_batch(&batch(vec![forged])).await;
    assert_eq!(refused, Err(StoreError::Constraint("entry_jcs")));
}

#[tokio::test]
async fn purge_boundaries() {
    let h = harness().await;
    let mut b = batch(vec![sys(1, 0), sys(2, 1), sys(3, 2)]);
    b.checkpoints.push(checkpoint(SYSTEM, 1, T0));
    h.repo.append_batch(&b).await.unwrap();
    let s = stream(SYSTEM);
    let boundary = Err(StoreError::Constraint("purge_boundary"));
    // At the head; not covered by a checkpoint.
    assert_eq!(h.repo.purge_prefix(&s, seq(3), &sys(4, 3)).await, boundary);
    assert_eq!(h.repo.purge_prefix(&s, seq(2), &sys(4, 3)).await, boundary);
    // A purge entry that does not continue the head.
    let gap = h.repo.purge_prefix(&s, seq(1), &sys(5, 3)).await;
    assert_eq!(gap, Err(StoreError::Constraint("entries_gapless")));
    assert_eq!(h.repo.purge_prefix(&s, seq(1), &sys(4, 3)).await, Ok(1));
    // Below the first stored entry now.
    assert_eq!(h.repo.purge_prefix(&s, seq(1), &sys(5, 4)).await, boundary);
    assert_eq!(all(&h, SYSTEM).await, [2, 3, 4]);
}

#[tokio::test]
async fn snapshot_and_meta() {
    let h = harness().await;
    h.repo.append_batch(&batch(vec![sys(1, 0)])).await.unwrap();
    let snap = h.repo.snapshot().await.unwrap();
    h.repo.append_batch(&batch(vec![sys(2, 1)])).await.unwrap();
    let frozen = snap.range(&stream(SYSTEM), seq(1), seq(9)).await.unwrap();
    assert_eq!(seqs(&frozen), [1]);
    assert_eq!(snap.streams().await.unwrap()[0].head.seq, Some(seq(1)));
    assert_eq!(all(&h, SYSTEM).await, [1, 2]);

    assert_eq!(h.repo.meta().await, Err(StoreError::NotFound));
    let meta = fort_store::types::LedgerMeta {
        ledger_id: "01JB2K00000000000000000000".parse().unwrap(),
        epoch: 1,
        created_at: TimestampMs::from_millis(T0),
    };
    h.repo.init_meta(&meta).await.unwrap();
    assert_eq!(h.repo.init_meta(&meta).await, Err(StoreError::Conflict));
    assert_eq!(h.repo.meta().await, Ok(meta));
    // `free_bytes` is the volume's real free space (SPA-298, M08i1).
    assert!(h.repo.free_bytes().await.is_ok_and(|b| b > 0));
}

#[tokio::test]
async fn quick_check_detects_corruption() {
    let h = harness().await;
    h.repo
        .append_batch(&batch(vec![sys(1, 0), sys(2, 1)]))
        .await
        .unwrap();
    assert_eq!(h.repo.quick_check().await, Ok(()));
    // A head that disagrees with the entries (LED-018).
    sqlx::query("UPDATE streams SET head_seq = 1")
        .execute(&h.raw)
        .await
        .unwrap();
    assert_eq!(h.repo.quick_check().await, Err(StoreError::Corrupt));
    // A damaged page of the file.
    let path = h.db.path().to_path_buf();
    h.raw.close().await;
    h.db.close().await;
    let mut bytes = std::fs::read(&path).unwrap();
    for b in bytes.iter_mut().skip(4096).take(4096) {
        *b = 0xa5;
    }
    std::fs::write(&path, bytes).unwrap();
    let damaged = SqliteDb::open(Db::Ledger, &path, &SqliteOptions::default())
        .await
        .unwrap();
    let repo = SqliteLedger::new(Arc::new(damaged)).unwrap();
    assert_eq!(repo.quick_check().await, Err(StoreError::Corrupt));
}
