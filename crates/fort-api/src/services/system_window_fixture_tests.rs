//! Fixtures for the 24-hour window's tests: ledger entries of the watched kinds at chosen
//! timestamps, and a ledger whose `query` can be made to fail.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use async_trait::async_trait;
use fort_core::TimestampMs;
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{Actor, ENTRY_VERSION, EntryCore, Hash32, SealedEntry, Seq, StreamId};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerMeta, LedgerSnapshot,
    StreamHead, StreamSummary,
};
use fort_testkit::repos::FakeStore;
use serde_json::{Value, json};

pub(super) const MIN: i64 = 60_000;
pub(super) const HOUR: i64 = 60 * MIN;
pub(super) const AGENT_A: &str = "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";
pub(super) const AGENT_B: &str = "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9D";
pub(super) const GATEWAY: &str = "gateway";
const APPROVAL: &str = "01JB2K70000000000000000002";

/// A `call` item with this verdict and reason code.
pub(super) fn call(verdict: &str, code: Option<&str>) -> Value {
    let mut v = json!({"kind": "call", "method": "tools/call", "tool": "t",
        "verdict": verdict, "rule_ids": []});
    if let Some(c) = code {
        v["reason_code"] = json!(c);
    }
    v
}

/// A `notification` item (never counted).
pub(super) fn notification() -> Value {
    json!({"kind": "notification", "method": "notifications/initialized",
        "verdict": "allow", "rule_ids": []})
}

/// The hash of entry `seq` (the fake checks only seq and chain).
fn hash_of(seq: u64) -> Hash32 {
    let mut b = [0u8; 32];
    b[..8].copy_from_slice(&seq.to_le_bytes());
    Hash32::from_bytes(b)
}

fn sealed(stream: &str, seq: u64, ts: i64, body: Value) -> SealedEntry {
    let body: EntryBody = serde_json::from_value(body).unwrap();
    let core = EntryCore {
        v: ENTRY_VERSION,
        payload_version: 1,
        stream_id: StreamId::new(stream).unwrap(),
        seq: Seq::new(seq).unwrap(),
        ts: TimestampMs::from_millis(ts),
        prev_hash: hash_of(seq - 1),
        actor: Actor::System {},
        decision: None,
        body,
    };
    SealedEntry {
        jcs: serde_json::to_vec(&core).unwrap(),
        core,
        hash: hash_of(seq),
    }
}

/// A `tool_call_decided` entry whose items are `items`.
pub(super) fn decided(stream: &str, seq: u64, ts: i64, items: &[Value]) -> SealedEntry {
    let hash = hash_of(seq).to_string();
    let items: Vec<Value> = items
        .iter()
        .enumerate()
        .map(|(i, item)| {
            let mut item = item.clone();
            item["index"] = json!(i);
            if item["kind"] == "call" {
                item["call_hash"] = json!(hash);
            }
            item
        })
        .collect();
    let server = json!({"host": "h", "path": "/tools/ops/mcp", "port": 7450, "scheme": "http"});
    let body = json!({"kind": "tool_call_decided", "payload": {"batch": items.len() > 1,
        "decision_id": "01JB2K70000000000000000D01", "http_method": "POST", "latency_us": 840,
        "request_id": "r-1", "sandbox_id": "sbx-1", "server": server, "transport": "post",
        "items": items}});
    sealed(stream, seq, ts, body)
}

/// An `approval_decided` entry.
pub(super) fn approval_decided(stream: &str, seq: u64, ts: i64) -> SealedEntry {
    let body = json!({"kind": "approval_decided", "payload": {"approval_id": APPROVAL,
        "decision": "approve", "step_up": {"method": "probe"}}});
    sealed(stream, seq, ts, body)
}

/// An `approval_expired` entry.
pub(super) fn approval_expired(stream: &str, seq: u64, ts: i64) -> SealedEntry {
    let body = json!({"kind": "approval_expired", "payload": {"approval_id": APPROVAL,
        "expired_at": "2026-10-22T09:00:05.250Z"}});
    sealed(stream, seq, ts, body)
}

/// A `loss` entry of five dropped records (it counts once).
pub(super) fn loss(stream: &str, seq: u64, ts: i64) -> SealedEntry {
    let body = json!({"kind": "loss", "payload": {"source": "openshell_otlp",
        "cause": "openshell_reported", "dropped": 5}});
    sealed(stream, seq, ts, body)
}

/// A kind the window does not watch.
pub(super) fn other(stream: &str, seq: u64, ts: i64) -> SealedEntry {
    sealed(
        stream,
        seq,
        ts,
        json!({"kind": "global_policy_cleared", "payload": {}}),
    )
}

pub(super) async fn append(store: &FakeStore, entries: Vec<SealedEntry>) {
    let batch = AppendBatch {
        entries: entries.into_iter().map(|e| (e, None)).collect(),
        ..AppendBatch::default()
    };
    store.append_batch(&batch).await.unwrap();
}

/// `FakeStore` whose `query` fails while `fail_all` is set, and on the chosen call numbers, and
/// whose `heads` fails while `fail_heads` is set.
pub(super) struct Gated {
    pub(super) store: Arc<FakeStore>,
    pub(super) fail_all: AtomicBool,
    /// `heads` fails while set.
    pub(super) fail_heads: AtomicBool,
    queries: AtomicUsize,
    fail_on: Mutex<HashSet<usize>>,
    hang_on: Mutex<HashSet<usize>>,
}

impl Gated {
    pub(super) fn new(store: Arc<FakeStore>) -> Self {
        Self {
            store,
            fail_all: AtomicBool::new(false),
            fail_heads: AtomicBool::new(false),
            queries: AtomicUsize::new(0),
            fail_on: Mutex::default(),
            hang_on: Mutex::default(),
        }
    }

    /// The queries made so far.
    pub(super) fn queries(&self) -> usize {
        self.queries.load(Ordering::SeqCst)
    }

    /// The `nth` query from now (0 = the next one) never answers (a caller's deadline drops it).
    pub(super) fn hang_query(&self, nth: usize) {
        let at = self.queries.load(Ordering::SeqCst) + nth;
        self.hang_on.lock().unwrap().insert(at);
    }

    /// The `nth` query from now (0 = the next one) fails.
    pub(super) fn fail_query(&self, nth: usize) {
        let at = self.queries.load(Ordering::SeqCst) + nth;
        self.fail_on.lock().unwrap().insert(at);
    }
}

#[async_trait]
impl LedgerRepo for Gated {
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        self.store.meta().await
    }
    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError> {
        self.store.init_meta(m).await
    }
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
        if self.fail_heads.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        self.store.heads().await
    }
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        self.store.last_checkpoints().await
    }
    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        self.store.append_batch(b).await
    }
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError> {
        self.store.ocsf_seen(uids).await
    }
    async fn prune_ocsf_seen(&self, t: TimestampMs, n: u32) -> Result<u64, StoreError> {
        self.store.prune_ocsf_seen(t, n).await
    }
    async fn purge_prefix(
        &self,
        s: &StreamId,
        to: Seq,
        p: &SealedEntry,
    ) -> Result<u64, StoreError> {
        self.store.purge_prefix(s, to, p).await
    }
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        let n = self.queries.fetch_add(1, Ordering::SeqCst);
        let hang = self.hang_on.lock().unwrap().contains(&n);
        if hang {
            std::future::pending::<()>().await;
        }
        if self.fail_all.load(Ordering::SeqCst) || self.fail_on.lock().unwrap().contains(&n) {
            return Err(StoreError::Io);
        }
        self.store.query(q).await
    }
    async fn range(&self, s: &StreamId, a: Seq, b: Seq) -> Result<Vec<SealedEntry>, StoreError> {
        self.store.range(s, a, b).await
    }
    async fn checkpoints(
        &self,
        s: &StreamId,
        a: Seq,
        b: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        self.store.checkpoints(s, a, b).await
    }
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.store.streams().await
    }
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        self.store.snapshot().await
    }
    async fn quick_check(&self) -> Result<(), StoreError> {
        self.store.quick_check().await
    }
    async fn free_bytes(&self) -> Result<u64, StoreError> {
        self.store.free_bytes().await
    }
}
