//! Shared helpers for the writer tests: the testkit `FakeStore` behind a pausable,
//! batch-logging `LedgerRepo`, a small outbox, the RFC 8032 key, and record builders.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::ledger::LedgerConfig;
use fort_core::ledger::payload::{
    Ed25519PublicKey, Ed25519Signature, EntryBody, GlobalPolicyCleared, KeyAlg, KeyIntroduced,
    KeyPurpose,
};
use fort_core::ledger::{
    Actor, CheckpointBody, EntryCore, LedgerDraft, LedgerId, LedgerRecord, SealedEntry, Seq,
    SignedCheckpoint, SourceRef, StreamId, StreamRef,
};
use fort_ledger::keys::{self, LedgerKey};
use fort_ledger::writer::{LedgerWriter, WriterDeps, WriterTuning};
use fort_store::StoreError;
use fort_store::repos::{LedgerOutboxRepo, LedgerRepo};
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerKey as KeyRow, LedgerMeta,
    LedgerSnapshot, OutboxBacklog, OutboxId, OutboxItem, StreamHead, StreamSummary, TimestampMs,
};
use fort_testkit::TestClock;
use fort_testkit::repos::FakeStore;
use serde_json::Value;
use tokio::sync::watch;

/// The time every test starts at.
pub const T0: TimestampMs = TimestampMs::from_millis(1_792_659_600_000);
/// Generous waits; time is paused, so they cost nothing.
pub const WAIT: Duration = Duration::from_mins(1);

/// `FakeStore` as the ledger repo, with a pause gate on `append_batch`, a log of committed
/// batches and switches that make `free_bytes` or `append_batch` fail.
pub struct Gated {
    pub store: FakeStore,
    open: watch::Sender<bool>,
    waiting: AtomicUsize,
    pub log: Mutex<Vec<AppendBatch>>,
    pub free_fails: AtomicBool,
    pub append_fails: AtomicBool,
    /// `append_batch` fails with `StoreError::Full` (`SQLITE_FULL`).
    pub append_full: AtomicBool,
    /// Only a batch of checkpoints with no entries fails (`StoreError::Io`).
    pub checkpoint_fails: AtomicBool,
    /// `append_batch` panics, which ends the writer task inside its own commit.
    pub append_panics: AtomicBool,
    /// The next this-many `append_batch` calls panic (so exactly the first one does, and a
    /// restarted writer commits again).
    pub append_panics_left: AtomicUsize,
    /// The next `append_batch` commits the batch to the store and then panics (the caller sees
    /// an error for a record that is stored).
    pub append_commits_then_panics: AtomicBool,
    /// `heads()` (the first read of a start or a restart) waits until [`Self::resume_rebuild`].
    rebuild_open: watch::Sender<bool>,
    rebuild_waiting: AtomicUsize,
    /// How many times `heads()` has been read (a start, then one per restart).
    pub heads_reads: AtomicUsize,
    /// `heads()` fails with `StoreError::Io` (a restart's rebuild cannot read the store).
    pub rebuild_errors: AtomicBool,
    /// `heads()` panics (a restart's rebuild panics).
    pub rebuild_panics: AtomicBool,
    /// How long each `append_batch` takes.
    pub append_delay: Mutex<Duration>,
}

impl Gated {
    pub fn new() -> Self {
        Self {
            store: FakeStore::new(),
            open: watch::Sender::new(true),
            waiting: AtomicUsize::new(0),
            log: Mutex::new(Vec::new()),
            free_fails: AtomicBool::new(false),
            append_fails: AtomicBool::new(false),
            append_full: AtomicBool::new(false),
            checkpoint_fails: AtomicBool::new(false),
            append_panics: AtomicBool::new(false),
            append_panics_left: AtomicUsize::new(0),
            append_commits_then_panics: AtomicBool::new(false),
            rebuild_open: watch::Sender::new(true),
            rebuild_waiting: AtomicUsize::new(0),
            heads_reads: AtomicUsize::new(0),
            rebuild_errors: AtomicBool::new(false),
            rebuild_panics: AtomicBool::new(false),
            append_delay: Mutex::new(Duration::ZERO),
        }
    }

    /// `append_batch` waits until [`Self::resume`].
    pub fn pause(&self) {
        self.open.send_replace(false);
    }

    pub fn resume(&self) {
        self.open.send_replace(true);
    }

    /// Waits until the writer is blocked in a paused `append_batch`.
    pub async fn until_blocked(&self) {
        while self.waiting.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// A restart's rebuild waits at its first store read until [`Self::resume_rebuild`]: the
    /// restart window stays open for as long as the test needs.
    pub fn pause_rebuild(&self) {
        self.rebuild_open.send_replace(false);
    }

    pub fn resume_rebuild(&self) {
        self.rebuild_open.send_replace(true);
    }

    /// Waits until a rebuild is blocked at its first store read (the window is open).
    pub async fn until_rebuild_blocked(&self) {
        while self.rebuild_waiting.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Every committed batch, in order.
    pub fn batches(&self) -> Vec<AppendBatch> {
        self.log.lock().unwrap().clone()
    }

    /// The stored entries of a stream.
    pub async fn entries(&self, s: &StreamId) -> Vec<SealedEntry> {
        self.store
            .range(s, Seq::FIRST, Seq::new(Seq::MAX).unwrap())
            .await
            .unwrap()
    }

    /// The stored checkpoints of a stream.
    pub async fn checkpoints(&self, s: &StreamId) -> Vec<Checkpoint> {
        self.store
            .checkpoints(s, Seq::FIRST, Seq::new(Seq::MAX).unwrap())
            .await
            .unwrap()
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
        self.heads_reads.fetch_add(1, Ordering::SeqCst);
        let mut rx = self.rebuild_open.subscribe();
        self.rebuild_waiting.fetch_add(1, Ordering::SeqCst);
        let _ = rx.wait_for(|open| *open).await;
        self.rebuild_waiting.fetch_sub(1, Ordering::SeqCst);
        assert!(
            !self.rebuild_panics.load(Ordering::SeqCst),
            "rebuild_panics"
        );
        if self.rebuild_errors.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        self.store.heads().await
    }
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        self.store.last_checkpoints().await
    }
    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        let mut rx = self.open.subscribe();
        self.waiting.fetch_add(1, Ordering::SeqCst);
        let _ = rx.wait_for(|open| *open).await;
        self.waiting.fetch_sub(1, Ordering::SeqCst);
        let delay = *self.append_delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        assert!(!self.append_panics.load(Ordering::SeqCst), "append_panics");
        let left = self.append_panics_left.load(Ordering::SeqCst);
        if left > 0 {
            self.append_panics_left.store(left - 1, Ordering::SeqCst);
            panic!("append_panics_left");
        }
        if self
            .append_commits_then_panics
            .swap(false, Ordering::SeqCst)
        {
            self.store.append_batch(b).await?;
            self.log.lock().unwrap().push(b.clone());
            panic!("append_commits_then_panics");
        }
        let checkpoint_only = b.entries.is_empty() && !b.checkpoints.is_empty();
        if self.append_fails.load(Ordering::SeqCst)
            || (checkpoint_only && self.checkpoint_fails.load(Ordering::SeqCst))
        {
            return Err(StoreError::Io);
        }
        if self.append_full.load(Ordering::SeqCst) {
            return Err(StoreError::Full);
        }
        let out = self.store.append_batch(b).await?;
        self.log.lock().unwrap().push(b.clone());
        Ok(out)
    }
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError> {
        self.store.ocsf_seen(uids).await
    }
    async fn prune_ocsf_seen(&self, t: TimestampMs, n: u32) -> Result<u64, StoreError> {
        self.store.prune_ocsf_seen(t, n).await
    }
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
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
    async fn purge_prefix(
        &self,
        s: &StreamId,
        to: Seq,
        p: &SealedEntry,
    ) -> Result<u64, StoreError> {
        self.store.purge_prefix(s, to, p).await
    }
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        self.store.snapshot().await
    }
    async fn quick_check(&self) -> Result<(), StoreError> {
        self.store.quick_check().await
    }
    async fn free_bytes(&self) -> Result<u64, StoreError> {
        if self.free_fails.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        self.store.free_bytes().await
    }
}

/// A `ledger_outbox` in memory, whose `delete` can be made to fail.
#[derive(Default)]
pub struct TestOutbox {
    rows: Mutex<BTreeMap<OutboxId, OutboxItem>>,
    next: AtomicU64,
    pub fail_delete: AtomicU32,
    pub fail_pending: AtomicU32,
}

impl TestOutbox {
    /// Writes one row, as a `state.db` unit of work would.
    pub fn push(&self, draft: LedgerDraft) -> OutboxId {
        let n = self.next.fetch_add(1, Ordering::SeqCst);
        let id: OutboxId = format!("01JB2K{n:020}").parse().unwrap();
        let created_at = draft.ts();
        self.rows.lock().unwrap().insert(
            id,
            OutboxItem {
                id,
                draft,
                created_at,
            },
        );
        id
    }

    pub fn len(&self) -> usize {
        self.rows.lock().unwrap().len()
    }
}

#[async_trait]
impl LedgerOutboxRepo for TestOutbox {
    async fn pending(&self, limit: u32) -> Result<Vec<OutboxItem>, StoreError> {
        if self.fail_pending.load(Ordering::SeqCst) > 0 {
            self.fail_pending.fetch_sub(1, Ordering::SeqCst);
            return Err(StoreError::Io);
        }
        let rows = self.rows.lock().unwrap();
        Ok(rows.values().take(limit as usize).cloned().collect())
    }
    async fn delete(&self, ids: &[OutboxId]) -> Result<(), StoreError> {
        if self.fail_delete.load(Ordering::SeqCst) > 0 {
            self.fail_delete.fetch_sub(1, Ordering::SeqCst);
            return Err(StoreError::Io);
        }
        let mut rows = self.rows.lock().unwrap();
        for id in ids {
            rows.remove(id);
        }
        Ok(())
    }
    async fn backlog(&self) -> Result<OutboxBacklog, StoreError> {
        let rows = self.rows.lock().unwrap();
        Ok(OutboxBacklog {
            count: rows.len() as u64,
            oldest_at: rows.values().next().map(|r| r.created_at),
        })
    }
}

/// The committed golden vectors of design/04 §7.1.
pub fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/led_001.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The RFC 8032 test key of the vectors.
pub fn key() -> Arc<LedgerKey> {
    let seed = vectors()["key"]["seed"].as_str().unwrap().to_owned();
    let mut b = [0u8; 32];
    for (i, byte) in b.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&seed[2 * i..2 * i + 2], 16).unwrap();
    }
    Arc::new(LedgerKey::from_seed(&b).unwrap())
}

/// The core of a vector entry (`e1`, `e2`, `e3`).
pub fn core(name: &str) -> EntryCore {
    EntryCore::from_jcs(vectors()[name]["jcs"].as_str().unwrap().as_bytes()).unwrap()
}

/// A checked record with `core`'s content.
pub fn record_of(c: &EntryCore, source: Option<SourceRef>) -> LedgerRecord {
    LedgerRecord::new(
        StreamRef::from(&c.stream_id),
        c.ts,
        c.actor.clone(),
        c.decision.clone(),
        c.body.clone(),
        source,
    )
    .unwrap()
}

/// A draft with `core`'s content.
pub fn draft_of(c: &EntryCore) -> LedgerDraft {
    LedgerDraft::new(
        c.stream_id.clone(),
        c.ts,
        c.actor.clone(),
        c.decision.clone(),
        c.body.clone(),
    )
    .unwrap()
}

pub fn system() -> StreamId {
    StreamId::new("system").unwrap()
}

/// The agent stream of the vectors.
pub fn agent() -> StreamId {
    core("e3").stream_id
}

/// A `system` record at `T0 + ms`.
pub fn sys(ms: i64) -> LedgerRecord {
    sys_ref(ms, None)
}

/// A `system` record at `T0 + ms` carrying `source`.
pub fn sys_ref(ms: i64, source: Option<SourceRef>) -> LedgerRecord {
    let ts = TimestampMs::from_millis(T0.as_millis() + ms);
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    LedgerRecord::new(StreamRef::System, ts, Actor::System {}, None, body, source).unwrap()
}

/// A `system` draft at `T0 + ms`.
pub fn sys_draft(ms: i64) -> LedgerDraft {
    let ts = TimestampMs::from_millis(T0.as_millis() + ms);
    let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
    LedgerDraft::new(system(), ts, Actor::System {}, None, body).unwrap()
}

/// The `key_introduced` body of `key`.
fn key_body(key: &LedgerKey) -> EntryBody {
    EntryBody::KeyIntroduced(KeyIntroduced {
        key_id: key.key_id().clone(),
        alg: KeyAlg::Ed25519,
        public_key: Ed25519PublicKey::from_bytes(key.verifying_key().to_bytes()),
        purpose: KeyPurpose::Checkpoint,
    })
}

/// A `key_introduced` draft for `key` at `T0 + ms`.
pub fn key_draft(key: &LedgerKey, ms: i64) -> LedgerDraft {
    let ts = TimestampMs::from_millis(T0.as_millis() + ms);
    LedgerDraft::new(system(), ts, Actor::System {}, None, key_body(key)).unwrap()
}

/// A `key_introduced` record for `key` at `T0 + ms`.
pub fn key_rec(key: &LedgerKey, ms: i64) -> LedgerRecord {
    let ts = TimestampMs::from_millis(T0.as_millis() + ms);
    LedgerRecord::new(
        StreamRef::System,
        ts,
        Actor::System {},
        None,
        key_body(key),
        None,
    )
    .unwrap()
}

/// An agent-stream record (a `loss` entry).
pub fn agent_rec() -> LedgerRecord {
    record_of(&core("e3"), None)
}

/// design/04 §5 defaults.
pub fn cfg() -> LedgerConfig {
    LedgerConfig::default()
}

/// A writer over shared stores.
pub struct Rig {
    pub repo: Arc<Gated>,
    pub outbox: Arc<TestOutbox>,
    pub clock: TestClock,
    pub key: Arc<LedgerKey>,
    pub cfg: LedgerConfig,
    pub writer: LedgerWriter,
    /// The tuning every (re)start uses; `None` is plain `start`.
    pub tuning: Option<WriterTuning>,
}

impl Rig {
    /// A fresh ledger (meta initialised, the signing key already introduced) and a running
    /// writer.
    pub async fn new(cfg: LedgerConfig) -> Self {
        Self::build(cfg, true).await
    }

    /// As [`Self::new`], but the signing key is not introduced yet (a first start).
    pub async fn unkeyed(cfg: LedgerConfig) -> Self {
        Self::build(cfg, false).await
    }

    /// As [`Self::new`], started with `tuning` (`LedgerWriter::start_with`).
    pub async fn tuned(cfg: LedgerConfig, tuning: WriterTuning) -> Self {
        Self::build_with(cfg, true, Some(tuning)).await
    }

    async fn build(cfg: LedgerConfig, keyed: bool) -> Self {
        Self::build_with(cfg, keyed, None).await
    }

    async fn build_with(cfg: LedgerConfig, keyed: bool, tuning: Option<WriterTuning>) -> Self {
        let repo = Arc::new(Gated::new());
        let ledger_id = LedgerId::parse_upper(vectors()["ledger_id"].as_str().unwrap()).unwrap();
        let meta = LedgerMeta {
            ledger_id,
            epoch: 1,
            created_at: T0,
        };
        repo.store.init_meta(&meta).await.unwrap();
        let outbox = Arc::new(TestOutbox::default());
        let clock = TestClock::new(T0);
        let key = key();
        if keyed {
            let row = KeyRow {
                key_id: key.key_id().clone(),
                alg: "ed25519".to_owned(),
                purpose: "checkpoint".to_owned(),
                public_key: key.verifying_key().to_bytes().to_vec(),
                introduced_seq: Seq::FIRST,
                retired_seq: None,
            };
            let batch = AppendBatch {
                keys: vec![row],
                ..AppendBatch::default()
            };
            repo.store.append_batch(&batch).await.unwrap();
        }
        let writer = start(&repo, &outbox, &clock, &key, &cfg, tuning).await;
        Self {
            repo,
            outbox,
            clock,
            key,
            cfg,
            writer,
            tuning,
        }
    }

    /// Closes the writer and starts a new one on the same stores (a restart).
    pub async fn restart(&mut self) {
        self.writer.close().await;
        let t = self.tuning;
        self.writer = start(
            &self.repo,
            &self.outbox,
            &self.clock,
            &self.key,
            &self.cfg,
            t,
        )
        .await;
    }

    /// Moves the wall clock and tokio's paused clock forward together.
    pub async fn advance(&self, d: Duration) {
        self.clock.advance(d);
        tokio::time::sleep(d).await;
    }
}

async fn start(
    repo: &Arc<Gated>,
    outbox: &Arc<TestOutbox>,
    clock: &TestClock,
    key: &Arc<LedgerKey>,
    cfg: &LedgerConfig,
    tuning: Option<WriterTuning>,
) -> LedgerWriter {
    try_start(repo, outbox, clock, key, cfg, tuning)
        .await
        .unwrap()
}

/// `start`, or `start_with` when `tuning` is given; the error, if any.
pub async fn try_start(
    repo: &Arc<Gated>,
    outbox: &Arc<TestOutbox>,
    clock: &TestClock,
    key: &Arc<LedgerKey>,
    cfg: &LedgerConfig,
    tuning: Option<WriterTuning>,
) -> Result<LedgerWriter, fort_core::ledger::LedgerError> {
    let deps = WriterDeps {
        ledger: Arc::clone(repo) as Arc<dyn LedgerRepo>,
        outbox: Arc::clone(outbox) as Arc<dyn LedgerOutboxRepo>,
        clock: Arc::new(clock.clone()),
        key: Arc::clone(key),
        config: cfg.clone(),
    };
    match tuning {
        Some(t) => LedgerWriter::start_with(deps, t).await,
        None => LedgerWriter::start(deps).await,
    }
}

/// True when a stored checkpoint row's signature verifies with `key`.
pub fn verifies(key: &LedgerKey, c: &Checkpoint) -> bool {
    let body: CheckpointBody = serde_json::from_slice(&c.checkpoint_jcs).unwrap();
    let hex = c.signature.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    });
    let signed = SignedCheckpoint {
        body,
        signature: Ed25519Signature::new(hex).unwrap(),
    };
    keys::verify_checkpoint(&key.verifying_key(), &signed)
}
