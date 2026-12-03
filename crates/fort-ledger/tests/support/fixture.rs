//! M06e fixtures: a keyed ledger built through the real writer over a store that can inject
//! faults into what it returns and counts `purge_prefix` calls; record builders; export
//! helpers; and a tiny ustar reader for checking the archive's headers.

#![allow(dead_code, clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ed25519_dalek::VerifyingKey;
use fort_config::ledger::LedgerConfig;
use fort_core::Clock;
use fort_core::ledger::payload::{EntryBody, ExportId, GlobalPolicyCleared};
use fort_core::ledger::{
    Actor, CheckpointRef, DurableSink, LedgerId, LedgerRecord, SealedEntry, Seq, StreamId,
    StreamRef, TimestampMs, Via,
};
use fort_ledger::export::{
    ExportDeps, ExportError, ExportOut, ExportRequest, ExportSummary, ExportedBy, export,
};
use fort_ledger::keys::LedgerKey;
use fort_ledger::writer::{LedgerWriter, WriterDeps};
use fort_store::StoreError;
use fort_store::repos::{LedgerOutboxRepo, LedgerRepo};
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerKey as KeyRow, LedgerMeta,
    LedgerSnapshot, StreamHead, StreamSummary,
};
use fort_testkit::TestClock;
use fort_testkit::repos::FakeStore;

use crate::support::{T0, TestOutbox, WAIT, agent, core, key, key_rec, system, vectors};

pub const DAY: Duration = Duration::from_hours(24);

/// A hook that rewrites what the store returns.
type Hook<T> = Option<Arc<dyn Fn(&mut T) + Send + Sync>>;

/// Faults applied to reads (never to the stored data).
#[derive(Default)]
pub struct Edit {
    pub meta: Hook<LedgerMeta>,
    pub streams: Hook<Vec<StreamSummary>>,
    pub range: Hook<Vec<SealedEntry>>,
    /// Applied to `last_checkpoints`, `checkpoints` and snapshots.
    pub checkpoints: Hook<Vec<Checkpoint>>,
}

/// `FakeStore` with read faults, a failing `quick_check` switch and a `purge_prefix` counter.
pub struct Faulty {
    pub store: FakeStore,
    pub corrupt: AtomicBool,
    pub purges: AtomicU32,
    pub edit: Mutex<Edit>,
    /// A read pool of one: while a snapshot is alive, every other read is `Busy`.
    pub one_reader: AtomicBool,
    live: Arc<AtomicUsize>,
}

/// A snapshot with the checkpoint fault, holding the only reader (if counted) until dropped.
struct Held(
    Box<dyn LedgerSnapshot>,
    Option<Arc<AtomicUsize>>,
    Hook<Vec<Checkpoint>>,
);

impl Drop for Held {
    fn drop(&mut self) {
        if let Some(live) = &self.1 {
            live.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

#[async_trait]
impl LedgerSnapshot for Held {
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.0.streams().await
    }
    async fn range(&self, s: &StreamId, a: Seq, b: Seq) -> Result<Vec<SealedEntry>, StoreError> {
        self.0.range(s, a, b).await
    }
    async fn checkpoints(
        &self,
        s: &StreamId,
        a: Seq,
        b: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        let mut v = self.0.checkpoints(s, a, b).await?;
        if let Some(f) = &self.2 {
            f(&mut v);
        }
        Ok(v)
    }
    async fn keys(&self) -> Result<Vec<KeyRow>, StoreError> {
        self.0.keys().await
    }
}

impl Faulty {
    pub fn new() -> Self {
        Self {
            store: FakeStore::new(),
            corrupt: AtomicBool::new(false),
            purges: AtomicU32::new(0),
            edit: Mutex::new(Edit::default()),
            one_reader: AtomicBool::new(false),
            live: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn reader(&self) -> Result<(), StoreError> {
        let busy = self.one_reader.load(Ordering::SeqCst) && self.live.load(Ordering::SeqCst) > 0;
        if busy { Err(StoreError::Busy) } else { Ok(()) }
    }

    fn apply<T>(&self, pick: impl Fn(&Edit) -> &Hook<T>, mut v: T) -> T {
        if let Some(f) = pick(&self.edit.lock().unwrap()) {
            f(&mut v);
        }
        v
    }
}

#[async_trait]
impl LedgerRepo for Faulty {
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        self.reader()?;
        Ok(self.apply(|e| &e.meta, self.store.meta().await?))
    }
    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError> {
        self.store.init_meta(m).await
    }
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
        self.reader()?;
        self.store.heads().await
    }
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        self.reader()?;
        let v = self.store.last_checkpoints().await?;
        Ok(self.apply(|e| &e.checkpoints, v))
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
        self.purges.fetch_add(1, Ordering::SeqCst);
        self.store.purge_prefix(s, to, p).await
    }
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        self.reader()?;
        self.store.query(q).await
    }
    async fn range(&self, s: &StreamId, a: Seq, b: Seq) -> Result<Vec<SealedEntry>, StoreError> {
        self.reader()?;
        Ok(self.apply(|e| &e.range, self.store.range(s, a, b).await?))
    }
    async fn checkpoints(
        &self,
        s: &StreamId,
        a: Seq,
        b: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        self.reader()?;
        let v = self.store.checkpoints(s, a, b).await?;
        Ok(self.apply(|e| &e.checkpoints, v))
    }
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.reader()?;
        Ok(self.apply(|e| &e.streams, self.store.streams().await?))
    }
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        self.reader()?;
        let snap = self.store.snapshot().await?;
        let live = self
            .one_reader
            .load(Ordering::SeqCst)
            .then(|| Arc::clone(&self.live));
        if let Some(l) = &live {
            l.fetch_add(1, Ordering::SeqCst);
        }
        let cps = self.edit.lock().unwrap().checkpoints.clone();
        Ok(Box::new(Held(snap, live, cps)))
    }
    async fn quick_check(&self) -> Result<(), StoreError> {
        self.reader()?;
        if self.corrupt.load(Ordering::SeqCst) {
            return Err(StoreError::Corrupt);
        }
        self.store.quick_check().await
    }
    async fn free_bytes(&self) -> Result<u64, StoreError> {
        self.store.free_bytes().await
    }
}

/// The vectors' ledger id.
pub fn ledger_id() -> LedgerId {
    LedgerId::parse_upper(vectors()["ledger_id"].as_str().unwrap()).unwrap()
}

pub fn meta() -> LedgerMeta {
    LedgerMeta {
        ledger_id: ledger_id(),
        epoch: 1,
        created_at: T0,
    }
}

/// A second agent stream.
pub fn other() -> StreamId {
    StreamId::new("agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9D").unwrap()
}

/// A key `ledger_keys` does not hold.
pub fn stranger() -> LedgerKey {
    LedgerKey::from_seed(&[7; 32]).unwrap()
}

/// A record on `stream` at `ts`: `global_policy_cleared` on `system`, else a `loss`.
pub fn rec(stream: &StreamId, ts: TimestampMs) -> LedgerRecord {
    if stream == &system() {
        let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
        return LedgerRecord::new(StreamRef::System, ts, Actor::System {}, None, body, None)
            .unwrap();
    }
    let body = core("e3").body;
    LedgerRecord::new(
        StreamRef::from(stream),
        ts,
        Actor::Runtime {},
        None,
        body,
        None,
    )
    .unwrap()
}

/// A running writer over a [`Faulty`] store.
pub struct Fx {
    pub repo: Arc<Faulty>,
    pub outbox: Arc<TestOutbox>,
    pub clock: TestClock,
    pub key: Arc<LedgerKey>,
    pub writer: LedgerWriter,
}

impl Fx {
    /// `ledger_meta` and a writer; when `keyed`, the key's `key_introduced` is `system` seq 1
    /// at `T0`, through the writer.
    pub async fn new(keyed: bool) -> Self {
        let repo = Arc::new(Faulty::new());
        repo.store.init_meta(&meta()).await.unwrap();
        let (outbox, clock) = (Arc::new(TestOutbox::default()), TestClock::new(T0));
        let key = key();
        let writer = start(&repo, &outbox, &clock, &key).await;
        let fx = Self {
            repo,
            outbox,
            clock,
            key,
            writer,
        };
        if keyed {
            fx.writer
                .record_durable(key_rec(&fx.key, 0), WAIT)
                .await
                .unwrap();
        }
        fx
    }

    /// `system`: key + 2 entries; `agent`: 3; `other`: 2; a checkpoint on each; then 2 more
    /// `agent` entries left uncovered. The writer keeps running.
    pub async fn standard() -> Self {
        let fx = Self::new(true).await;
        fx.add(&system(), 2).await;
        fx.add(&agent(), 3).await;
        fx.add(&other(), 2).await;
        for s in [system(), agent(), other()] {
            fx.checkpoint(&s).await;
        }
        fx.add(&agent(), 2).await;
        fx
    }

    /// `n` records on `stream` at the wall clock's time.
    pub async fn add(&self, stream: &StreamId, n: usize) {
        for _ in 0..n {
            let r = rec(stream, self.clock.now());
            self.writer.record_durable(r, WAIT).await.unwrap();
        }
    }

    pub async fn checkpoint(&self, stream: &StreamId) -> CheckpointRef {
        self.writer.force_checkpoint(stream, WAIT).await.unwrap()
    }

    pub async fn restart(&mut self) {
        self.writer.close().await;
        self.writer = start(&self.repo, &self.outbox, &self.clock, &self.key).await;
    }

    /// Sets read faults.
    pub fn fault(&self, f: impl FnOnce(&mut Edit)) {
        f(&mut self.repo.edit.lock().unwrap());
    }

    /// Clears every fault.
    pub fn heal(&self) {
        *self.repo.edit.lock().unwrap() = Edit::default();
        self.repo.corrupt.store(false, Ordering::SeqCst);
    }

    pub fn trusted(&self) -> Vec<VerifyingKey> {
        vec![self.key.verifying_key()]
    }

    /// The stored entries of a stream.
    pub async fn entries(&self, s: &StreamId) -> Vec<SealedEntry> {
        let all = Seq::new(Seq::MAX).unwrap();
        self.repo.store.range(s, Seq::FIRST, all).await.unwrap()
    }

    pub async fn summary(&self, s: &StreamId) -> StreamSummary {
        let all = self.repo.store.streams().await.unwrap();
        all.into_iter().find(|x| &x.stream_id == s).unwrap()
    }

    /// Exports `streams` as a tar held in memory.
    pub async fn export_tar(
        &self,
        streams: &[StreamId],
        from: Option<TimestampMs>,
    ) -> Result<(Vec<u8>, ExportSummary), ExportError> {
        let mut tar = Vec::new();
        let (deps, req) = (self.deps(), request(streams, from));
        // The RPC streams the export from a spawned task, so the future must be `Send`.
        let s = send(export(&deps, &req, ExportOut::Tar(&mut tar))).await?;
        Ok((tar, s))
    }

    pub fn deps(&self) -> ExportDeps<'_> {
        ExportDeps {
            repo: self.repo.as_ref(),
            sink: &self.writer,
            key: &self.key,
            clock: &self.clock,
            timeout: WAIT,
        }
    }
}

/// An export request by fortd itself through the CLI.
pub fn request(streams: &[StreamId], from: Option<TimestampMs>) -> ExportRequest {
    ExportRequest {
        export_id: ExportId::parse_upper("01JB2M00000000000000000000").unwrap(),
        streams: streams.to_vec(),
        from,
        to: None,
        created_by: ExportedBy {
            actor: Actor::System {},
            via: Via::Cli,
        },
        fort_version: "0.1.0".to_owned(),
        openshell_version: "v0.1.5".to_owned(),
        ledger_schema_version: 1,
    }
}

fn send<T: Send>(t: T) -> T {
    t
}

async fn start(
    repo: &Arc<Faulty>,
    outbox: &Arc<TestOutbox>,
    clock: &TestClock,
    key: &Arc<LedgerKey>,
) -> LedgerWriter {
    LedgerWriter::start(WriterDeps {
        ledger: Arc::clone(repo) as Arc<dyn LedgerRepo>,
        outbox: Arc::clone(outbox) as Arc<dyn LedgerOutboxRepo>,
        clock: Arc::new(clock.clone()),
        key: Arc::clone(key),
        config: LedgerConfig::default(),
    })
    .await
    .unwrap()
}

/// One archive member: its path, raw header and data.
pub struct Member {
    pub path: String,
    pub header: Vec<u8>,
    pub data: Vec<u8>,
}

/// Every member of a ustar archive, in order, and the bytes after the last one.
pub fn members(tar: &[u8]) -> (Vec<Member>, Vec<u8>) {
    let mut out = Vec::new();
    let mut pos = 0;
    while tar[pos..pos + 512].iter().any(|b| *b != 0) {
        let h = &tar[pos..pos + 512];
        let name = h[..100].split(|b| *b == 0).next().unwrap();
        let size_text = std::str::from_utf8(&h[124..135]).unwrap();
        let size = usize::from_str_radix(size_text, 8).unwrap();
        out.push(Member {
            path: String::from_utf8(name.to_vec()).unwrap(),
            header: h.to_vec(),
            data: tar[pos + 512..pos + 512 + size].to_vec(),
        });
        pos += 512 + size.next_multiple_of(512);
    }
    (out, tar[pos..].to_vec())
}

/// The data of the member at `path`.
pub fn member(tar: &[u8], path: &str) -> Vec<u8> {
    members(tar)
        .0
        .into_iter()
        .find(|m| m.path == path)
        .unwrap()
        .data
}
