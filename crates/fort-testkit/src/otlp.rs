//! OTLP test support (M06d): the neutral client of `fort_openshell::otlp::client`, a pausable
//! `ledger.db` fake, and [`OtlpHarness`], which runs the real receiver, the real ingest and the
//! real writer over it, so the receiver's tests never name `fort-ledger` (architecture §B).

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::ledger::LedgerConfig;
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{DecisionSink, LedgerId, SealedEntry, Seq, StreamId};
use fort_core::provider::SecretString;
use fort_core::runtime::{SandboxIndex, SandboxName};
use fort_core::{AgentId, Clock, Generation, SandboxId, TimestampMs};
use fort_ledger::ingest::{IngestConfig, IngestCounters, IngestDeps, LedgerIngest};
use fort_ledger::keys::LedgerKey;
use fort_ledger::writer::{LedgerWriter, WriterDeps};
pub use fort_openshell::otlp::client::*;
use fort_openshell::otlp::{OtlpConfig, OtlpCounters, OtlpError, OtlpReceiver};
use fort_store::StoreError;
use fort_store::repos::{LedgerOutboxRepo, LedgerRepo};
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerKey as KeyRow, LedgerMeta,
    LedgerSnapshot, StreamHead, StreamSummary,
};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::{FakeStore, TestClock};

/// A harness could not start.
#[derive(Debug, thiserror::Error)]
#[error("otlp harness: {0}")]
pub struct HarnessError(String);

fn err(e: impl std::fmt::Display) -> HarnessError {
    HarnessError(e.to_string())
}

/// The time every harness starts at.
const T0: TimestampMs = TimestampMs::from_millis(1_792_699_800_000);

/// [`FakeStore`] as `ledger.db`, whose `append_batch` can be paused and whose `ocsf_seen` can
/// be made to fail.
#[derive(Debug)]
pub struct PausableLedger {
    /// The store.
    pub store: FakeStore,
    open: watch::Sender<bool>,
    waiting: AtomicUsize,
    /// `ocsf_seen` fails while set.
    pub fail_seen: AtomicBool,
}

impl Default for PausableLedger {
    fn default() -> Self {
        Self {
            store: FakeStore::new(),
            open: watch::Sender::new(true),
            waiting: AtomicUsize::new(0),
            fail_seen: AtomicBool::new(false),
        }
    }
}

impl PausableLedger {
    /// `append_batch` waits until [`Self::resume`].
    pub fn pause(&self) {
        self.open.send_replace(false);
    }

    /// Lets `append_batch` run again.
    pub fn resume(&self) {
        self.open.send_replace(true);
    }

    /// Waits until the writer is blocked in a paused `append_batch`.
    pub async fn until_blocked(&self) {
        while self.waiting.load(Ordering::SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }
}

#[async_trait]
impl LedgerRepo for PausableLedger {
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        self.store.meta().await
    }
    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError> {
        self.store.init_meta(m).await
    }
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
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
        self.store.append_batch(b).await
    }
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError> {
        if self.fail_seen.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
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
        self.store.free_bytes().await
    }
}

/// A running writer over `store`: `ledger_meta` and a fixed signing key are created on first
/// use, as fortd's start-up does.
pub async fn ledger_writer(
    store: &Arc<PausableLedger>,
    cfg: &LedgerConfig,
) -> Result<LedgerWriter, HarnessError> {
    let key = Arc::new(LedgerKey::from_seed(&[7; 32]).map_err(err)?);
    if store.store.meta().await.is_err() {
        let ledger_id = LedgerId::parse_upper("01JB2K6Y8Q9V3W4X5Y6Z7A8B9C").map_err(err)?;
        let meta = LedgerMeta {
            ledger_id,
            epoch: 1,
            created_at: T0,
        };
        let row = KeyRow {
            key_id: key.key_id().clone(),
            alg: "ed25519".to_owned(),
            purpose: "checkpoint".to_owned(),
            public_key: key.verifying_key().to_bytes().to_vec(),
            introduced_seq: Seq::FIRST,
            retired_seq: None,
        };
        let keys = AppendBatch {
            keys: vec![row],
            ..AppendBatch::default()
        };
        let init = async {
            store.store.init_meta(&meta).await?;
            store.store.append_batch(&keys).await
        };
        init.await.map_err(err)?;
    }
    LedgerWriter::start(WriterDeps {
        ledger: Arc::clone(store) as Arc<dyn LedgerRepo>,
        outbox: Arc::new(FakeStore::new()) as Arc<dyn LedgerOutboxRepo>,
        clock: Arc::new(TestClock::new(T0)),
        key,
        config: cfg.clone(),
    })
    .await
    .map_err(err)
}

/// What a harness runs with.
#[derive(Clone, Debug)]
pub struct HarnessOpts {
    /// `[ledger]`, used unvalidated; its `otlp` section configures the receiver.
    pub ledger: LedgerConfig,
    /// Sandboxes the index knows: `(id, name, agent)`.
    pub index_entries: Vec<(SandboxId, SandboxName, AgentId)>,
}

impl Default for HarnessOpts {
    /// The design/04 §5 defaults, with a 300 ms ack timeout.
    fn default() -> Self {
        let mut ledger = LedgerConfig::default();
        ledger.otlp.durable_ack_timeout_ms = 300;
        Self {
            ledger,
            index_entries: Vec::new(),
        }
    }
}

/// The real receiver, ingest and writer over a [`PausableLedger`], on `127.0.0.1:<random>`.
pub struct OtlpHarness {
    /// Where the receiver listens.
    pub addr: SocketAddr,
    /// The bearer token.
    pub token: String,
    /// `ledger.db`.
    pub store: Arc<PausableLedger>,
    /// The writer's decision queue (LED-013).
    pub writer: Arc<dyn DecisionSink>,
    /// The receiver's counts.
    pub receiver_counters: Arc<OtlpCounters>,
    /// The ingest's counts.
    pub ingest_counters: Arc<IngestCounters>,
    handle: LedgerWriter,
    shutdown: CancellationToken,
    server: JoinHandle<Result<(), OtlpError>>,
}

impl OtlpHarness {
    /// A harness over a new store.
    pub async fn start(opts: HarnessOpts) -> Result<Self, HarnessError> {
        Self::start_on(Arc::new(PausableLedger::default()), opts).await
    }

    /// A harness over `store` (a restart keeps what was committed).
    pub async fn start_on(
        store: Arc<PausableLedger>,
        opts: HarnessOpts,
    ) -> Result<Self, HarnessError> {
        let handle = ledger_writer(&store, &opts.ledger).await?;
        let index = Arc::new(SandboxIndex::new());
        for (id, name, agent) in opts.index_entries {
            index.insert(id, name, agent, Generation::FIRST);
        }
        let ingest = LedgerIngest::new(IngestDeps {
            writer: handle.clone(),
            ledger: Arc::clone(&store) as Arc<dyn LedgerRepo>,
            index,
            clock: Arc::new(TestClock::new(T0)) as Arc<dyn Clock>,
            config: IngestConfig::from_config(&opts.ledger),
        });
        let ingest_counters = ingest.counters();
        let token = ulid::Ulid::generate().to_string();
        let cfg = OtlpConfig::from_config(&opts.ledger, SecretString::new(token.clone()));
        let receiver = OtlpReceiver::new(cfg, Arc::new(ingest)).map_err(err)?;
        let receiver_counters = receiver.counters();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(err)?;
        let addr = listener.local_addr().map_err(err)?;
        let shutdown = CancellationToken::new();
        let serve = receiver.start(listener, shutdown.clone()).map_err(err)?;
        let server = tokio::spawn(serve);
        Ok(Self {
            addr,
            token,
            store,
            writer: Arc::new(handle.clone()),
            receiver_counters,
            ingest_counters,
            handle,
            shutdown,
            server,
        })
    }

    /// A client sending the right bearer.
    pub async fn client(&self) -> Result<OtlpClient, tonic::Status> {
        self.client_with(&[format!("Bearer {}", self.token)], false)
            .await
    }

    /// A client sending each of `auth` as an `authorization` header.
    pub async fn client_with(
        &self,
        auth: &[String],
        gzip: bool,
    ) -> Result<OtlpClient, tonic::Status> {
        connect(self.addr, auth, gzip).await
    }

    /// The committed entries of `stream`.
    pub async fn entries(&self, stream: &StreamId) -> Vec<SealedEntry> {
        let last = Seq::new(Seq::MAX).unwrap_or(Seq::FIRST);
        self.store
            .store
            .range(stream, Seq::FIRST, last)
            .await
            .unwrap_or_default()
    }

    /// Every committed `ocsf` and `loss` entry, stream by stream, in order.
    pub async fn all_evidence(&self) -> Vec<SealedEntry> {
        let mut out = Vec::new();
        for s in self.store.store.streams().await.unwrap_or_default() {
            let entries = self.entries(&s.stream_id).await;
            out.extend(
                entries
                    .into_iter()
                    .filter(|e| matches!(e.core.body, EntryBody::Ocsf(_) | EntryBody::Loss(_))),
            );
        }
        out
    }

    /// Waits until every queued ingest job has its writer answer.
    pub async fn settled(&self) {
        while self.ingest_counters.jobs_in_flight.load(Ordering::SeqCst) != 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// Closes the writer (every later ingest is `Unavailable`).
    pub async fn close_writer(&self) {
        self.handle.close().await;
    }

    /// Stops the receiver and closes the writer.
    pub async fn stop(self) {
        self.shutdown.cancel();
        self.handle.close().await;
    }
}

/// A harness dropped without [`OtlpHarness::stop`] stops serving at once.
impl Drop for OtlpHarness {
    fn drop(&mut self) {
        self.server.abort();
    }
}
