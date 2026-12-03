//! The single ledger writer (design/04 §3.2, LED-010): the only place `seq`, `prev_hash` and
//! `hash` are assigned. [`LedgerWriter`] is the handle every caller holds; one task owns the
//! writes. Gate records go through a bounded decision queue with reservable slots (LED-005);
//! OCSF ingest has its own, lower-priority queue and byte budget (LED-013); the `state.db`
//! outbox is drained idempotently (LED-017); free disk is checked on every call (LED-019); and
//! every stream is checkpointed by count, by time and on demand (LED-003, R70).

mod batch;
mod commit;
mod disk;
mod health;
mod outbox;
mod queue;
mod supervisor;
mod task;

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::ledger::LedgerConfig;
use fort_core::ledger::{
    CheckpointRef, DecisionSink, DurableSink, EntryRef, IngestError, KeyId, LedgerError,
    LedgerRecord, LedgerUnavailable, RecordSlot, RecordTicket, Seq, StreamId, StreamRef,
};
use fort_core::{Clock, Heartbeat};
use fort_store::repos::{LedgerOutboxRepo, LedgerRepo};
use fort_store::types::{LedgerMeta, StreamHead, TimestampMs};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Mutex, Notify, Semaphore, TryAcquireError, mpsc, oneshot, watch};
use tokio::time::Instant;

pub use queue::{IngestJob, IngestWait};

use crate::keys::LedgerKey;
use crate::retention::Purged;
use crate::seal::{Head, StreamHeads};
use disk::Disk;
use queue::{Cmd, Queued};

/// What the writer needs (`fortd` builds it after start-up has created `ledger_meta`,
/// design/04 §3.7).
pub struct WriterDeps {
    /// `ledger.db`.
    pub ledger: Arc<dyn LedgerRepo>,
    /// `state.db`'s `ledger_outbox`.
    pub outbox: Arc<dyn LedgerOutboxRepo>,
    /// Entry and checkpoint times.
    pub clock: Arc<dyn Clock>,
    /// The checkpoint signing key.
    pub key: Arc<LedgerKey>,
    /// `[ledger]`.
    pub config: LedgerConfig,
}

/// Writer timings a test may change. [`LedgerWriter::start`] uses the defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriterTuning {
    /// The gap between polls of `state.db`'s outbox, which a wake (`wake_outbox`) and a
    /// checkpoint barrier also drain. Default 250 ms; zero is refused.
    pub outbox_every: Duration,
}

impl WriterTuning {
    /// A zero interval would poll in a busy loop: refused.
    fn check(self) -> Result<(), LedgerError> {
        if self.outbox_every.is_zero() {
            return Err(LedgerError::Invalid("outbox_every must be above zero"));
        }
        Ok(())
    }
}

impl Default for WriterTuning {
    fn default() -> Self {
        Self {
            outbox_every: task::OUTBOX_EVERY,
        }
    }
}

/// The handle's side of the writer.
struct Shared {
    decisions: mpsc::Sender<Cmd>,
    ingest: mpsc::Sender<Queued>,
    ingest_bytes: Arc<Semaphore>,
    /// Acceptance numbers of ingest jobs (the checkpoint barrier).
    ingest_seq: AtomicU64,
    disk: Arc<Disk>,
    wake: Arc<Notify>,
    closed: AtomicBool,
    /// Whether calls are taken: refused while the writer restarts (FU-SPA-504) and once down.
    phase: supervisor::PhaseCell,
    close_tx: watch::Sender<bool>,
    /// Becomes true when the task has finished (and closes if it ended any other way), so
    /// every `close` caller, concurrent or after a cancelled one, waits for the same end.
    done: watch::Receiver<bool>,
    /// Progress of the writer task, for the watchdog (OPS-012): see [`LedgerWriter::heartbeat`].
    beat: Heartbeat,
    /// Bumped once per committed checkpoint batch (`checkpoints()`).
    checkpoints: Arc<watch::Sender<u64>>,
    /// What the task publishes for `writer_health` (`GetStats`).
    health: Arc<health::Health>,
}

/// The ledger writer's handle; clones share one writer. Implements the core [`DecisionSink`]
/// and [`DurableSink`].
#[derive(Clone)]
pub struct LedgerWriter {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for LedgerWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LedgerWriter")
    }
}

/// When the key's stored `key_introduced` entry was sealed; `None` when `ledger_keys` does not
/// hold the key. A row whose entry is not stored here bounds nothing, as for the verifier.
async fn key_introduced_at(
    ledger: &dyn LedgerRepo,
    id: &KeyId,
) -> Result<Option<TimestampMs>, LedgerError> {
    let storage = |_| LedgerError::Storage;
    let snap = ledger.snapshot().await.map_err(storage)?;
    let keys = snap.keys().await.map_err(storage)?;
    // A snapshot holds a reader until dropped (the pool may have one): release it first.
    drop(snap);
    let Some(k) = keys.iter().find(|k| &k.key_id == id) else {
        return Ok(None);
    };
    let system = StreamRef::System.id();
    let entry = ledger
        .range(&system, k.introduced_seq, k.introduced_seq)
        .await
        .map_err(storage)?;
    let at = entry
        .first()
        .map_or(TimestampMs::from_millis(0), |e| e.core.ts);
    Ok(Some(at))
}

/// The handle and the task's ends of the channels.
fn channels(
    cfg: &LedgerConfig,
    beat: Heartbeat,
) -> (
    Shared,
    mpsc::Receiver<Cmd>,
    mpsc::Receiver<Queued>,
    watch::Receiver<bool>,
    watch::Sender<bool>,
) {
    let cap = |n: u32| usize::try_from(n.max(1)).unwrap_or(usize::MAX);
    let (decisions, rx_dec) = mpsc::channel(cap(cfg.decision_queue_capacity));
    let (ingest, rx_ing) = mpsc::channel(cap(cfg.ingest_queue_requests));
    let (close_tx, close_rx) = watch::channel(false);
    let (done_tx, done) = watch::channel(false);
    let budget = usize::try_from(cfg.ingest_queue_max_bytes)
        .unwrap_or(usize::MAX)
        .min(Semaphore::MAX_PERMITS);
    let shared = Shared {
        decisions,
        ingest,
        ingest_bytes: Arc::new(Semaphore::new(budget)),
        ingest_seq: AtomicU64::new(0),
        disk: Arc::new(Disk::default()),
        wake: Arc::new(Notify::new()),
        closed: AtomicBool::new(false),
        phase: supervisor::PhaseCell::new(supervisor::Phase::Running),
        close_tx,
        done,
        beat,
        checkpoints: Arc::new(watch::channel(0).0),
        health: Arc::new(health::Health::default()),
    };
    (shared, rx_dec, rx_ing, close_rx, done_tx)
}

impl LedgerWriter {
    /// The writer task's progress for the watchdog (OPS-012). The task ticks at the top of
    /// every loop turn (an idle writer turns at least every 5 s, on its disk check) and each
    /// time a store write returns, whether it succeeded or failed: a degraded writer that
    /// keeps retrying is alive (callers are refused, LED-005), while one blocked inside a store
    /// write that never returns is wedged, and its age grows.
    pub fn heartbeat(&self) -> Heartbeat {
        self.shared.beat.clone()
    }

    /// A writer that is not running: every call fails with [`LedgerUnavailable::Stopped`]
    /// (`arc_fail_ledger_unavailable`), so every caller denies (LED-005).
    pub fn stopped() -> Self {
        let (shared, ..) = channels(&LedgerConfig::default(), Heartbeat::ticking());
        shared.closed.store(true, Ordering::SeqCst);
        shared.phase.set(supervisor::Phase::Down);
        Self {
            shared: Arc::new(shared),
        }
    }

    /// Loads the stored heads, last checkpoints and keys, measures free disk, and starts the
    /// task. `ledger_meta` must exist (start-up creates it); any store error fails start. Until
    /// the signing key's `key_introduced` is stored, no checkpoint is signed (design/04 §3.4).
    pub async fn start(deps: WriterDeps) -> Result<Self, LedgerError> {
        Self::start_with(deps, WriterTuning::default()).await
    }

    /// As [`Self::start`], with `tuning`; a zero `outbox_every` is `Invalid`.
    pub async fn start_with(deps: WriterDeps, tuning: WriterTuning) -> Result<Self, LedgerError> {
        tuning.check()?;
        let cfg = deps.config;
        let beat = Heartbeat::with_clock(Arc::clone(&deps.clock), false);
        beat.tick();
        let (shared, rx_dec, rx_ing, close_rx, done_tx) = channels(&cfg, beat.clone());
        let deps = supervisor::Deps {
            ledger: deps.ledger,
            outbox_repo: deps.outbox,
            clock: deps.clock,
            cfg,
            key: deps.key,
            outbox_every: tuning.outbox_every,
            disk: Arc::clone(&shared.disk),
            wake: Arc::clone(&shared.wake),
            checkpoints: Arc::clone(&shared.checkpoints),
            beat,
            health: Arc::clone(&shared.health),
        };
        let queues = Arc::new(Mutex::new(supervisor::Queues {
            rx_dec,
            rx_ing,
            close_rx,
            deferred: VecDeque::new(),
        }));
        let first = task::Task::load(&deps, &queues).await?;
        let shared = Arc::new(shared);
        tokio::spawn(supervisor::supervise(
            Arc::downgrade(&shared),
            deps,
            queues,
            first,
            done_tx,
        ));
        Ok(Self { shared })
    }

    /// Stops accepting, commits everything already accepted (retrying a stalled batch, never
    /// dropping it), drains the outbox, checkpoints every stream with uncovered entries, and
    /// waits for the task to end. Every caller waits, including concurrent ones and those after
    /// a cancelled `close`. `fortd` seals `daemon_stop` first (design/04 §3.7).
    pub async fn close(&self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        let _ = self.shared.close_tx.send(true);
        let mut done = self.shared.done.clone();
        // `Err` means the task ended without saying so (it panicked): nothing is left to wait for.
        let _ = done.wait_for(|d| *d).await;
    }

    /// A counter bumped after every committed checkpoint, whatever caused it (the cadence, a
    /// barrier, an export, a purge, the close): what `fortd` saves its heads after (SPA-466).
    pub fn checkpoints(&self) -> watch::Receiver<u64> {
        self.shared.checkpoints.subscribe()
    }

    /// A `state.db` unit of work wrote outbox rows: drain now rather than at the next poll.
    pub fn wake_outbox(&self) {
        self.shared.wake.notify_one();
    }

    /// Queues one OTLP request's records on the ingest queue (M06d's `EvidenceIngest`). Refused
    /// with `Busy` when the queue or its byte budget is full, and with `Unavailable` when the
    /// writer is closed or free disk is below `ledger.min_free_bytes` (LED-019). Decisions are
    /// never refused for ingest load (LED-013).
    pub fn try_ingest(&self, job: IngestJob) -> Result<IngestWait, IngestError> {
        let s = &self.shared;
        if s.closed.load(Ordering::SeqCst)
            || s.phase.get() != supervisor::Phase::Running
            || s.disk.low()
        {
            return Err(IngestError::Unavailable);
        }
        let bytes = u32::try_from(job.bytes).map_err(|_| IngestError::Busy)?;
        let budget = Arc::clone(&s.ingest_bytes)
            .try_acquire_many_owned(bytes)
            .map_err(|e| match e {
                TryAcquireError::NoPermits => IngestError::Busy,
                TryAcquireError::Closed => IngestError::Unavailable,
            })?;
        let permit = s.ingest.clone().try_reserve_owned().map_err(|e| match e {
            TrySendError::Full(_) => IngestError::Busy,
            TrySendError::Closed(_) => IngestError::Unavailable,
        })?;
        let (reply, rx) = oneshot::channel();
        let n = s.ingest_seq.fetch_add(1, Ordering::SeqCst);
        permit.send(Queued {
            job,
            n,
            reply,
            bytes: budget,
        });
        Ok(IngestWait(rx))
    }

    /// The retention purge of `stream` up to the checkpoint at `to` (design/04 §3.8): after a
    /// checkpoint barrier, the writer seals the signed `purge` entry and deletes the prefix in
    /// one transaction (LED-002, LED-010). Crate-private: only [`crate::retention`] calls it,
    /// and no API purges.
    pub(crate) async fn purge(
        &self,
        stream: &StreamId,
        to: Seq,
        max_age_days: u32,
        timeout: Duration,
    ) -> Result<Purged, LedgerError> {
        let ingest_mark = self.shared.ingest_seq.load(Ordering::SeqCst);
        let stream = stream.clone();
        self.send_and_wait(timeout, |reply| Cmd::Purge {
            stream,
            to,
            max_age_days,
            ingest_mark,
            reply,
        })
        .await
    }

    /// Refuses when closed, while the writer restarts, or when free disk is critical (LED-019).
    fn admit(&self) -> Result<(), LedgerUnavailable> {
        if self.shared.closed.load(Ordering::SeqCst)
            || self.shared.phase.get() != supervisor::Phase::Running
        {
            Err(LedgerUnavailable::Stopped)
        } else if self.shared.disk.critical() {
            Err(LedgerUnavailable::DiskCritical)
        } else {
            Ok(())
        }
    }

    /// Waits up to `timeout` for room on the decision queue, sends the command `make` builds,
    /// and waits for its reply.
    async fn send_and_wait<T>(
        &self,
        timeout: Duration,
        make: impl FnOnce(oneshot::Sender<Result<T, LedgerError>>) -> Cmd,
    ) -> Result<T, LedgerError> {
        self.admit()?;
        let tx = self.shared.decisions.clone();
        let (reply, rx) = oneshot::channel();
        let deadline = Instant::now() + timeout;
        let permit = tokio::time::timeout_at(deadline, tx.reserve_owned())
            .await
            .map_err(|_| LedgerError::Timeout)?
            .map_err(|_| LedgerUnavailable::Stopped)?;
        permit.send(make(reply));
        queue::wait(rx, deadline.saturating_duration_since(Instant::now())).await
    }
}

impl DecisionSink for LedgerWriter {
    fn try_reserve(&self) -> Result<RecordSlot, LedgerUnavailable> {
        self.admit()?;
        let permit = self
            .shared
            .decisions
            .clone()
            .try_reserve_owned()
            .map_err(|e| match e {
                TrySendError::Full(_) => LedgerUnavailable::QueueFull,
                TrySendError::Closed(_) => LedgerUnavailable::Stopped,
            })?;
        Ok(RecordSlot::new(move |rec: LedgerRecord| {
            let (reply, rx) = oneshot::channel();
            permit.send(Cmd::Record { rec, reply });
            queue::ticket(rx)
        }))
    }

    fn try_record(&self, rec: LedgerRecord) -> Result<RecordTicket, LedgerUnavailable> {
        Ok(self.try_reserve()?.record(rec))
    }
}

#[async_trait]
impl DurableSink for LedgerWriter {
    async fn record_durable(
        &self,
        rec: LedgerRecord,
        timeout: Duration,
    ) -> Result<EntryRef, LedgerError> {
        self.send_and_wait(timeout, |reply| Cmd::Record { rec, reply })
            .await
    }

    async fn force_checkpoint(
        &self,
        stream: &StreamId,
        timeout: Duration,
    ) -> Result<CheckpointRef, LedgerError> {
        let ingest_mark = self.shared.ingest_seq.load(Ordering::SeqCst);
        let stream = stream.clone();
        self.send_and_wait(timeout, |reply| Cmd::Checkpoint {
            stream,
            ingest_mark,
            reply,
        })
        .await
    }
}

/// The stream heads the store holds, as the task's in-memory heads.
fn stored_heads(meta: &LedgerMeta, stored: &[StreamHead]) -> StreamHeads {
    let mut heads = StreamHeads::new(meta.ledger_id, meta.epoch);
    for h in stored {
        if let Some(seq) = h.seq {
            let head = Head {
                seq,
                hash: h.hash,
                ts: h.ts,
            };
            heads.set(h.stream_id.clone(), head);
        }
    }
    heads
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
