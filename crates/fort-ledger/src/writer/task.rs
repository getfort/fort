//! The writer task (design/04 §3.2): the only place `seq`, `prev_hash` and `hash` are assigned
//! (LED-010). A biased select picks the next batch (decisions, then the outbox, then ingest,
//! LED-013); housekeeping deadlines (free disk, time checkpoints, outbox poll) are checked
//! before every batch, so constant traffic cannot starve them.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use fort_config::ledger::LedgerConfig;
use fort_core::ledger::LedgerError;
use fort_core::{Clock, Heartbeat};
use fort_store::repos::{LedgerOutboxRepo, LedgerRepo};
use fort_store::types::{OutboxId, OutboxItem};
use tokio::sync::{Mutex, Notify, OwnedMutexGuard, watch};
use tokio::time::Instant;

use super::batch::{Batch, Item, Limits};
use super::disk::Disk;
use super::health::Health;
use super::queue::{Cmd, Queued};
use super::supervisor::{Deps, Queues};
use crate::checkpoint::Checkpointer;
use crate::keys::LedgerKey;
use crate::seal::StreamHeads;

/// How often free disk is measured (design/04 §4).
const DISK_EVERY: Duration = Duration::from_secs(5);
/// How often time-based checkpoints are considered (design/04 §3.4).
const CHECKPOINT_TICK: Duration = Duration::from_secs(1);
/// How often the outbox is polled (design/04 §3.2).
/// The outbox poll interval `LedgerWriter::start` uses.
pub(super) const OUTBOX_EVERY: Duration = Duration::from_millis(250);

/// What woke the idle writer.
#[allow(
    clippy::large_enum_variant,
    reason = "each moves once from a queue into a batch; boxing would allocate per record"
)]
enum Next {
    Cmd(Cmd),
    Job(Queued),
    Outbox,
    Tick,
    Close,
}

/// The outbox drain's state between rounds.
#[derive(Default)]
pub(super) struct OutboxState {
    /// Rows read but not yet appended, in id order.
    pub(super) carry: VecDeque<OutboxItem>,
    /// Rows appended (or skipped as stored) whose delete failed.
    pub(super) to_delete: Vec<OutboxId>,
    /// The last read was full: more rows may wait.
    pub(super) more: bool,
}

/// Everything the task owns.
pub(super) struct Task {
    pub(super) ledger: Arc<dyn LedgerRepo>,
    pub(super) outbox_repo: Arc<dyn LedgerOutboxRepo>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) cfg: LedgerConfig,
    pub(super) heads: StreamHeads,
    pub(super) cps: Checkpointer,
    /// Signs purge payloads (the checkpointer holds the same key).
    pub(super) key: Arc<LedgerKey>,
    pub(super) disk: Arc<Disk>,
    pub(super) wake: Arc<Notify>,
    /// Bumped after each committed checkpoint batch.
    pub(super) checkpoints: Arc<watch::Sender<u64>>,
    /// The queues, held for the task's whole life; they outlive a panic (see `supervisor`).
    pub(super) q: OwnedMutexGuard<Queues>,
    /// An ingest job taken off the queue but not yet batched.
    pub(super) carried: Option<Queued>,
    pub(super) outbox: OutboxState,
    pub(super) next_disk: Instant,
    pub(super) next_outbox: Instant,
    /// The gap between outbox polls (`WriterTuning::outbox_every`).
    pub(super) outbox_every: Duration,
    pub(super) next_cp: Instant,
    /// Ticked at the top of every turn and when a store write returns (OPS-012).
    pub(super) beat: Heartbeat,
    /// The flags `writer_health` reads (`GetStats`).
    pub(super) health: Arc<Health>,
}

impl Task {
    /// A task for the stored state: heads, last checkpoints and keys read from the store, free
    /// disk measured, over `queues` (taken for the task's life). Shared by the start and the one
    /// restart, so the restarted writer sees only what is stored (LED-010). A store error fails.
    pub(super) async fn load(
        deps: &Deps,
        queues: &Arc<Mutex<Queues>>,
    ) -> Result<Self, LedgerError> {
        let storage = |_| LedgerError::Storage;
        let meta = deps.ledger.meta().await.map_err(storage)?;
        let stored = deps.ledger.heads().await.map_err(storage)?;
        let last = deps.ledger.last_checkpoints().await.map_err(storage)?;
        let heads = super::stored_heads(&meta, &stored);
        let cfg = deps.cfg.clone();
        let cadence = (cfg.checkpoint_every_entries, cfg.checkpoint_every_secs);
        let now = deps.clock.now();
        let mut cps =
            Checkpointer::load(&meta, Arc::clone(&deps.key), cadence, &stored, &last, now)?;
        if let Some(at) = super::key_introduced_at(deps.ledger.as_ref(), cps.key_id()).await? {
            cps.key_introduced(at);
        }
        super::health::first_uncovered_ts(deps.ledger.as_ref(), &mut cps, now).await?;
        deps.beat.tick();
        deps.disk.measure(deps.ledger.free_bytes().await.ok(), &cfg);
        deps.health.set_oldest(cps.oldest_uncovered());
        // A restart after a failing store must not report the old failure.
        deps.health.set_failing(false);
        let q = Arc::clone(queues).lock_owned().await;
        let start = Instant::now();
        Ok(Self {
            ledger: Arc::clone(&deps.ledger),
            outbox_repo: Arc::clone(&deps.outbox_repo),
            clock: Arc::clone(&deps.clock),
            cfg,
            heads,
            cps,
            key: Arc::clone(&deps.key),
            disk: Arc::clone(&deps.disk),
            wake: Arc::clone(&deps.wake),
            checkpoints: Arc::clone(&deps.checkpoints),
            q,
            carried: None,
            outbox: OutboxState::default(),
            next_disk: start + Duration::from_secs(5),
            next_outbox: start,
            outbox_every: deps.outbox_every,
            next_cp: start + Duration::from_secs(1),
            beat: deps.beat.clone(),
            health: Arc::clone(&deps.health),
        })
    }

    pub(super) fn limits(&self) -> Limits {
        Limits {
            entries: usize::try_from(self.cfg.batch_max_entries).unwrap_or(usize::MAX),
            bytes: self.cfg.batch_max_bytes,
        }
    }

    /// Publishes the oldest uncovered entry's time. Called right after entries commit and
    /// right after a checkpoint commits, before any await that a failing store can block.
    pub(super) fn publish_oldest(&self) {
        self.health.set_oldest(self.cps.oldest_uncovered());
    }

    /// Runs until closed, then flushes (design/04 §3.7 shutdown).
    pub(super) async fn run(mut self) {
        loop {
            self.beat.tick();
            // A backstop: the commit and checkpoint paths publish as they go.
            self.publish_oldest();
            self.housekeeping().await;
            match self.next().await {
                Next::Cmd(c) => self.run_cmd(c).await,
                Next::Job(q) => {
                    let b = self.fill(Item::Job(q)).await;
                    self.commit_batch(b).await;
                }
                Next::Outbox => self.next_outbox = Instant::now(),
                Next::Tick => {}
                Next::Close => break,
            }
        }
        self.shutdown().await;
    }

    /// The next thing to do: deferred work first, then by priority (close, decisions, outbox,
    /// ingest, timers; LED-013). An ingest job carried past a checkpoint barrier still waits
    /// for the decisions already queued.
    async fn next(&mut self) -> Next {
        if let Some(c) = self.q.deferred.pop_front() {
            return Next::Cmd(c);
        }
        if self.carried.is_some() {
            if let Ok(c) = self.q.rx_dec.try_recv() {
                return Next::Cmd(c);
            }
            if let Some(q) = self.carried.take() {
                return Next::Job(q);
            }
        }
        let wake_at = self.next_disk.min(self.next_outbox).min(self.next_cp);
        let q = &mut *self.q;
        tokio::select! {
            biased;
            _ = q.close_rx.changed() => Next::Close,
            c = q.rx_dec.recv() => c.map_or(Next::Close, Next::Cmd),
            () = self.wake.notified() => Next::Outbox,
            j = q.rx_ing.recv() => j.map_or(Next::Close, Next::Job),
            () = tokio::time::sleep_until(wake_at) => Next::Tick,
        }
    }

    /// Runs one decision-queue command.
    pub(super) async fn run_cmd(&mut self, c: Cmd) {
        match c {
            Cmd::Record { rec, reply } => {
                let b = self.fill(Item::Record(rec, reply)).await;
                self.commit_batch(b).await;
            }
            Cmd::Checkpoint {
                stream,
                ingest_mark,
                reply,
            } => {
                let r = self.barrier(&stream, ingest_mark).await;
                let _ = reply.send(r);
            }
            Cmd::Purge {
                stream,
                to,
                max_age_days,
                ingest_mark,
                reply,
            } => {
                let r = self.purge(&stream, to, max_age_days, ingest_mark).await;
                let _ = reply.send(r);
            }
        }
    }

    /// A batch started by `first`: then queued decisions, then ingest jobs, until it is full or
    /// `batch_linger_ms` has passed. A checkpoint command ends it and runs after it commits.
    pub(super) async fn fill(&mut self, first: Item) -> Batch {
        let mut b = Batch::new(&self.heads, self.limits());
        b.push(first);
        let deadline = Instant::now() + Duration::from_millis(u64::from(self.cfg.batch_linger_ms));
        // The deadline is checked on every pass, so sustained traffic cannot hold a batch open.
        while !b.full() && Instant::now() <= deadline {
            let q = &mut *self.q;
            match q.rx_dec.try_recv() {
                Ok(Cmd::Record { rec, reply }) => {
                    b.push_record(rec, reply);
                    continue;
                }
                Ok(c) => {
                    q.deferred.push_back(c);
                    break;
                }
                Err(_) => {}
            }
            if self.carried.is_none()
                && let Ok(j) = q.rx_ing.try_recv()
            {
                b.push_job(j);
                continue;
            }
            tokio::select! {
                biased;
                c = q.rx_dec.recv() => match c {
                    Some(Cmd::Record { rec, reply }) => b.push_record(rec, reply),
                    Some(c) => { q.deferred.push_back(c); break; }
                    None => break,
                },
                j = q.rx_ing.recv(), if self.carried.is_none() => match j {
                    Some(j) => b.push_job(j),
                    None => break,
                },
                () = tokio::time::sleep_until(deadline) => break,
            }
        }
        b
    }

    /// Overdue housekeeping, whatever is queued.
    async fn housekeeping(&mut self) {
        self.periodic().await;
        let now = Instant::now();
        if now >= self.next_outbox {
            let more = self.drain_round().await;
            self.next_outbox = if more { now } else { now + self.outbox_every };
        }
    }

    /// The overdue disk measurement and time checkpoints. Also run between the batches of a
    /// long checkpoint barrier or shutdown, so decisions are never admitted on a stale disk
    /// level (LED-019) and quiet streams still get their checkpoints (LED-003).
    pub(super) async fn periodic(&mut self) {
        self.check_disk().await;
        let now = Instant::now();
        if now >= self.next_cp {
            let due = self.cps.due_by_time(self.clock.now());
            self.checkpoint(due).await;
            self.next_cp = now + CHECKPOINT_TICK;
        }
    }

    /// The disk measurement, when it is due. Also run between the attempts of a failing
    /// commit, so a stalled store does not freeze the disk level (LED-019).
    pub(super) async fn check_disk(&mut self) {
        let now = Instant::now();
        if now >= self.next_disk {
            self.disk
                .measure(self.ledger.free_bytes().await.ok(), &self.cfg);
            self.next_disk = now + DISK_EVERY;
        }
    }

    /// Closing: accept nothing new, commit everything already accepted (a stalled batch keeps
    /// retrying, never dropped), drain the outbox, then checkpoint every uncovered stream. A
    /// closed channel's `recv` returns `None` only once it is empty and every reserved slot
    /// has been used or dropped, so a record sent into a slot reserved before the close is
    /// still committed.
    async fn shutdown(mut self) {
        self.q.rx_dec.close();
        self.q.rx_ing.close();
        self.flush_accepted().await;
        self.drain_outbox_at_close().await;
        let all = self.cps.uncovered();
        self.checkpoint(all).await;
    }

    /// Commits everything accepted before the close, until both closed queues report the end.
    async fn flush_accepted(&mut self) {
        if let Some(q) = self.carried.take() {
            let b = self.fill(Item::Job(q)).await;
            self.commit_batch(b).await;
        }
        loop {
            self.periodic().await;
            if let Some(c) = self.q.deferred.pop_front() {
                self.run_cmd(c).await;
            } else if let Some(c) = self.q.rx_dec.recv().await {
                self.run_cmd(c).await;
            } else if let Some(j) = self.q.rx_ing.recv().await {
                let b = self.fill(Item::Job(j)).await;
                self.commit_batch(b).await;
            } else {
                break;
            }
        }
    }
}
