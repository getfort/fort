//! Committing batches and checkpoints (design/04 §3.2, §3.4). A batch is retried until the store
//! takes it: never dropped, never re-sealed, so no `seq` is skipped or reused, and heads move
//! only for what was appended (LED-010). The checkpoint barrier of `force_checkpoint` (TRU-004).

use std::collections::{BTreeSet, VecDeque};
use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, EntryKind};
use fort_core::ledger::{
    Actor, CheckpointRef, EntryRef, Hash32, LedgerError, LedgerRecord, LedgerUnavailable, Seq,
    SignedCheckpoint, StreamId, StreamRef,
};
use fort_store::StoreError;
use fort_store::types::{AppendBatch, AppendOutcome, EntryQuery, MAX_ENTRY_PAGE, OutboxItem};

use super::batch::{Batch, Item};
use super::outbox::OUTBOX_PAGE;
use super::task::Task;
use crate::checkpoint::NOT_INTRODUCED;
use crate::retention::{self, Purged};
use crate::seal::{self, Head};

/// First retry delay; doubles up to [`MAX_BACKOFF`] (design/04 §3.2).
const FIRST_BACKOFF: Duration = Duration::from_millis(100);
const MAX_BACKOFF: Duration = Duration::from_secs(5);
/// The most outbox rows one checkpoint barrier reads; a fuller outbox refuses the barrier.
pub(super) const MAX_BARRIER_ROWS: u32 = 65_536;

impl Task {
    /// `append_batch` until it succeeds. While it fails the writer is degraded: the queues
    /// fill and callers are refused (LED-005), which fails closed. Free disk is still measured
    /// on its schedule between attempts (LED-019).
    pub(super) async fn commit(&mut self, append: &mut AppendBatch) -> AppendOutcome {
        let mut delay = FIRST_BACKOFF;
        loop {
            self.drop_stored_keys(append).await;
            let attempt = self.ledger.append_batch(append).await;
            // A write that returns, either way, is progress; one that never returns is not.
            self.beat.tick();
            self.health.set_failing(attempt.is_err());
            match attempt {
                Ok(outcome) => return outcome,
                Err(e) => {
                    let full = e == StoreError::Full;
                    // A full disk refuses callers at once, not after the retry delay.
                    if full {
                        self.disk.full();
                    }
                    tracing::warn!(error = %e, retry_ms = delay.as_millis(), "ledger commit failed; retrying");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(MAX_BACKOFF);
                    self.check_disk().await;
                    // A measurement taken meanwhile must not clear what the store just said.
                    if full {
                        self.disk.full();
                    }
                }
            }
        }
    }

    /// Removes `ledger_keys` rows already stored. A replayed `key_introduced` outbox row is
    /// skipped by its `source_ref`, but its key row is not, and storing it twice would fail the
    /// batch on every retry. A key id names one public key, so the stored row is the same key.
    async fn drop_stored_keys(&self, append: &mut AppendBatch) {
        if append.keys.is_empty() {
            return;
        }
        let stored = match self.ledger.snapshot().await {
            Ok(snap) => snap.keys().await,
            Err(e) => Err(e),
        };
        match stored {
            Ok(stored) => append
                .keys
                .retain(|k| !stored.iter().any(|s| s.key_id == k.key_id)),
            Err(e) => tracing::warn!(error = %e, "ledger keys not read; committing as is"),
        }
    }

    /// Commits a batch, moves the heads for what was appended, answers its callers and seals
    /// any checkpoint now due by count.
    pub(super) async fn commit_batch(&mut self, mut b: Batch) -> AppendOutcome {
        if b.is_empty() {
            b.answer();
            return AppendOutcome::default();
        }
        let outcome = self.commit(&mut b.append).await;
        let now = self.clock.now();
        let mut due = BTreeSet::new();
        for (e, source) in &b.append.entries {
            // A skipped replay was stored before this start, and its key row with it.
            if source.as_ref().is_some_and(|r| outcome.skipped.contains(r)) {
                continue;
            }
            let id = &e.core.stream_id;
            if let EntryBody::KeyIntroduced(k) = &e.core.body
                && &k.key_id == self.cps.key_id()
            {
                self.cps.key_introduced(e.core.ts);
            }
            let head = Head {
                seq: e.core.seq,
                hash: e.hash,
                ts: e.core.ts,
            };
            self.heads.set(id.clone(), head);
            if self.cps.committed_entry(id, e.core.seq, e.hash, now) {
                due.insert(id.clone());
            }
        }
        // Before the due checkpoint, whose store write can keep failing inside this turn.
        self.publish_oldest();
        b.answer();
        self.checkpoint(due.into_iter().collect()).await;
        outcome
    }

    /// Signs and commits a checkpoint of each stream's head; returns what was committed.
    pub(super) async fn checkpoint(&mut self, streams: Vec<StreamId>) -> Vec<CheckpointRef> {
        if !self.cps.ready() {
            // Deferred: the streams stay uncovered and are checkpointed once the key is in.
            return Vec::new();
        }
        let now = self.clock.now();
        let mut sealed = Vec::new();
        for s in streams {
            match self.cps.seal(&s, now) {
                Ok(c) => sealed.push(c),
                Err(e) => tracing::error!(stream = %s, error = %e, "checkpoint not sealed"),
            }
        }
        if sealed.is_empty() {
            return Vec::new();
        }
        let mut append = AppendBatch {
            checkpoints: sealed.iter().map(|c| c.row.clone()).collect(),
            ..AppendBatch::default()
        };
        self.commit(&mut append).await;
        let committed = sealed.iter().map(|c| self.cps.committed(c)).collect();
        self.publish_oldest();
        self.checkpoints.send_modify(|n| *n = n.wrapping_add(1));
        committed
    }

    /// `force_checkpoint`: commits everything accepted before the call, then seals the
    /// stream's head (or returns the checkpoint that already covers it). The fence is fixed by
    /// the call (ingest numbers below `ingest_mark`; the outbox rows of one read), so newer
    /// work never extends it; decisions keep committing in between.
    pub(super) async fn barrier(
        &mut self,
        stream: &StreamId,
        ingest_mark: u64,
    ) -> Result<CheckpointRef, LedgerError> {
        loop {
            let q = match self.carried.take() {
                Some(q) => q,
                None => match self.q.rx_ing.try_recv() {
                    Ok(q) => q,
                    Err(_) => break,
                },
            };
            if q.n >= ingest_mark {
                self.carried = Some(q);
                break;
            }
            self.periodic().await;
            let b = self.fill(Item::Job(q)).await;
            self.commit_batch(b).await;
        }
        let rows = self
            .outbox_repo
            .pending(MAX_BARRIER_ROWS)
            .await
            .map_err(|_| LedgerError::Storage)?;
        if rows.len() >= usize::try_from(MAX_BARRIER_ROWS).unwrap_or(usize::MAX) {
            return Err(LedgerUnavailable::QueueFull.into());
        }
        // Committed rows come back on the next read and are skipped as already stored.
        self.outbox.carry.clear();
        self.drain_fence(rows.into()).await?;
        if !self.cps.has_head(stream) {
            return Err(LedgerError::Invalid("stream has no entries"));
        }
        if let Some(c) = self.cps.covering(stream) {
            return Ok(c);
        }
        if !self.cps.ready() {
            return Err(NOT_INTRODUCED);
        }
        self.checkpoint(vec![stream.clone()])
            .await
            .into_iter()
            .find(|c| &c.stream_id == stream)
            .ok_or(LedgerError::Storage)
    }

    /// The retention purge of `stream` up to `to` (design/04 §3.8; LED-002, LED-016): the
    /// checkpoint barrier at the head, the signed `purge` entry sealed at head + 1 against a
    /// copy of the heads, then `purge_prefix` (one transaction). The heads move only once it
    /// has committed; a failure deletes nothing and the next run tries again.
    pub(super) async fn purge(
        &mut self,
        stream: &StreamId,
        to: Seq,
        max_age_days: u32,
        ingest_mark: u64,
    ) -> Result<Purged, LedgerError> {
        let head = self.barrier(stream, ingest_mark).await?;
        if to >= head.head_seq {
            return Err(LedgerError::Invalid("purge boundary is not below the head"));
        }
        let (boundary, hash, first) = self.purge_boundary(stream, to).await?;
        let prior = self.last_purge(stream).await?;
        let payload =
            retention::purge_payload(&self.key, boundary, hash, first, prior, max_age_days)?;
        let body = EntryBody::Purge(payload);
        let rec = LedgerRecord::new(
            StreamRef::from(stream),
            self.clock.now(),
            Actor::System {},
            None,
            body,
            None,
        )?;
        let mut heads = self.heads.clone();
        let (sealed, _) = seal::seal(&mut heads, rec)?;
        let deleted = self
            .ledger
            .purge_prefix(stream, to, &sealed)
            .await
            .map_err(|e| {
                tracing::warn!(stream = %stream, error = %e, "ledger purge not committed");
                LedgerError::Storage
            })?;
        let (seq, hash, ts) = (sealed.core.seq, sealed.hash, sealed.core.ts);
        self.heads.set(stream.clone(), Head { seq, hash, ts });
        let due = self
            .cps
            .committed_entry(stream, seq, hash, self.clock.now());
        // Before the due checkpoint, whose store write can keep failing.
        self.publish_oldest();
        if due {
            self.checkpoint(vec![stream.clone()]).await;
        }
        let entry = EntryRef {
            stream_id: stream.clone(),
            seq,
            hash,
        };
        Ok(Purged {
            to,
            entries_deleted: deleted,
            entry,
        })
    }

    /// The boundary checkpoint at `to`, the boundary entry's hash (both must agree) and the
    /// stream's first retained seq.
    async fn purge_boundary(
        &self,
        stream: &StreamId,
        to: Seq,
    ) -> Result<(SignedCheckpoint, Hash32, Seq), LedgerError> {
        let storage = |_| LedgerError::Storage;
        let rows = self
            .ledger
            .checkpoints(stream, to, to)
            .await
            .map_err(storage)?;
        let row = rows
            .first()
            .ok_or(LedgerError::Invalid("purge boundary has no checkpoint"))?;
        let snap = self.ledger.snapshot().await.map_err(storage)?;
        let keys = snap.keys().await.map_err(storage)?;
        drop(snap);
        let meta = self.ledger.meta().await.map_err(storage)?;
        // Never delete under a boundary that does not verify as this ledger's (LED-016).
        let boundary = retention::verified_checkpoint(row, &keys, &meta).ok_or(
            LedgerError::Invalid("purge boundary checkpoint does not verify"),
        )?;
        let entries = self.ledger.range(stream, to, to).await.map_err(storage)?;
        let hash = entries
            .first()
            .map(|e| e.hash)
            .ok_or(LedgerError::Invalid("purge boundary entry is missing"))?;
        let b = &boundary.body;
        if (b.seq, b.head_hash, &b.stream_id, row.head_hash) != (to, hash, stream, hash) {
            return Err(LedgerError::Invalid(
                "purge boundary disagrees with its checkpoint",
            ));
        }
        let streams = self.ledger.streams().await.map_err(storage)?;
        let first = streams
            .iter()
            .find(|s| &s.stream_id == stream)
            .map(|s| s.first_seq)
            .ok_or(LedgerError::Storage)?;
        Ok((boundary, hash, first))
    }

    /// The stream's previous purge entry: the greatest seq among every stored `purge` entry,
    /// paged through `query`. Never the newest by time, which a clock regression reorders.
    async fn last_purge(&self, stream: &StreamId) -> Result<Option<Seq>, LedgerError> {
        let mut q = EntryQuery {
            streams: Some(vec![stream.clone()]),
            kinds: vec![EntryKind::Purge],
            limit: MAX_ENTRY_PAGE,
            ..EntryQuery::default()
        };
        let mut last = None;
        loop {
            let page = self
                .ledger
                .query(&q)
                .await
                .map_err(|_| LedgerError::Storage)?;
            last = page.entries.iter().map(|e| e.core.seq).chain(last).max();
            match page.next {
                Some(next) => q.after = Some(next),
                None => return Ok(last),
            }
        }
    }

    /// Commits every row of `fence` (outbox-only batches, one row per stream), serving queued
    /// decisions and the periodic checks between batches. `Storage` if a round makes no
    /// progress (a row that cannot be sealed).
    pub(super) async fn drain_fence(
        &mut self,
        mut fence: VecDeque<OutboxItem>,
    ) -> Result<(), LedgerError> {
        while !fence.is_empty() {
            self.periodic().await;
            self.serve_decisions().await;
            if !self.outbox_round(&mut fence).await {
                return Err(LedgerError::Storage);
            }
        }
        Ok(())
    }

    /// At close: drain the whole outbox, a page at a time, until a read finds nothing new.
    /// Rows appended but whose delete keeps failing are not read again; they are in the ledger.
    pub(super) async fn drain_outbox_at_close(&mut self) {
        self.retry_deletes().await;
        while let Some(rows) = self.close_page().await {
            self.outbox.carry.clear();
            if let Err(e) = self.drain_fence(rows).await {
                tracing::error!(error = %e, "ledger outbox not drained at close");
                return;
            }
        }
    }

    /// The next pending rows not yet appended; `None` when there are none. A full page of
    /// appended rows hides the rows behind it (`pending` has no cursor), so their deletes are
    /// retried until the page moves on: close never reports a flush it has not done.
    async fn close_page(&mut self) -> Option<VecDeque<OutboxItem>> {
        let mut delay = FIRST_BACKOFF;
        loop {
            let rows = self.read_at_close().await;
            let full = rows.len() >= usize::try_from(OUTBOX_PAGE).unwrap_or(usize::MAX);
            let done = &self.outbox.to_delete;
            let rows: VecDeque<_> = rows.into_iter().filter(|r| !done.contains(&r.id)).collect();
            if !rows.is_empty() {
                return Some(rows);
            }
            if !full {
                return None;
            }
            self.retry_deletes().await;
            if !self.outbox.to_delete.is_empty() {
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(MAX_BACKOFF);
            }
        }
    }

    /// One page of the outbox; a failed read is retried like a failed commit.
    async fn read_at_close(&self) -> Vec<OutboxItem> {
        let mut delay = FIRST_BACKOFF;
        loop {
            match self.outbox_repo.pending(OUTBOX_PAGE).await {
                Ok(rows) => return rows,
                Err(e) => {
                    tracing::warn!(error = %e, retry_ms = delay.as_millis(), "ledger outbox read failed at close; retrying");
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(MAX_BACKOFF);
                }
            }
        }
    }

    /// One batch of queued decisions, if any, so a long barrier does not hold them back.
    async fn serve_decisions(&mut self) {
        match self.q.rx_dec.try_recv() {
            Ok(super::queue::Cmd::Record { rec, reply }) => {
                let b = self.fill(Item::Record(rec, reply)).await;
                self.commit_batch(b).await;
            }
            Ok(c) => self.q.deferred.push_back(c),
            Err(_) => {}
        }
    }
}
