//! The `state.db` outbox drain (design/04 §3.2, R4, LED-017). Rows are appended with
//! `source_ref = outbox:<id>` in outbox-only batches holding at most one row per stream: the
//! store skips a row already stored (a re-drain after a crash), and with one row per stream that
//! skip leaves no gap for another entry. Rows are deleted only after the commit.

use std::collections::{BTreeSet, VecDeque};

use fort_core::ledger::{LedgerError, SourceRef};
use fort_store::types::{OutboxId, OutboxItem};

use super::batch::Batch;
use super::task::Task;

/// Rows read per poll, and per page at close.
pub(super) const OUTBOX_PAGE: u32 = 256;

impl Task {
    /// One poll: retry failed deletes, read if nothing is carried, append one round. True when
    /// more rows are waiting.
    pub(super) async fn drain_round(&mut self) -> bool {
        self.retry_deletes().await;
        if self.outbox.carry.is_empty() && !self.refill().await {
            return false;
        }
        if self.outbox.carry.is_empty() {
            return false;
        }
        let mut carry = std::mem::take(&mut self.outbox.carry);
        let progress = self.outbox_round(&mut carry).await;
        self.outbox.carry = carry;
        progress && (!self.outbox.carry.is_empty() || self.outbox.more)
    }

    pub(super) async fn retry_deletes(&mut self) {
        if self.outbox.to_delete.is_empty() {
            return;
        }
        match self.outbox_repo.delete(&self.outbox.to_delete).await {
            Ok(()) => self.outbox.to_delete.clear(),
            Err(e) => tracing::warn!(error = %e, "ledger outbox delete failed; retrying"),
        }
    }

    /// Reads the next rows; false when the read failed.
    async fn refill(&mut self) -> bool {
        let rows = match self.outbox_repo.pending(OUTBOX_PAGE).await {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!(error = %e, "ledger outbox read failed");
                return false;
            }
        };
        self.outbox.more = rows.len() >= usize::try_from(OUTBOX_PAGE).unwrap_or(usize::MAX);
        // Rows already appended but not yet deleted need no second pass.
        let done = &self.outbox.to_delete;
        self.outbox.carry = rows.into_iter().filter(|r| !done.contains(&r.id)).collect();
        true
    }

    /// Appends the first row of each stream in `rows` (in id order, the others stay) as one
    /// outbox-only batch, then deletes them. False when nothing could be appended; a row that
    /// cannot be sealed stays first in its stream, so its stream never drains out of order.
    pub(super) async fn outbox_round(&mut self, rows: &mut VecDeque<OutboxItem>) -> bool {
        let mut b = Batch::new(&self.heads, self.limits());
        let ids = take_round(&mut b, rows);
        if ids.is_empty() {
            return false;
        }
        self.commit_batch(b).await;
        if let Err(e) = self.outbox_repo.delete(&ids).await {
            tracing::warn!(error = %e, "ledger outbox delete failed; retrying");
            self.outbox.to_delete.extend(ids);
        }
        true
    }
}

/// Seals the first row of each stream into `b`; the rest, and any row that cannot be sealed,
/// stay in `rows` in id order. Returns the ids sealed.
fn take_round(b: &mut Batch, rows: &mut VecDeque<OutboxItem>) -> Vec<OutboxId> {
    let mut streams = BTreeSet::new();
    let mut ids = Vec::new();
    let mut rest = VecDeque::with_capacity(rows.len());
    for row in rows.drain(..) {
        // Batch limits apply here too; what does not fit waits for the next round.
        if b.full() || !streams.insert(row.draft.stream_id().clone()) {
            rest.push_back(row);
            continue;
        }
        let sealed = SourceRef::new(format!("outbox:{}", row.id))
            .map_err(|_| LedgerError::Invalid("outbox id"))
            .and_then(|source| b.push_outbox(row.draft.clone().into_record(Some(source))));
        if let Err(e) = sealed {
            tracing::error!(id = %row.id, error = %e, "ledger outbox row not sealed");
            rest.push_back(row);
        } else {
            ids.push(row.id);
        }
    }
    rest.make_contiguous().sort_by_key(|r| r.id);
    *rows = rest;
    ids
}
