//! Which entries of a stream an export covers (design/04 §3.9 step 4). The range ends at the
//! checkpoint forced at the head just before the snapshot, and starts on an anchor the
//! verifier can check: genesis (seq 1), a checkpoint (the last one before the first entry
//! timestamped at or after `from`, its seq + 1), or, when the range starts at the first retained seq after a purge, that purge entry.

use fort_core::ledger::{CheckpointRef, Hash32, Seq, StreamId, TimestampMs};
use fort_store::types::{Checkpoint, LedgerSnapshot, StreamSummary};

use super::ExportError;

/// Seqs read at once, so memory does not grow with the ledger.
pub(crate) const PAGE: u64 = 1000;

/// What the first exported entry links to; a purge anchor's seq is found while the entries
/// are read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Planned {
    Genesis,
    Checkpoint(Seq),
    Purge,
}

/// One stream's exported range.
#[derive(Clone, Debug)]
pub(crate) struct StreamPlan {
    pub(crate) stream: StreamId,
    pub(crate) from_seq: Seq,
    pub(crate) to_seq: Seq,
    pub(crate) head_hash: Hash32,
    pub(crate) anchor: Planned,
}

impl StreamPlan {
    /// The first checkpoint seq exported: the anchor's (`from_seq − 1`), or 1.
    pub(crate) fn checkpoints_from(&self) -> Seq {
        Seq::new(self.from_seq.get().saturating_sub(1)).unwrap_or(Seq::FIRST)
    }
}

/// Plans one stream from the snapshot's summary and the checkpoint forced at its head.
pub(crate) async fn plan_stream(
    snap: &dyn LedgerSnapshot,
    s: &StreamSummary,
    from: Option<TimestampMs>,
    cp: &CheckpointRef,
) -> Result<StreamPlan, ExportError> {
    let (first, to) = (s.first_seq, cp.head_seq);
    if to < first || s.head.seq.is_none_or(|h| h < to) {
        // The forced checkpoint must lie inside the snapshot's retained range.
        return Err(ExportError::Storage);
    }
    let mut from_seq = first;
    if let Some(t) = from {
        // The first entry at or after `from` by seq (time order is not trusted, a clock may
        // regress), or the head; then down to the checkpoint before it.
        let hit = first_at_or_after(snap, &s.stream_id, (first, to), t).await?;
        if let Ok(high) = Seq::new(hit.unwrap_or(to).get().saturating_sub(1)) {
            let found = newest_before(snap, &s.stream_id, (first, high), |_| true).await?;
            if let Some(next) = found.and_then(Seq::next) {
                from_seq = next;
            }
        }
    }
    let anchor = if from_seq == Seq::FIRST {
        Planned::Genesis
    } else if from_seq == first {
        Planned::Purge
    } else {
        let seq = Seq::new(from_seq.get().saturating_sub(1));
        Planned::Checkpoint(seq.map_err(|_| ExportError::Storage)?)
    };
    Ok(StreamPlan {
        stream: s.stream_id.clone(),
        from_seq,
        to_seq: to,
        head_hash: cp.head_hash,
        anchor,
    })
}

/// The lowest seq in `low..=high` of `stream` whose entry is timestamped at or after `t`.
async fn first_at_or_after(
    snap: &dyn LedgerSnapshot,
    stream: &StreamId,
    (low, high): (Seq, Seq),
    t: TimestampMs,
) -> Result<Option<Seq>, ExportError> {
    for (a, b) in pages(low, high) {
        let page = snap.range(stream, a, b).await;
        let page = page.map_err(|_| ExportError::Storage)?;
        if let Some(e) = page.iter().find(|e| e.core.ts >= t) {
            return Ok(Some(e.core.seq));
        }
    }
    Ok(None)
}

/// The greatest checkpoint seq in `low..=high` of `stream` that `keep` accepts. Pages are
/// read from the top down, so the first page with a match holds the answer.
pub(crate) async fn newest_before(
    snap: &dyn LedgerSnapshot,
    stream: &StreamId,
    (low, high): (Seq, Seq),
    keep: impl Fn(&Checkpoint) -> bool,
) -> Result<Option<Seq>, ExportError> {
    for (a, b) in pages(low, high).into_iter().rev() {
        let cps = snap
            .checkpoints(stream, a, b)
            .await
            .map_err(|_| ExportError::Storage)?;
        if let Some(c) = cps.iter().filter(|c| keep(c)).map(|c| c.seq).max() {
            return Ok(Some(c));
        }
    }
    Ok(None)
}

/// `from..=to` in pages of [`PAGE`] seqs, ascending; empty when `from > to`.
pub(crate) fn pages(from: Seq, to: Seq) -> Vec<(Seq, Seq)> {
    let mut out = Vec::new();
    let mut a = from.get();
    while a <= to.get() {
        let b = a.saturating_add(PAGE - 1).min(to.get());
        if let (Ok(sa), Ok(sb)) = (Seq::new(a), Seq::new(b)) {
            out.push((sa, sb));
        }
        a = b.saturating_add(1);
    }
    out
}
