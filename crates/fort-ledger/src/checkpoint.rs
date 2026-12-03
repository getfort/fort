//! Checkpoints (design/04 §3.4, LED-003): per stream, the writer signs a checkpoint of the head
//! when `checkpoint_every_entries` entries are uncovered, or when entries are uncovered and
//! `checkpoint_every_secs` have passed since the previous checkpoint (since the first uncovered
//! commit, for a stream that never had one). Each checkpoint names the digest of the one
//! before it. No checkpoint is signed before the signing key's `key_introduced` has committed,
//! nor timestamped before it: a verifier rejects a checkpoint that predates its key (§3.4).

use std::collections::BTreeMap;
use std::sync::Arc;

use fort_core::ledger::{
    CheckpointBody, CheckpointRef, Hash32, KeyId, LedgerError, LedgerId, PrevCheckpoint, Seq,
    StreamId,
};
use fort_store::types::{Checkpoint, LedgerMeta, StreamHead, TimestampMs};

use crate::keys::LedgerKey;
use crate::{hash, jcs};

/// `CheckpointBody::v`.
const CHECKPOINT_VERSION: u16 = 1;

/// A checkpoint asked for before the signing key was introduced.
pub(crate) const NOT_INTRODUCED: LedgerError =
    LedgerError::Invalid("checkpoint key not introduced");

/// The last committed checkpoint of a stream.
#[derive(Clone, Copy, Debug)]
struct Last {
    seq: Seq,
    hash: Hash32,
    digest: Hash32,
    ts: TimestampMs,
}

/// One stream's head and checkpoint state.
#[derive(Clone, Copy, Debug, Default)]
struct Track {
    head: Option<(Seq, Hash32)>,
    last: Option<Last>,
    /// When the first entry not covered by any checkpoint committed (streams without one).
    since: Option<TimestampMs>,
    /// When the first entry not covered by the last checkpoint committed (every stream; the
    /// writer's health only, the cadence uses `since`).
    oldest: Option<TimestampMs>,
}

impl Track {
    fn uncovered(&self) -> bool {
        self.head.map(|h| h.0) > self.last.map(|l| l.seq)
    }
}

/// A signed checkpoint ready to commit.
pub(crate) struct Sealed {
    pub(crate) row: Checkpoint,
    last: Last,
}

/// The checkpoint state of every stream (only the writer task holds it).
pub(crate) struct Checkpointer {
    ledger_id: LedgerId,
    epoch: u32,
    key: Arc<LedgerKey>,
    every_entries: u64,
    every_ms: i64,
    streams: BTreeMap<StreamId, Track>,
    /// When the key's `key_introduced` committed; `None` until it has.
    introduced: Option<TimestampMs>,
}

impl Checkpointer {
    /// The state at start: the stored heads and last checkpoints. A stored checkpoint whose
    /// body does not parse fails start.
    pub(crate) fn load(
        meta: &LedgerMeta,
        key: Arc<LedgerKey>,
        (every_entries, every_secs): (u32, u32),
        heads: &[StreamHead],
        last: &[Checkpoint],
        now: TimestampMs,
    ) -> Result<Self, LedgerError> {
        let mut streams = BTreeMap::<StreamId, Track>::new();
        for c in last {
            let body: CheckpointBody = serde_json::from_slice(&c.checkpoint_jcs)
                .map_err(|_| LedgerError::Invalid("stored checkpoint does not parse"))?;
            let l = Last {
                seq: c.seq,
                hash: c.head_hash,
                digest: hash::checkpoint_digest(&body)?,
                ts: c.ts,
            };
            streams.entry(c.stream_id.clone()).or_default().last = Some(l);
        }
        for h in heads {
            let t = streams.entry(h.stream_id.clone()).or_default();
            t.head = h.seq.map(|s| (s, h.hash));
            if t.uncovered() && t.last.is_none() {
                t.since = Some(now);
            }
        }
        Ok(Self {
            ledger_id: meta.ledger_id,
            epoch: meta.epoch,
            key,
            every_entries: u64::from(every_entries),
            every_ms: i64::from(every_secs) * 1000,
            streams,
            introduced: None,
        })
    }

    /// The signing key's id.
    pub(crate) fn key_id(&self) -> &KeyId {
        self.key.key_id()
    }

    /// The key's `key_introduced` committed at `at`; checkpoints may now be signed.
    pub(crate) fn key_introduced(&mut self, at: TimestampMs) {
        self.introduced.get_or_insert(at);
    }

    /// Whether checkpoints may be signed (the key has been introduced).
    pub(crate) fn ready(&self) -> bool {
        self.introduced.is_some()
    }

    /// Notes a committed entry; true when the stream is now due by count.
    pub(crate) fn committed_entry(
        &mut self,
        stream: &StreamId,
        seq: Seq,
        hash: Hash32,
        now: TimestampMs,
    ) -> bool {
        let t = self.streams.entry(stream.clone()).or_default();
        t.head = Some((seq, hash));
        if t.last.is_none() && t.since.is_none() {
            t.since = Some(now);
        }
        t.oldest.get_or_insert(now);
        let covered = t.last.map_or(0, |l| l.seq.get());
        seq.get().saturating_sub(covered) >= self.every_entries
    }

    /// Streams with uncovered entries whose interval has passed.
    pub(crate) fn due_by_time(&self, now: TimestampMs) -> Vec<StreamId> {
        self.streams
            .iter()
            .filter(|(_, t)| t.uncovered())
            .filter(|(_, t)| {
                t.last.map(|l| l.ts).or(t.since).is_some_and(|from| {
                    now.as_millis().saturating_sub(from.as_millis()) >= self.every_ms
                })
            })
            .map(|(s, _)| s.clone())
            .collect()
    }

    /// Every stream with uncovered entries (shutdown).
    pub(crate) fn uncovered(&self) -> Vec<StreamId> {
        self.streams
            .iter()
            .filter(|(_, t)| t.uncovered())
            .map(|(s, _)| s.clone())
            .collect()
    }

    /// When the oldest entry not covered by a committed checkpoint committed, over every
    /// stream; `None` when every stream is covered (the writer's health).
    pub(crate) fn oldest_uncovered(&self) -> Option<TimestampMs> {
        self.streams.values().filter_map(|t| t.oldest).min()
    }

    /// Each uncovered stream with its first uncovered seq (start: what to read the time of).
    pub(crate) fn uncovered_from(&self) -> Vec<(StreamId, Seq)> {
        self.streams
            .iter()
            .filter(|(_, t)| t.uncovered())
            .map(|(s, t)| {
                let from = t.last.and_then(|l| l.seq.next()).unwrap_or(Seq::FIRST);
                (s.clone(), from)
            })
            .collect()
    }

    /// Sets when the stream's first uncovered entry committed (start, from the store).
    pub(crate) fn set_oldest(&mut self, stream: &StreamId, at: TimestampMs) {
        if let Some(t) = self.streams.get_mut(stream) {
            t.oldest = Some(at);
        }
    }

    /// The stream's head, if it has entries.
    pub(crate) fn has_head(&self, stream: &StreamId) -> bool {
        self.streams.get(stream).is_some_and(|t| t.head.is_some())
    }

    /// The committed checkpoint that already covers the stream's head.
    pub(crate) fn covering(&self, stream: &StreamId) -> Option<CheckpointRef> {
        let t = self.streams.get(stream)?;
        let l = t.last?;
        (t.head.map(|h| h.0) == Some(l.seq)).then(|| CheckpointRef {
            stream_id: stream.clone(),
            head_seq: l.seq,
            head_hash: l.hash,
        })
    }

    /// Signs a checkpoint of the stream's head at `now`.
    pub(crate) fn seal(&self, stream: &StreamId, now: TimestampMs) -> Result<Sealed, LedgerError> {
        let introduced = self.introduced.ok_or(NOT_INTRODUCED)?;
        let now = now.max(introduced);
        let t = self.streams.get(stream).copied().unwrap_or_default();
        let (seq, head_hash) = t
            .head
            .ok_or(LedgerError::Invalid("stream has no entries"))?;
        let body = CheckpointBody {
            v: CHECKPOINT_VERSION,
            ledger_id: self.ledger_id,
            epoch: self.epoch,
            stream_id: stream.clone(),
            seq,
            head_hash,
            ts: now,
            key_id: self.key.key_id().clone(),
            prev_checkpoint: t.last.map(|l| PrevCheckpoint {
                seq: l.seq,
                digest: l.digest,
            }),
        };
        let digest = hash::checkpoint_digest(&body)?;
        let signed = self.key.sign_checkpoint(body)?;
        let signature =
            unhex(signed.signature.as_str()).ok_or(LedgerError::Invalid("signature encoding"))?;
        let row = Checkpoint {
            stream_id: stream.clone(),
            seq,
            head_hash,
            checkpoint_jcs: jcs::to_vec(&signed.body)?,
            signature,
            key_id: signed.body.key_id.clone(),
            ts: now,
        };
        let last = Last {
            seq,
            hash: head_hash,
            digest,
            ts: now,
        };
        Ok(Sealed { row, last })
    }

    /// Records a committed checkpoint; returns its reference.
    pub(crate) fn committed(&mut self, c: &Sealed) -> CheckpointRef {
        let t = self.streams.entry(c.row.stream_id.clone()).or_default();
        t.last = Some(c.last);
        t.since = None;
        if !t.uncovered() {
            t.oldest = None;
        }
        CheckpointRef {
            stream_id: c.row.stream_id.clone(),
            head_seq: c.last.seq,
            head_hash: c.last.hash,
        }
    }
}

/// Lowercase hex to bytes.
fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) {
        return None;
    }
    b.chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}
