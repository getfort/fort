//! Sealing a checked record into a hash-chained entry, and re-opening stored entry bytes
//! (design/04 §3.3; LED-001, LED-008, LED-009). The writer (M06b) is the only caller of [`seal`]
//! and seals against a copy of its heads, keeping the copy only after the store commits
//! (LED-010).

use std::collections::BTreeMap;

use fort_core::ledger::{
    ENTRY_VERSION, EntryCore, Hash32, LedgerError, LedgerId, LedgerRecord, SealedEntry, Seq,
    SourceRef, StreamId, TimestampMs,
};

use crate::{hash, jcs};

/// The last entry of a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    /// Its position.
    pub seq: Seq,
    /// Its hash.
    pub hash: Hash32,
    /// Its time.
    pub ts: TimestampMs,
}

/// The head of every stream of one ledger and epoch. A stream without a head starts at the
/// genesis value (LED-008).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamHeads {
    ledger_id: LedgerId,
    epoch: u32,
    heads: BTreeMap<StreamId, Head>,
}

impl StreamHeads {
    /// No stream has an entry yet.
    pub fn new(ledger_id: LedgerId, epoch: u32) -> Self {
        Self {
            ledger_id,
            epoch,
            heads: BTreeMap::new(),
        }
    }

    /// The head of `stream`, if it has one.
    pub fn get(&self, stream: &StreamId) -> Option<&Head> {
        self.heads.get(stream)
    }

    /// The `seq` and `prev_hash` the next entry of `stream` gets.
    pub fn next(&self, stream: &StreamId) -> Result<(Seq, Hash32), LedgerError> {
        match self.heads.get(stream) {
            None => Ok((
                Seq::FIRST,
                hash::genesis(&self.ledger_id, self.epoch, stream),
            )),
            Some(head) => head
                .seq
                .next()
                .map(|seq| (seq, head.hash))
                .ok_or(LedgerError::Invalid("stream is full")),
        }
    }

    /// Records `head` as the head of `stream`. For heads loaded from the store at start: a
    /// stream with no head starts again at genesis, so the caller must load every stored head
    /// before sealing, and must not move a head backwards.
    pub fn set(&mut self, stream: StreamId, head: Head) {
        self.heads.insert(stream, head);
    }
}

/// Seals `rec` as the next entry of its stream and advances `heads`. A record that
/// `LedgerRecord::new` accepted always seals; the only errors are a full stream and an encoder
/// failure, and on error `heads` is unchanged.
pub fn seal(
    heads: &mut StreamHeads,
    rec: LedgerRecord,
) -> Result<(SealedEntry, Option<SourceRef>), LedgerError> {
    let parts = rec.into_parts();
    let stream_id = parts.stream.id();
    let (seq, prev_hash) = heads.next(&stream_id)?;
    let core = EntryCore {
        v: ENTRY_VERSION,
        payload_version: parts.body.payload_version(),
        stream_id,
        seq,
        ts: parts.ts,
        prev_hash,
        actor: parts.actor,
        decision: parts.decision,
        body: parts.body,
    };
    let jcs = jcs::to_vec(&core)?;
    let hash = hash::entry_hash(&prev_hash, seq, &jcs);
    let head = Head {
        seq,
        hash,
        ts: core.ts,
    };
    heads.set(core.stream_id.clone(), head);
    Ok((SealedEntry { core, jcs, hash }, parts.source_ref))
}

/// Re-reads stored or exported entry bytes: they must be exactly the canonical form of a valid
/// entry (LED-009); the hash is recomputed from them, never taken on trust. A tampered entry can
/// fail the schema check before any hash is compared (design/04 §7.1 `e2_tampered`), so a
/// verifier that must report `hash_mismatch` calls [`rehash`] first, then opens the bytes.
pub fn open(bytes: &[u8]) -> Result<SealedEntry, LedgerError> {
    let core = EntryCore::from_jcs(bytes)?;
    let hash = hash::entry_hash(&core.prev_hash, core.seq, bytes);
    Ok(SealedEntry {
        core,
        jcs: bytes.to_vec(),
        hash,
    })
}

/// The `seq` and `prev_hash` members alone, so a line that fails the entry schema can still be
/// hashed.
#[derive(serde::Deserialize)]
struct Link {
    seq: Seq,
    prev_hash: Hash32,
}

/// The `seq`, `prev_hash` and entry hash of stored bytes, read without the entry schema: for a
/// verifier that compares hashes before it judges the content (design/04 §3.10). Only `seq` and
/// `prev_hash` must parse; [`open`] is still what accepts an entry.
pub fn rehash(bytes: &[u8]) -> Result<(Seq, Hash32, Hash32), LedgerError> {
    let link: Link = serde_json::from_slice(bytes)
        .map_err(|_| LedgerError::Invalid("entry has no seq or prev_hash"))?;
    let hash = hash::entry_hash(&link.prev_hash, link.seq, bytes);
    Ok((link.seq, link.prev_hash, hash))
}
