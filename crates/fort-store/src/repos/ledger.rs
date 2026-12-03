//! `ledger.db` (design/04 §2.8). There is no update path for entries or checkpoints (LED-002).

use async_trait::async_trait;
use fort_core::ledger::{SealedEntry, Seq, StreamId};

use crate::error::StoreError;
use crate::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerMeta, LedgerSnapshot,
    StreamHead, StreamSummary, TimestampMs,
};

/// The evidence ledger's storage. The single ledger writer is the only caller of the write
/// methods (LED-010).
#[async_trait]
pub trait LedgerRepo: Send + Sync {
    /// `ledger_meta` (`NotFound` before `init_meta`).
    async fn meta(&self) -> Result<LedgerMeta, StoreError>;
    /// First start only; a second call is `Conflict`.
    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError>;
    /// Every stream head, from `streams` (verified against `entries` at start).
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError>;
    /// The last checkpoint of every stream that has one.
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError>;
    /// One transaction: entries (skipping stored `source_ref`s), `ocsf_seen`, checkpoints,
    /// keys and the stream heads (see [`AppendBatch`]).
    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError>;
    /// The subset of `uids` already seen.
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError>;
    /// Deletes up to `limit` `ocsf_seen` rows older than `older_than`.
    async fn prune_ocsf_seen(&self, older_than: TimestampMs, limit: u32)
    -> Result<u64, StoreError>;
    /// One transaction: deletes entries `first..=to` of `s` and appends `purge` (the retention
    /// purge entry) at the head; returns the entries deleted. `to` must be below the head and
    /// at or above `first_seq`, and a stored checkpoint must cover it, else
    /// `Constraint("purge_boundary")`; `purge` must be on `s` and continue the head, else
    /// `Constraint("entries_gapless")`.
    async fn purge_prefix(
        &self,
        s: &StreamId,
        to: Seq,
        purge: &SealedEntry,
    ) -> Result<u64, StoreError>;
    /// Entries matching the query.
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError>;
    /// Entries `from..=to` of a stream.
    async fn range(&self, s: &StreamId, from: Seq, to: Seq)
    -> Result<Vec<SealedEntry>, StoreError>;
    /// Checkpoints `from..=to` of a stream.
    async fn checkpoints(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError>;
    /// Every stream.
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError>;
    /// A read-only snapshot for export.
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError>;
    /// Integrity check of `ledger.db` (`Corrupt` when it fails).
    async fn quick_check(&self) -> Result<(), StoreError>;
    /// Free bytes on the volume holding `ledger.db`.
    async fn free_bytes(&self) -> Result<u64, StoreError>;
}
