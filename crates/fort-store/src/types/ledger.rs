//! `ledger.db` records (design/04 §2.8, design/15 §2.3).

use async_trait::async_trait;
use fort_core::ledger::payload::{EntryKind, LedgerId};
use fort_core::ledger::{Hash32, KeyId, SealedEntry, Seq, SourceRef, StreamId};
use fort_core::{ApprovalId, ReasonCode};

use super::{OrgId, PageToken, TimestampMs};
use crate::error::StoreError;

/// `ledger_meta`, written once at first start (`LedgerRepo::init_meta`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerMeta {
    /// The ledger's id, in every genesis hash.
    pub ledger_id: LedgerId,
    /// Starts at 1; incremented only by `fort ledger recover` (design/04 §4.2).
    pub epoch: u32,
    /// First start.
    pub created_at: TimestampMs,
}

/// One stream's head (`LedgerRepo::heads`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamHead {
    /// The stream.
    pub stream_id: StreamId,
    /// The last entry; `None` for a stream with no entry yet.
    pub seq: Option<Seq>,
    /// The last entry's hash, or the stream's genesis hash.
    pub hash: Hash32,
    /// The last entry's time.
    pub ts: TimestampMs,
}

/// One signed checkpoint row (immutable, never deleted, LED-002).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The stream.
    pub stream_id: StreamId,
    /// The entry it covers.
    pub seq: Seq,
    /// That entry's hash.
    pub head_hash: Hash32,
    /// The signed body, JCS.
    pub checkpoint_jcs: Vec<u8>,
    /// The signature (64 bytes for ed25519).
    pub signature: Vec<u8>,
    /// `ed25519:<32 hex>`.
    pub key_id: KeyId,
    /// When it was signed.
    pub ts: TimestampMs,
}

/// One checkpoint signing key (`ledger_keys`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerKey {
    /// `ed25519:<32 hex>`.
    pub key_id: KeyId,
    /// `ed25519`.
    pub alg: String,
    /// `checkpoint`.
    pub purpose: String,
    /// The public key (32 bytes for ed25519).
    pub public_key: Vec<u8>,
    /// System-stream seq of its `key_introduced` entry.
    pub introduced_seq: Seq,
    /// System-stream seq of its `key_retired` entry.
    pub retired_seq: Option<Seq>,
}

/// One `LedgerRepo::append_batch` call by the single ledger writer (LED-010).
///
/// Per stream, the entries not skipped must continue the stored head without a gap: `seq` is
/// head + 1 and `prev_hash` is the head's hash (a new stream starts at `seq` 1; its genesis
/// `prev_hash` is the writer's, not checked here), else the batch is
/// `StoreError::Constraint("entries_gapless")` and nothing is written.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppendBatch {
    /// Sealed entries in append order, each with its idempotency key; an entry whose key is
    /// already stored is skipped (`entries_source_ref`, LED-017).
    pub entries: Vec<(SealedEntry, Option<SourceRef>)>,
    /// OCSF `metadata.uid`s now seen, with the time seen.
    pub ocsf_seen: Vec<(String, TimestampMs)>,
    /// Checkpoints signed in this batch.
    pub checkpoints: Vec<Checkpoint>,
    /// Keys introduced by a `key_introduced` entry of this batch.
    pub keys: Vec<LedgerKey>,
}

/// What `append_batch` did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppendOutcome {
    /// Entries appended.
    pub appended: u32,
    /// Keys of entries skipped because they were already stored.
    pub skipped: Vec<SourceRef>,
}

/// Largest `EntryQuery::limit` (design/04 §2.9 `page_size`); a larger one is clamped.
pub const MAX_ENTRY_PAGE: u32 = 1000;

/// `LedgerRepo::query` (design/04 §2.9 `QueryLedgerRequest`): every set filter must match.
/// The API resolves `agent_id`, `project_id` and the caller's readable streams into `streams`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntryQuery {
    /// Only these streams: `Some(vec![])` matches nothing. `None` means every stream and is
    /// only for callers allowed to read all of them (never an authz result that came out empty).
    pub streams: Option<Vec<StreamId>>,
    /// Only these kinds; empty means all.
    pub kinds: Vec<EntryKind>,
    /// At or after.
    pub from: Option<TimestampMs>,
    /// Before.
    pub to: Option<TimestampMs>,
    /// At or after this seq; only with exactly one stream (else `Constraint("from_seq")`).
    pub from_seq: Option<Seq>,
    /// Only this reason code.
    pub reason_code: Option<ReasonCode>,
    /// Only entries of this approval.
    pub approval_id: Option<ApprovalId>,
    /// Only entries about this exact call.
    pub call_hash: Option<Hash32>,
    /// Only this OCSF class.
    pub ocsf_class_uid: Option<u32>,
    /// Only this OCSF `summary.provider`.
    pub provider: Option<String>,
    /// Newest first instead of oldest first, by `(ts, stream, seq)`.
    pub descending: bool,
    /// `1..=MAX_ENTRY_PAGE`, default 100; clamped into the range.
    pub limit: u32,
    /// Where the previous page ended.
    pub after: Option<PageToken>,
}

/// One page of entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryPage {
    /// The entries.
    pub entries: Vec<SealedEntry>,
    /// The next page.
    pub next: Option<PageToken>,
}

/// One stream (`streams`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamSummary {
    /// The stream.
    pub stream_id: StreamId,
    /// The org.
    pub org_id: OrgId,
    /// The first stored seq; above 1 after a retention purge.
    pub first_seq: Seq,
    /// The head.
    pub head: StreamHead,
    /// The last checkpointed seq.
    pub last_checkpoint_seq: Option<Seq>,
    /// When the stream started.
    pub created_ts: TimestampMs,
}

/// A read-only view of `ledger.db` in one read transaction, for export.
#[async_trait]
pub trait LedgerSnapshot: Send + Sync {
    /// Every stream as of the snapshot.
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError>;
    /// Entries `from..=to` of a stream.
    async fn range(
        &self,
        stream: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<SealedEntry>, StoreError>;
    /// Checkpoints `from..=to` of a stream.
    async fn checkpoints(
        &self,
        stream: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError>;
    /// Every signing key.
    async fn keys(&self) -> Result<Vec<LedgerKey>, StoreError>;
}
