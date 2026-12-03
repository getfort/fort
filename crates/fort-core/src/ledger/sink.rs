//! The sink traits fort-ledger implements and every writer calls (design/04 §2.7; R22, R70,
//! R78). Core has no timer (R105), so the ledger hands back tickets and slots that carry its own
//! commit and wait logic.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use async_trait::async_trait;

use crate::ids::SandboxId;
use crate::ledger::{Actor, DecisionRecord, Hash32, I53, Seq, StreamId, StreamRef, U53};
use crate::ledger_payload::{EntryBody, LossCause, OcsfBody, OcsfOrigin, Routing};
use crate::reason::{ReasonCode, codes};
use crate::time::TimestampMs;

/// A boxed, sendable future.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

crate::ids::validated_string!(
    /// Idempotency key of a record, e.g. `outbox:<id>`: the drain skips a key already stored.
    SourceRef,
    "must be <source>:<id>, 3-80 printable ASCII characters",
    |s| (3..=80).contains(&s.len())
        && s.bytes().all(|c| c.is_ascii_graphic())
        && s.split_once(':').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty())
);

/// An unsealed record; the writer assigns `seq`, `prev_hash` and the hash. Built only by
/// [`LedgerRecord::new`], which runs every `ledger::check` rule (stream, actor, decision, items,
/// payload, stop) and a trial encoding, so a record that reaches `try_reserve`'s slot or
/// `try_record` can always be sealed: the caller learns of a bad record before it allows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerRecord {
    pub(super) stream: StreamRef,
    pub(super) ts: TimestampMs,
    pub(super) actor: Actor,
    pub(super) decision: Option<DecisionRecord>,
    pub(super) body: EntryBody,
    pub(super) source_ref: Option<SourceRef>,
}

impl LedgerRecord {
    /// A checked record. `Err` means the caller MUST deny (fail closed, ENF-011).
    pub fn new(
        stream: StreamRef,
        ts: TimestampMs,
        actor: Actor,
        decision: Option<DecisionRecord>,
        body: EntryBody,
        source_ref: Option<SourceRef>,
    ) -> Result<Self, LedgerError> {
        crate::ledger::check::check_current(&body)?;
        crate::ledger::check::check_body(&stream, &actor, &body, decision.as_ref())?;
        crate::ledger::check::check_sealable(ts, &actor, decision.as_ref(), &body)?;
        Ok(Self {
            stream,
            ts,
            actor,
            decision,
            body,
            source_ref,
        })
    }

    /// The stream.
    pub const fn stream(&self) -> &StreamRef {
        &self.stream
    }

    /// Time of the fact (from the `Clock`), not of sealing.
    pub const fn ts(&self) -> TimestampMs {
        self.ts
    }

    /// Who or what caused it.
    pub const fn actor(&self) -> &Actor {
        &self.actor
    }

    /// The decision, on the kinds that carry one (LED-006).
    pub const fn decision(&self) -> Option<&DecisionRecord> {
        self.decision.as_ref()
    }

    /// Kind and payload.
    pub const fn body(&self) -> &EntryBody {
        &self.body
    }

    /// `outbox:<id>` for outbox items; `None` otherwise.
    pub const fn source_ref(&self) -> Option<&SourceRef> {
        self.source_ref.as_ref()
    }

    /// The parts, moved out for sealing (no clone of the body on the writer path).
    pub fn into_parts(self) -> RecordParts {
        RecordParts {
            stream: self.stream,
            ts: self.ts,
            actor: self.actor,
            decision: self.decision,
            body: self.body,
            source_ref: self.source_ref,
        }
    }
}

/// A checked [`LedgerRecord`], taken apart by the writer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordParts {
    /// The stream.
    pub stream: StreamRef,
    /// Time of the fact.
    pub ts: TimestampMs,
    /// Who or what caused it.
    pub actor: Actor,
    /// The decision, on the kinds that carry one.
    pub decision: Option<DecisionRecord>,
    /// Kind and payload.
    pub body: EntryBody,
    /// `outbox:<id>` for outbox items.
    pub source_ref: Option<SourceRef>,
}

/// Where a committed entry landed.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EntryRef {
    /// The stream.
    pub stream_id: StreamId,
    /// Its position.
    pub seq: Seq,
    /// Its hash.
    pub hash: Hash32,
}

/// A committed checkpoint (R70).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CheckpointRef {
    /// The stream.
    pub stream_id: StreamId,
    /// The last entry covered.
    pub head_seq: Seq,
    /// That entry's hash.
    pub head_hash: Hash32,
}

/// The ledger cannot take a record now. The caller must deny, unrecorded (LED-005, LED-019).
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LedgerUnavailable {
    /// The bounded decision queue is full.
    #[error("decision queue full")]
    QueueFull,
    /// The writer stopped.
    #[error("writer stopped")]
    Stopped,
    /// Free disk is below the critical watermark.
    #[error("disk below critical watermark")]
    DiskCritical,
}

impl LedgerUnavailable {
    /// The reason code of the denial.
    pub fn reason_code(self) -> ReasonCode {
        match self {
            Self::QueueFull => codes::FAIL_LEDGER_BACKPRESSURE,
            Self::Stopped => codes::FAIL_LEDGER_UNAVAILABLE,
            Self::DiskCritical => codes::FAIL_LEDGER_DISK,
        }
    }
}

impl LedgerError {
    /// The reason code of a denial caused by this error: the unavailability's own;
    /// `arc_fail_ledger_unavailable` when the ledger timed out or its store failed; and
    /// `arc_fail_internal` for a record the checks refused, which is a bug in its writer, not a
    /// ledger fault (ENF-011).
    pub fn reason_code(&self) -> ReasonCode {
        match self {
            Self::Unavailable(u) => u.reason_code(),
            Self::Timeout | Self::Storage => codes::FAIL_LEDGER_UNAVAILABLE,
            Self::Invalid(_) => codes::FAIL_INTERNAL,
        }
    }
}

/// A ledger write failed.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// See [`LedgerUnavailable`].
    #[error(transparent)]
    Unavailable(#[from] LedgerUnavailable),
    /// The commit did not happen in time.
    #[error("timed out waiting for commit")]
    Timeout,
    /// The store failed; the ledger maps `StoreError` here, so core never names store types.
    #[error("storage")]
    Storage,
    /// The record was rejected.
    #[error("record invalid: {0}")]
    Invalid(&'static str),
}

/// The pending commit of one accepted record. Dropping it skips the durability wait.
#[must_use]
pub struct RecordTicket {
    wait: Box<dyn FnOnce(Duration) -> BoxFuture<'static, Result<EntryRef, LedgerError>> + Send>,
}

impl RecordTicket {
    /// A ticket whose `durable` runs `wait` (built by the ledger, which owns the timer).
    pub fn new(
        wait: impl FnOnce(Duration) -> BoxFuture<'static, Result<EntryRef, LedgerError>>
        + Send
        + 'static,
    ) -> Self {
        Self {
            wait: Box::new(wait),
        }
    }

    /// Waits until the entry is committed (fsync), at most `timeout` ([`LedgerError::Timeout`]).
    pub async fn durable(self, timeout: Duration) -> Result<EntryRef, LedgerError> {
        (self.wait)(timeout).await
    }
}

impl std::fmt::Debug for RecordTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecordTicket")
    }
}

/// A reserved slot in the bounded decision queue. Dropping it unused frees the slot (the
/// ledger's commit closure releases it on drop).
#[must_use]
pub struct RecordSlot {
    commit: Box<dyn FnOnce(LedgerRecord) -> RecordTicket + Send>,
}

impl RecordSlot {
    /// A slot whose `record` runs `commit` (built by the ledger).
    pub fn new(commit: impl FnOnce(LedgerRecord) -> RecordTicket + Send + 'static) -> Self {
        Self {
            commit: Box::new(commit),
        }
    }

    /// Records into the reserved slot; never fails, the slot is already held.
    pub fn record(self, rec: LedgerRecord) -> RecordTicket {
        (self.commit)(rec)
    }
}

impl std::fmt::Debug for RecordSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecordSlot")
    }
}

/// The non-blocking sink of the gate and the control-plane guard.
pub trait DecisionSink: Send + Sync {
    /// Reserves one slot at admission (gate step 0), so a request that cannot be recorded is
    /// denied before any work. `Err` means the caller MUST deny unrecorded (LED-005, LED-019).
    fn try_reserve(&self) -> Result<RecordSlot, LedgerUnavailable>;
    /// Enqueues one record. `Err` means the caller MUST deny (LED-005).
    fn try_record(&self, rec: LedgerRecord) -> Result<RecordTicket, LedgerUnavailable>;
}

/// The waiting sink for control-plane facts not already in a `state.db` transaction.
#[async_trait]
pub trait DurableSink: Send + Sync {
    /// Waits until the entry is committed (fsync).
    async fn record_durable(
        &self,
        rec: LedgerRecord,
        timeout: Duration,
    ) -> Result<EntryRef, LedgerError>;
    /// Seals a signed checkpoint of `stream` at its current head (after every entry already
    /// accepted for it), waits for the commit and returns it (TRU-004, R70).
    async fn force_checkpoint(
        &self,
        stream: &StreamId,
        timeout: Duration,
    ) -> Result<CheckpointRef, LedgerError>;
}

/// OpenShell evidence ingest (LED-011).
#[async_trait]
pub trait EvidenceIngest: Send + Sync {
    /// All or nothing for one OTLP request: `Ok` only after every item is committed.
    async fn ingest(&self, batch: IngestBatch) -> Result<IngestAck, IngestError>;
}

/// Ingest failed; every variant maps to gRPC `UNAVAILABLE`, so OpenShell retries.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IngestError {
    /// The ledger is busy.
    #[error("ledger busy")]
    Busy,
    /// The ledger is down.
    #[error("ledger unavailable")]
    Unavailable,
    /// The commit did not happen in time.
    #[error("timed out")]
    Timeout,
}

/// What one ingest committed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct IngestAck {
    /// Entries committed.
    pub committed: u32,
    /// OCSF events dropped as already seen (LED-004).
    pub duplicates: u32,
}

/// One OTLP request, mapped to neutral items by `fort-openshell::otlp`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IngestBatch {
    /// The items, in request order.
    pub items: Vec<IngestItem>,
}

/// One OTLP log record or scope, mapped (design/04 §3.6). Counts and times are already in the
/// JSON-safe range: the mapper turns an out-of-range value into `Rejected { cause: Malformed }`,
/// so one bad record can never make a whole batch unrecordable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IngestItem {
    /// An OCSF event.
    Ocsf(OcsfRecord),
    /// OpenShell reported dropped records (`openshell.ocsf.gap`).
    Gap {
        /// Who dropped them.
        origin: OcsfOrigin,
        /// The sandbox, from the resource.
        sandbox_id: Option<SandboxId>,
        /// The gateway's name.
        gateway_name: Option<String>,
        /// Records lost.
        dropped: U53,
        /// Since when.
        since_unix_ms: Option<U53>,
    },
    /// Records Fort could not ingest.
    Rejected {
        /// Who sent them.
        origin: OcsfOrigin,
        /// The sandbox, from the resource.
        sandbox_id: Option<SandboxId>,
        /// Why.
        cause: LossCause,
        /// SHA-256 of the first rejected body.
        sample_sha256: Hash32,
    },
}

/// One OCSF event as received.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OcsfRecord {
    /// Who emitted it.
    pub origin: OcsfOrigin,
    /// The sandbox, if attributed.
    pub sandbox_id: Option<SandboxId>,
    /// How the sandbox was found.
    pub sandbox_id_source: Routing,
    /// The OCSF `container.name`.
    pub sandbox_name: Option<String>,
    /// OCSF `metadata.uid` (dedupe key, LED-004).
    pub metadata_uid: String,
    /// OCSF `class_uid`.
    pub class_uid: u32,
    /// OCSF `activity_id`.
    pub activity_id: u8,
    /// OCSF `severity_id`.
    pub severity_id: u8,
    /// OCSF `time`.
    pub time_ms: I53,
    /// OTLP observed time, ms.
    pub observed_ms: I53,
    /// The log body exactly as received.
    pub body: OcsfBody,
}

#[cfg(test)]
#[path = "sink_tests.rs"]
mod tests;
