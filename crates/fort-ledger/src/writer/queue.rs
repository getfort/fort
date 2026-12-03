//! What travels from the writer's handle to its task: decision commands, ingest jobs and the
//! one-shot replies that become [`RecordTicket`]s and [`IngestWait`]s.

use std::time::Duration;

use fort_core::ledger::{
    CheckpointRef, EntryRef, IngestError, LedgerError, LedgerRecord, LedgerUnavailable,
    RecordTicket, Seq, StreamId,
};
use fort_store::types::TimestampMs;
use tokio::sync::{OwnedSemaphorePermit, oneshot};

use crate::retention::Purged;

/// Where a record's commit is reported.
pub(crate) type Reply = oneshot::Sender<Result<EntryRef, LedgerError>>;

/// One command on the decision queue (first in, first out).
#[allow(
    clippy::large_enum_variant,
    reason = "each moves once from a queue into a batch; boxing would allocate per record"
)]
pub(crate) enum Cmd {
    /// Append one record.
    Record { rec: LedgerRecord, reply: Reply },
    /// Seal a checkpoint of `stream` after every record accepted before the call (TRU-004).
    Checkpoint {
        stream: StreamId,
        /// Ingest jobs numbered below this were accepted before the call.
        ingest_mark: u64,
        reply: oneshot::Sender<Result<CheckpointRef, LedgerError>>,
    },
    /// The retention purge of `stream` up to `to`, after the same barrier (design/04 §3.8).
    Purge {
        stream: StreamId,
        to: Seq,
        max_age_days: u32,
        ingest_mark: u64,
        reply: oneshot::Sender<Result<Purged, LedgerError>>,
    },
}

/// One OTLP request's worth of records, committed all together or not at all (LED-011). Built
/// by the ledger's `EvidenceIngest` (M06d).
#[derive(Debug)]
pub struct IngestJob {
    /// The records, in order; any `source_ref` is dropped (only the outbox drain uses them).
    pub records: Vec<LedgerRecord>,
    /// OCSF `metadata.uid`s now seen, with the time seen (LED-004).
    pub ocsf_seen: Vec<(String, TimestampMs)>,
    /// The request's body bytes, charged to `ledger.ingest_queue_max_bytes`.
    pub bytes: u64,
}

/// An ingest job in the queue, holding its share of the byte budget until it commits.
pub(crate) struct Queued {
    pub(crate) job: IngestJob,
    /// Acceptance number, for the checkpoint barrier.
    pub(crate) n: u64,
    pub(crate) reply: oneshot::Sender<Result<u32, IngestError>>,
    /// Its share of the byte budget, held until the job's batch has committed.
    pub(crate) bytes: OwnedSemaphorePermit,
}

/// The pending commit of one accepted ingest job.
#[must_use]
#[derive(Debug)]
pub struct IngestWait(pub(crate) oneshot::Receiver<Result<u32, IngestError>>);

impl IngestWait {
    /// Waits for the job's commit, at most `timeout`; `Ok` is the number of entries committed.
    pub async fn committed(self, timeout: Duration) -> Result<u32, IngestError> {
        match tokio::time::timeout(timeout, self.0).await {
            Err(_) => Err(IngestError::Timeout),
            Ok(Err(_)) => Err(IngestError::Unavailable),
            Ok(Ok(r)) => r,
        }
    }
}

/// The ticket of a record whose commit is reported on `rx`.
pub(crate) fn ticket(rx: oneshot::Receiver<Result<EntryRef, LedgerError>>) -> RecordTicket {
    RecordTicket::new(move |timeout| Box::pin(wait(rx, timeout)))
}

/// Waits at most `timeout` for a reply; a writer that ended without one is `Stopped`.
pub(crate) async fn wait<T>(
    rx: oneshot::Receiver<Result<T, LedgerError>>,
    timeout: Duration,
) -> Result<T, LedgerError> {
    match tokio::time::timeout(timeout, rx).await {
        Err(_) => Err(LedgerError::Timeout),
        Ok(Err(_)) => Err(LedgerUnavailable::Stopped.into()),
        Ok(Ok(r)) => r,
    }
}
