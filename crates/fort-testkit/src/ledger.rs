//! `FakeLedger`: the ledger's sinks in memory (design/04 §2.7). It keeps every accepted record
//! in order, numbers them per stream, and can refuse the next append (`fail_next_append`,
//! design/06 V25; `DiskCritical` with `fail_next_append_with`, LED-019), refuse every append
//! while backpressure is on (design/02 `led_005_backpressure`), or accept a record and then fail
//! its durability wait (`fail_next_durable`).
//!
//! Entries are numbered but not sealed: the `hash` of an [`EntryRef`] is a stand-in derived from
//! the stream and seq, not the design/04 §3.1 entry hash.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::ledger::payload::EntryKind;
use fort_core::ledger::{
    CheckpointRef, DecisionSink, DurableSink, EntryRef, Hash32, LedgerError, LedgerRecord,
    LedgerUnavailable, RecordSlot, RecordTicket, Seq, StreamId,
};
use sha2::{Digest, Sha256};

/// The in-memory ledger. Clones share one ledger.
#[derive(Clone, Debug, Default)]
pub struct FakeLedger {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug, Default)]
struct Inner {
    records: Vec<(EntryRef, LedgerRecord)>,
    heads: BTreeMap<StreamId, Seq>,
    /// Queued refusals, one per append.
    refusals: VecDeque<LedgerUnavailable>,
    /// Queued durability failures, one per accepted record.
    durable_faults: VecDeque<LedgerError>,
    backpressure: bool,
    checkpoints: Vec<CheckpointRef>,
}

/// A stand-in hash for `stream`'s entry `seq`.
fn fake_hash(stream: &StreamId, seq: Seq) -> Hash32 {
    let digest: [u8; 32] = Sha256::new()
        .chain_update(stream.as_str())
        .chain_update(seq.get().to_be_bytes())
        .finalize()
        .into();
    Hash32::from_bytes(digest)
}

impl Inner {
    /// Refuses when backpressure is on or a failure is queued (one queued failure per call).
    /// Refuses with a queued refusal (every sink path, one per call).
    fn admit(&mut self) -> Result<(), LedgerUnavailable> {
        match self.refusals.pop_front() {
            Some(refusal) => Err(refusal),
            None => Ok(()),
        }
    }

    /// [`Self::admit`], then backpressure: `QueueFull` is the bounded decision queue's, which
    /// only `try_reserve` and `try_record` use (design/04 §3.2).
    fn admit_decision(&mut self) -> Result<(), LedgerUnavailable> {
        self.admit()?;
        if self.backpressure {
            return Err(LedgerUnavailable::QueueFull);
        }
        Ok(())
    }

    /// Appends `rec`; the answer of its durability wait (a queued fault, or where it landed).
    fn accept(&mut self, rec: LedgerRecord) -> Result<EntryRef, LedgerError> {
        let entry = self.append(rec)?;
        match self.durable_faults.pop_front() {
            Some(e) => Err(e),
            None => Ok(entry),
        }
    }

    fn append(&mut self, rec: LedgerRecord) -> Result<EntryRef, LedgerError> {
        let stream = rec.stream().id();
        let seq = match self.heads.get(&stream) {
            Some(s) => s.next().ok_or(LedgerError::Storage)?,
            None => Seq::new(1).map_err(|_| LedgerError::Storage)?,
        };
        self.heads.insert(stream.clone(), seq);
        let entry = EntryRef {
            hash: fake_hash(&stream, seq),
            stream_id: stream,
            seq,
        };
        self.records.push((entry.clone(), rec));
        Ok(entry)
    }
}

impl FakeLedger {
    /// An empty ledger that accepts every record.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The next `n` appends (any sink method) fail as if the writer had stopped.
    pub fn fail_next_append(&self, n: u32) {
        self.fail_next_append_with(LedgerUnavailable::Stopped, n);
    }

    /// The next `n` appends fail with `why` (e.g. `DiskCritical`, LED-019).
    pub fn fail_next_append_with(&self, why: LedgerUnavailable, n: u32) {
        let mut inner = self.lock();
        inner.refusals.extend((0..n).map(|_| why));
    }

    /// The next `n` accepted records are kept, but their durability wait fails with `err`
    /// (`Timeout`, `Storage`): the caller must not treat them as committed.
    pub fn fail_next_durable(&self, err: &LedgerError, n: u32) {
        let mut inner = self.lock();
        inner.durable_faults.extend((0..n).map(|_| err.clone()));
    }

    /// While on, every decision-queue append (`try_reserve`, `try_record`) fails with
    /// `QueueFull` (LED-005); durable control-plane records are not queued there.
    pub fn set_backpressure(&self, on: bool) {
        self.lock().backpressure = on;
    }

    /// Every accepted record, in acceptance order.
    pub fn records(&self) -> Vec<LedgerRecord> {
        self.lock().records.iter().map(|(_, r)| r.clone()).collect()
    }

    /// Every accepted record with where it landed.
    pub fn entries(&self) -> Vec<(EntryRef, LedgerRecord)> {
        self.lock().records.clone()
    }

    /// The kinds of every accepted record, in order.
    pub fn kinds(&self) -> Vec<EntryKind> {
        self.lock()
            .records
            .iter()
            .map(|(_, r)| r.body().kind())
            .collect()
    }

    /// The records of one stream, in order.
    pub fn stream(&self, s: &StreamId) -> Vec<LedgerRecord> {
        let inner = self.lock();
        let rows = inner.records.iter().filter(|(e, _)| &e.stream_id == s);
        rows.map(|(_, r)| r.clone()).collect()
    }

    /// The checkpoints `force_checkpoint` sealed.
    pub fn checkpoints(&self) -> Vec<CheckpointRef> {
        self.lock().checkpoints.clone()
    }

    /// A ticket whose wait answers `answer` at once.
    fn ticket(answer: Result<EntryRef, LedgerError>) -> RecordTicket {
        RecordTicket::new(move |_timeout: Duration| Box::pin(async move { answer }))
    }
}

impl DecisionSink for FakeLedger {
    fn try_reserve(&self) -> Result<RecordSlot, LedgerUnavailable> {
        self.lock().admit_decision()?;
        let ledger = self.clone();
        Ok(RecordSlot::new(move |rec| {
            Self::ticket(ledger.lock().accept(rec))
        }))
    }

    fn try_record(&self, rec: LedgerRecord) -> Result<RecordTicket, LedgerUnavailable> {
        let mut inner = self.lock();
        inner.admit_decision()?;
        Ok(Self::ticket(inner.accept(rec)))
    }
}

#[async_trait]
impl DurableSink for FakeLedger {
    async fn record_durable(
        &self,
        rec: LedgerRecord,
        _timeout: Duration,
    ) -> Result<EntryRef, LedgerError> {
        let mut inner = self.lock();
        inner.admit()?;
        inner.accept(rec)
    }

    async fn force_checkpoint(
        &self,
        stream: &StreamId,
        _timeout: Duration,
    ) -> Result<CheckpointRef, LedgerError> {
        let mut inner = self.lock();
        inner.admit()?;
        let head_seq = *inner
            .heads
            .get(stream)
            .ok_or(LedgerError::Invalid("stream has no entries"))?;
        let cp = CheckpointRef {
            stream_id: stream.clone(),
            head_seq,
            head_hash: fake_hash(stream, head_seq),
        };
        inner.checkpoints.push(cp.clone());
        Ok(cp)
    }
}

#[cfg(test)]
#[path = "ledger_tests.rs"]
mod tests;
