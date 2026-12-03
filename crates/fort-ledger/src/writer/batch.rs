//! One commit's worth of records (design/04 §3.2): sealed as they are added, against a copy of
//! the stream heads that the writer adopts only for what the store appends (LED-010).

use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{EntryRef, IngestError, LedgerRecord, SealedEntry, SourceRef};
use fort_store::types::{AppendBatch, LedgerKey as KeyRow};
use tokio::sync::{OwnedSemaphorePermit, oneshot};

use super::queue::{Queued, Reply};
use crate::seal::{self, StreamHeads};

/// How a batch closes: `batch_max_entries` or `batch_max_bytes` of canonical bytes.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub(crate) entries: usize,
    pub(crate) bytes: u64,
}

/// The first item of a batch.
#[allow(
    clippy::large_enum_variant,
    reason = "each moves once from a queue into a batch; boxing would allocate per record"
)]
pub(crate) enum Item {
    /// A record and its reply.
    Record(LedgerRecord, Reply),
    /// An ingest job.
    Job(Queued),
}

/// Who learns of the commit.
enum Ack {
    /// A record: the reply, and its entry's index in the batch.
    Record(Reply, usize),
    /// An ingest job: the reply, and how many entries it added.
    Job(oneshot::Sender<Result<u32, IngestError>>, u32),
}

/// A batch being built.
pub(crate) struct Batch {
    heads: StreamHeads,
    pub(crate) append: AppendBatch,
    acks: Vec<Ack>,
    bytes: u64,
    limits: Limits,
    /// The ingest jobs' byte-budget shares, released once the batch has committed.
    permits: Vec<OwnedSemaphorePermit>,
}

impl Batch {
    /// An empty batch sealing on top of `heads`.
    pub(crate) fn new(heads: &StreamHeads, limits: Limits) -> Self {
        Self {
            heads: heads.clone(),
            append: AppendBatch::default(),
            acks: Vec::new(),
            bytes: 0,
            limits,
            permits: Vec::new(),
        }
    }

    /// No entries yet.
    pub(crate) fn is_empty(&self) -> bool {
        self.append.entries.is_empty()
    }

    /// At or over a limit: take nothing more. An empty batch is never full, so every batch
    /// takes at least one item.
    pub(crate) fn full(&self) -> bool {
        !self.is_empty()
            && (self.append.entries.len() >= self.limits.entries || self.bytes >= self.limits.bytes)
    }

    /// Adds a record or a job.
    pub(crate) fn push(&mut self, item: Item) {
        match item {
            Item::Record(rec, reply) => self.push_record(rec, reply),
            Item::Job(q) => self.push_job(q),
        }
    }

    /// Seals a direct record. Its `source_ref` is not written: only the outbox drain sets one,
    /// so the store never skips an entry a caller is waiting for (LED-017). A record that
    /// cannot be sealed (a full stream) is answered at once and leaves the batch unchanged.
    pub(crate) fn push_record(&mut self, rec: LedgerRecord, reply: Reply) {
        match seal::seal(&mut self.heads, rec) {
            Ok((entry, _)) => {
                self.acks
                    .push(Ack::Record(reply, self.append.entries.len()));
                self.add(entry, None);
            }
            Err(e) => {
                let _ = reply.send(Err(e));
            }
        }
    }

    /// Seals every record of an ingest job, or none of them (LED-011).
    pub(crate) fn push_job(&mut self, q: Queued) {
        let Queued {
            job, reply, bytes, ..
        } = q;
        let mut heads = self.heads.clone();
        let sealed: Result<Vec<SealedEntry>, _> = job
            .records
            .into_iter()
            .map(|r| seal::seal(&mut heads, r).map(|(e, _)| e))
            .collect();
        let Ok(entries) = sealed else {
            let _ = reply.send(Err(IngestError::Unavailable));
            return;
        };
        self.heads = heads;
        let n = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        for e in entries {
            self.add(e, None);
        }
        self.append.ocsf_seen.extend(job.ocsf_seen);
        self.acks.push(Ack::Job(reply, n));
        self.permits.push(bytes);
    }

    /// Seals one outbox row with its `outbox:<id>` key; the caller keeps one row per stream
    /// per batch and nothing else in it, so a row the store skips leaves no gap.
    pub(crate) fn push_outbox(
        &mut self,
        rec: LedgerRecord,
    ) -> Result<(), fort_core::ledger::LedgerError> {
        let (entry, source) = seal::seal(&mut self.heads, rec)?;
        self.add(entry, source);
        Ok(())
    }

    fn add(&mut self, entry: SealedEntry, source: Option<SourceRef>) {
        if let EntryBody::KeyIntroduced(k) = &entry.core.body {
            // `ledger_keys` must agree with the `key_introduced` entries (design/04 §3.4).
            self.append.keys.push(KeyRow {
                key_id: k.key_id.clone(),
                alg: k.alg.as_str().to_owned(),
                purpose: k.purpose.as_str().to_owned(),
                public_key: k.public_key.as_bytes().to_vec(),
                introduced_seq: entry.core.seq,
                retired_seq: None,
            });
        }
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(entry.jcs.len()).unwrap_or(u64::MAX));
        self.append.entries.push((entry, source));
    }

    /// Answers every caller after the commit. Direct records and jobs carry no `source_ref`,
    /// so they are never skipped: each gets the entry the store appended.
    pub(crate) fn answer(self) {
        for ack in self.acks {
            match ack {
                Ack::Record(reply, i) => {
                    let r = self.append.entries.get(i).map(|(e, _)| EntryRef {
                        stream_id: e.core.stream_id.clone(),
                        seq: e.core.seq,
                        hash: e.hash,
                    });
                    let _ = reply.send(r.ok_or(fort_core::ledger::LedgerError::Storage));
                }
                Ack::Job(reply, n) => {
                    let _ = reply.send(Ok(n));
                }
            }
        }
    }
}
