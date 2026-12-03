//! `LedgerReader`: `LedgerRepo::query` over what a [`FakeLedger`] accepted, for code that reads
//! back the evidence it wrote through the sink (the sink and the repo are two fakes otherwise).
//! Entries are numbered per stream and carry the record's own time, actor and body; they are
//! not sealed (no chain, no hash). Every other repo method is `NotImplemented`.

use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use fort_core::ledger::{ENTRY_VERSION, EntryCore, Hash32, SealedEntry, Seq, StreamId};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerMeta, LedgerSnapshot,
    MAX_ENTRY_PAGE, PageToken, StreamHead, StreamSummary, TimestampMs,
};

use crate::FakeLedger;

/// Reads a [`FakeLedger`]. Clones of the ledger share their records.
#[derive(Debug)]
pub struct LedgerReader {
    ledger: FakeLedger,
    down: AtomicBool,
}

impl LedgerReader {
    /// A reader of `ledger`.
    pub fn new(ledger: FakeLedger) -> Self {
        Self {
            ledger,
            down: AtomicBool::new(false),
        }
    }

    /// While on, every query fails as an unreadable ledger would.
    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    fn entries(&self) -> Vec<SealedEntry> {
        self.ledger
            .entries()
            .into_iter()
            .map(|(at, rec)| {
                let p = rec.into_parts();
                let core = EntryCore {
                    v: ENTRY_VERSION,
                    payload_version: p.body.payload_version(),
                    stream_id: at.stream_id,
                    seq: at.seq,
                    ts: p.ts,
                    prev_hash: Hash32::from_bytes([0; 32]),
                    actor: p.actor,
                    decision: p.decision,
                    body: p.body,
                };
                SealedEntry {
                    core,
                    jcs: Vec::new(),
                    hash: at.hash,
                }
            })
            .collect()
    }
}

#[async_trait]
impl LedgerRepo for LedgerReader {
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        if self.down.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        let mut rows: Vec<SealedEntry> = self
            .entries()
            .into_iter()
            .filter(|e| {
                let c = &e.core;
                q.streams.as_ref().is_none_or(|s| s.contains(&c.stream_id))
                    && (q.kinds.is_empty() || q.kinds.contains(&c.body.kind()))
                    && q.from.is_none_or(|t| c.ts >= t)
                    && q.to.is_none_or(|t| c.ts < t)
            })
            .collect();
        rows.sort_by(|a, b| {
            let key = |e: &SealedEntry| (e.core.ts, e.core.stream_id.clone(), e.core.seq);
            if q.descending {
                key(b).cmp(&key(a))
            } else {
                key(a).cmp(&key(b))
            }
        });
        let from = q
            .after
            .as_ref()
            .map_or(Ok(0), |t| t.as_str().parse::<usize>())
            .map_err(|_| StoreError::Constraint("page_token"))?;
        let size = q.limit.clamp(1, MAX_ENTRY_PAGE) as usize;
        let end = from.saturating_add(size).min(rows.len());
        let entries = rows.get(from..end).unwrap_or_default().to_vec();
        Ok(EntryPage {
            entries,
            next: (end < rows.len()).then(|| PageToken::from_wire(end.to_string())),
        })
    }
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn init_meta(&self, _: &LedgerMeta) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn append_batch(&self, _: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn ocsf_seen(&self, _: &[String]) -> Result<Vec<String>, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn prune_ocsf_seen(&self, _: TimestampMs, _: u32) -> Result<u64, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn purge_prefix(&self, _: &StreamId, _: Seq, _: &SealedEntry) -> Result<u64, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn range(&self, _: &StreamId, _: Seq, _: Seq) -> Result<Vec<SealedEntry>, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn checkpoints(
        &self,
        _: &StreamId,
        _: Seq,
        _: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn quick_check(&self) -> Result<(), StoreError> {
        Err(StoreError::NotImplemented)
    }
    async fn free_bytes(&self) -> Result<u64, StoreError> {
        Err(StoreError::NotImplemented)
    }
}
