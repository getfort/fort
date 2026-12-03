//! The full check of a `ledger.db` (M08i1, M0 finding 14): fortd runs it on the pre-migration
//! backup, opened read-only, before any ledger migration. It applies the verifier's own rules
//! through the store-backed walk of `VerifyRange` (design/04 §3.12), over every stream with no
//! range cap: every retained entry re-hashed from its anchor, every `purge` entry and every
//! checkpoint checked, the ones a purge left in its deleted prefix included.

use std::path::PathBuf;

use async_trait::async_trait;
use fort_core::ledger::{SealedEntry, Seq, StreamId};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerKey, LedgerMeta,
    LedgerSnapshot, StreamHead, StreamSummary, TimestampMs,
};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};

use super::{VerifyError, VerifyReport};
use crate::query::{LedgerQuery, QueryError};

/// Most findings the full check holds; one more fails the check (decision `M08i1-g2`).
pub(crate) const DB_FINDINGS: usize = 1_000_000;
/// Entries judged, and read, at once.
const CHUNK: u64 = 10_000;

/// Verifies every stream of `repo`: `quick_check`, then the walk above. `progress` receives the
/// running total of rows read (entries and checkpoints), the walk's pre-passes and the purged
/// prefix's checkpoints included, so a long check keeps reporting while it works.
///
/// It checks the database against the keys in its own `ledger_keys` and does not authenticate
/// it against an outside key: it finds damage in a copy of our own database. Authenticating
/// a ledger is the export verifier's job, where a signed manifest exists (decision
/// `M08i1 1a 2a` on #198).
///
/// An empty ledger gives a report with no entries and no findings. Entries or checkpoints that
/// no stream row covers are not walked here; fortd compares the walk with the store's inventory.
/// Any read error, and more than 1,000,000 findings, is `VerifyError::Read`.
pub async fn verify_db(
    repo: &dyn LedgerRepo,
    progress: &(dyn Fn(u64) + Send + Sync),
) -> Result<VerifyReport, VerifyError> {
    verify_db_with(repo, progress, DB_FINDINGS, CHUNK).await
}

/// [`verify_db`] with its limits, for tests.
pub(crate) async fn verify_db_with(
    repo: &dyn LedgerRepo,
    progress: &(dyn Fn(u64) + Send + Sync),
    findings: usize,
    chunk: u64,
) -> Result<VerifyReport, VerifyError> {
    repo.quick_check().await.map_err(|e| match e {
        StoreError::Corrupt => read("quick_check failed".to_owned()),
        e => read(format!("quick_check could not run: {e}")),
    })?;
    let (tx, mut rx) = unbounded_channel();
    let counting = Counting { repo, tx };
    let walk = async move {
        let report = walk(&counting, findings, chunk).await;
        drop(counting);
        report
    };
    let drain = async {
        let mut total = 0_u64;
        while let Some(n) = rx.recv().await {
            total = total.saturating_add(n);
            progress(total);
        }
    };
    let (report, ()) = tokio::join!(walk, drain);
    report
}

async fn walk(
    repo: &dyn LedgerRepo,
    findings: usize,
    chunk: u64,
) -> Result<VerifyReport, VerifyError> {
    // The stream rows only: `LedgerQuery::streams` first pages through every loss record.
    let streams = repo.streams().await.map_err(|e| read(e.to_string()))?;
    let q = LedgerQuery::new(repo);
    let (mut found, mut per_stream) = (Vec::new(), Vec::new());
    let (mut entries, mut checkpoints) = (0_u64, 0_u64);
    for s in streams.iter().filter(|s| s.head.seq.is_some()) {
        let r = q.verify_full(&s.stream_id, findings, chunk).await;
        let r = r.map_err(|e| match e {
            QueryError::TooManyFindings { count, .. } => read(format!(
                "{count} findings in {}, over {findings}",
                s.stream_id
            )),
            e => read(e.to_string()),
        })?;
        entries = entries.saturating_add(r.entries_checked());
        checkpoints = checkpoints.saturating_add(r.checkpoints_checked());
        found.extend_from_slice(r.findings());
        per_stream.extend_from_slice(r.streams());
        if found.len() > findings {
            return Err(read(format!("{} findings, over {findings}", found.len())));
        }
    }
    Ok(VerifyReport::new(found, entries, checkpoints).with_streams(per_stream))
}

fn read(reason: String) -> VerifyError {
    VerifyError::Read {
        path: PathBuf::from("<ledger.db>"),
        reason,
    }
}

fn count(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// `repo`, reporting how many rows (entries and checkpoints) each read returned. The check only reads: every write
/// is refused without reaching `repo`.
struct Counting<'a> {
    repo: &'a dyn LedgerRepo,
    tx: UnboundedSender<u64>,
}

/// A snapshot of [`Counting`], reporting the same way.
struct CountingSnapshot {
    inner: Box<dyn LedgerSnapshot>,
    tx: UnboundedSender<u64>,
}

/// What a write through [`Counting`] returns.
const READ_ONLY: StoreError = StoreError::Constraint("verify_db_read_only");

/// Sends `n` rows read; a closed channel only means nobody listens any more.
fn report(tx: &UnboundedSender<u64>, n: usize) {
    if n > 0 {
        let _ = tx.send(count(n));
    }
}

#[async_trait]
impl LedgerRepo for Counting<'_> {
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        self.repo.meta().await
    }
    async fn init_meta(&self, _m: &LedgerMeta) -> Result<(), StoreError> {
        Err(READ_ONLY)
    }
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
        self.repo.heads().await
    }
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        self.repo.last_checkpoints().await
    }
    async fn append_batch(&self, _b: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        Err(READ_ONLY)
    }
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError> {
        self.repo.ocsf_seen(uids).await
    }
    async fn prune_ocsf_seen(
        &self,
        _older_than: TimestampMs,
        _limit: u32,
    ) -> Result<u64, StoreError> {
        Err(READ_ONLY)
    }
    async fn purge_prefix(
        &self,
        _s: &StreamId,
        _to: Seq,
        _purge: &SealedEntry,
    ) -> Result<u64, StoreError> {
        Err(READ_ONLY)
    }
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        let page = self.repo.query(q).await?;
        report(&self.tx, page.entries.len());
        Ok(page)
    }
    async fn range(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<SealedEntry>, StoreError> {
        let entries = self.repo.range(s, from, to).await?;
        report(&self.tx, entries.len());
        Ok(entries)
    }
    async fn checkpoints(
        &self,
        s: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        let rows = self.repo.checkpoints(s, from, to).await?;
        report(&self.tx, rows.len());
        Ok(rows)
    }
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.repo.streams().await
    }
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        let inner = self.repo.snapshot().await?;
        let tx = self.tx.clone();
        Ok(Box::new(CountingSnapshot { inner, tx }))
    }
    async fn quick_check(&self) -> Result<(), StoreError> {
        self.repo.quick_check().await
    }
    async fn free_bytes(&self) -> Result<u64, StoreError> {
        self.repo.free_bytes().await
    }
}

#[async_trait]
impl LedgerSnapshot for CountingSnapshot {
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.inner.streams().await
    }
    async fn range(
        &self,
        stream: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<SealedEntry>, StoreError> {
        let entries = self.inner.range(stream, from, to).await?;
        report(&self.tx, entries.len());
        Ok(entries)
    }
    async fn checkpoints(
        &self,
        stream: &StreamId,
        from: Seq,
        to: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        let rows = self.inner.checkpoints(stream, from, to).await?;
        report(&self.tx, rows.len());
        Ok(rows)
    }
    async fn keys(&self) -> Result<Vec<LedgerKey>, StoreError> {
        self.inner.keys().await
    }
}
