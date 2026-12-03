//! A ledger store that records the order entries are appended in (SPA-464). It delegates every
//! call to the real SQLite store and only notes each `append_batch`; it never changes, holds or
//! drops an entry. Commit order across streams is not readable from the ledger itself (entries
//! sort by `(ts, stream, seq)`), so a test that needs it reads it here.

use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use fort_core::ledger::payload::{EntryBody, EntryKind};
use fort_core::ledger::{SealedEntry, Seq, StreamId};
use fort_store::StoreError;
use fort_store::repos::LedgerRepo;
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerMeta, LedgerSnapshot,
    StreamHead, StreamSummary, TimestampMs,
};

use super::support::Install;
use crate::wiring::heads::Wrap;

/// One appended entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Appended {
    pub(crate) kind: EntryKind,
    /// The decision's `request_id`, for a `tool_call_decided`.
    pub(crate) request: Option<String>,
}

/// What the wrapped store appended, in order.
#[derive(Clone, Default)]
pub(crate) struct Recorder(Arc<Mutex<Vec<Appended>>>);

impl Recorder {
    pub(crate) fn appended(&self) -> Vec<Appended> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The `StartOptions.seams.ledger` wrapper that records through this recorder.
    pub(crate) fn wrap(&self) -> Wrap<dyn LedgerRepo> {
        let log = self.0.clone();
        Arc::new(move |inner| {
            Arc::new(Recording {
                inner,
                log: log.clone(),
            })
        })
    }

    /// The position of the first entry of `kind` (with `request`, when given).
    pub(crate) fn position(&self, kind: EntryKind, request: Option<&str>) -> Option<usize> {
        let all = self.appended();
        all.iter()
            .position(|a| a.kind == kind && request.is_none_or(|r| a.request.as_deref() == Some(r)))
    }
}

struct Recording {
    inner: Arc<dyn LedgerRepo>,
    log: Arc<Mutex<Vec<Appended>>>,
}

fn note(e: &SealedEntry) -> Appended {
    let request = match &e.core.body {
        EntryBody::ToolCallDecided(d) => Some(d.request_id.clone()),
        _ => None,
    };
    Appended {
        kind: e.core.body.kind(),
        request,
    }
}

#[async_trait]
impl LedgerRepo for Recording {
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        self.inner.meta().await
    }
    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError> {
        self.inner.init_meta(m).await
    }
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
        self.inner.heads().await
    }
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        self.inner.last_checkpoints().await
    }
    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        let out = self.inner.append_batch(b).await;
        if out.is_ok() {
            let mut log = self.log.lock().unwrap_or_else(PoisonError::into_inner);
            log.extend(b.entries.iter().map(|(e, _)| note(e)));
        }
        out
    }
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError> {
        self.inner.ocsf_seen(uids).await
    }
    async fn prune_ocsf_seen(&self, t: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.inner.prune_ocsf_seen(t, limit).await
    }
    async fn purge_prefix(
        &self,
        s: &StreamId,
        to: Seq,
        purge: &SealedEntry,
    ) -> Result<u64, StoreError> {
        self.inner.purge_prefix(s, to, purge).await
    }
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        self.inner.query(q).await
    }
    async fn range(&self, s: &StreamId, a: Seq, b: Seq) -> Result<Vec<SealedEntry>, StoreError> {
        self.inner.range(s, a, b).await
    }
    async fn checkpoints(
        &self,
        s: &StreamId,
        a: Seq,
        b: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        self.inner.checkpoints(s, a, b).await
    }
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.inner.streams().await
    }
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        self.inner.snapshot().await
    }
    async fn quick_check(&self) -> Result<(), StoreError> {
        self.inner.quick_check().await
    }
    async fn free_bytes(&self) -> Result<u64, StoreError> {
        self.inner.free_bytes().await
    }
}

/// How many `daemon_start` entries the real ledger holds.
async fn real_starts(install: &Install) -> usize {
    let all = install.system().await;
    all.iter()
        .filter(|e| matches!(e, EntryBody::DaemonStart(_)))
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn recording_wrapper_passes_every_batch_through() {
    // The recording wrapper notes the order and changes nothing: what it saw is what the real
    // ledger holds.
    let install = Install::new().await;
    let recorder = Recorder::default();
    let mut opts = install.options();
    opts.seams.ledger = Some(recorder.wrap());
    let running = crate::startup::start(install.config(), opts).await.unwrap();
    super::support::stop(running).await;
    let started = recorder.position(EntryKind::DaemonStart, None);
    let stopped = recorder.position(EntryKind::DaemonStop, None);
    assert!(
        started.is_some() && stopped.is_some() && started < stopped,
        "{:?}",
        recorder.appended()
    );
    assert_eq!(
        real_starts(&install).await,
        1,
        "the entry reached the real ledger"
    );
}
