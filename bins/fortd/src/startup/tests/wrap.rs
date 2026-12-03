//! The fault wrappers behind `StartOptions.seams` (SPA-466 §3a): each delays, fails or counts a
//! call and never changes an argument or a result.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::OrgId;
use fort_core::ledger::{CheckpointRef, SealedEntry, Seq, StreamId};
use fort_store::StoreError;
use fort_store::repos::{CheckpointHeadRepo, LedgerRepo};
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerMeta, LedgerSnapshot,
    SavedHeads, StreamHead, StreamSummary, TimestampMs,
};

use crate::wiring::heads::Seams;

/// What a wrapped call does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fault {
    Pass,
    Fail,
    /// Held past start-up's 10 s deadline.
    Stall,
    /// The next call waits until [`Knobs::release`] is cancelled, then goes through; later
    /// calls pass.
    HoldOnce,
}

/// One knob per wrapped call, set before a start; `replace_all` calls are counted.
pub(crate) struct Knobs {
    faults: std::sync::Mutex<[Fault; 5]>,
    pub(crate) replace_all: AtomicU32,
    /// Cancelled once a [`Fault::HoldOnce`] call is being held.
    pub(crate) held: tokio_util::sync::CancellationToken,
    /// Lets a [`Fault::HoldOnce`] call through.
    pub(crate) release: tokio_util::sync::CancellationToken,
}

/// The calls a knob reaches.
#[derive(Clone, Copy)]
pub(crate) enum Call {
    Saved = 0,
    Flag = 1,
    Mark = 2,
    ReplaceAll = 3,
    AppendBatch = 4,
}

impl Knobs {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            faults: std::sync::Mutex::new([Fault::Pass; 5]),
            replace_all: AtomicU32::new(0),
            held: tokio_util::sync::CancellationToken::new(),
            release: tokio_util::sync::CancellationToken::new(),
        })
    }

    pub(crate) fn set(&self, call: Call, fault: Fault) {
        self.faults.lock().unwrap()[call as usize] = fault;
    }

    pub(crate) fn replaced(&self) -> u32 {
        self.replace_all.load(Ordering::SeqCst)
    }

    async fn apply(&self, call: Call) -> Result<(), StoreError> {
        if matches!(call, Call::ReplaceAll) {
            self.replace_all.fetch_add(1, Ordering::SeqCst);
        }
        let fault = self.faults.lock().unwrap()[call as usize];
        match fault {
            Fault::Pass => Ok(()),
            Fault::Fail => Err(StoreError::Io),
            Fault::Stall => {
                tokio::time::sleep(Duration::from_secs(30)).await;
                Err(StoreError::Io)
            }
            Fault::HoldOnce => {
                self.set(call, Fault::Pass);
                self.held.cancel();
                self.release.cancelled().await;
                Ok(())
            }
        }
    }

    /// Seams that wrap both repositories with these knobs, the saver ticking every `every`.
    pub(crate) fn seams(self: &Arc<Self>, every: Option<Duration>) -> Seams {
        let (h, l) = (Arc::clone(self), Arc::clone(self));
        Seams {
            heads: Some(Arc::new(move |inner| {
                Arc::new(Heads {
                    inner,
                    knobs: Arc::clone(&h),
                })
            })),
            ledger: Some(Arc::new(move |inner| {
                Arc::new(Ledger {
                    inner,
                    knobs: Arc::clone(&l),
                })
            })),
            every,
        }
    }
}

/// A wrapped repository: each method applies its knob, if it names one, then calls `inner`.
macro_rules! wrapped {
    ($name:ident: $repo:ident { $($m:ident($($a:ident: $t:ty),*) -> $r:ty $(, $knob:ident)?;)* }) => {
        struct $name {
            inner: Arc<dyn $repo>,
            knobs: Arc<Knobs>,
        }

        #[async_trait]
        impl $repo for $name {
            $(async fn $m(&self, $($a: $t),*) -> Result<$r, StoreError> {
                $(self.knobs.apply(Call::$knob).await?;)?
                self.inner.$m($($a),*).await
            })*
        }
    };
}

wrapped!(Heads: CheckpointHeadRepo {
    all(org: &OrgId) -> Vec<CheckpointRef>;
    save(org: &OrgId, heads: &[CheckpointRef], at: TimestampMs) -> ();
    saved(org: &OrgId) -> SavedHeads, Saved;
    replace_all(org: &OrgId, epoch: u32, heads: &[CheckpointRef], at: TimestampMs) -> (), ReplaceAll;
    accept_heads(org: &OrgId, epoch: u32, heads: &[CheckpointRef], at: TimestampMs) -> ();
    mark_rollback_suspected(at: TimestampMs) -> (), Mark;
    rollback_suspected() -> Option<TimestampMs>, Flag;
});

wrapped!(Ledger: LedgerRepo {
    meta() -> LedgerMeta;
    init_meta(m: &LedgerMeta) -> ();
    heads() -> Vec<StreamHead>;
    last_checkpoints() -> Vec<Checkpoint>;
    append_batch(b: &AppendBatch) -> AppendOutcome, AppendBatch;
    ocsf_seen(uids: &[String]) -> Vec<String>;
    prune_ocsf_seen(older_than: TimestampMs, limit: u32) -> u64;
    purge_prefix(s: &StreamId, to: Seq, purge: &SealedEntry) -> u64;
    query(q: &EntryQuery) -> EntryPage;
    range(s: &StreamId, from: Seq, to: Seq) -> Vec<SealedEntry>;
    checkpoints(s: &StreamId, from: Seq, to: Seq) -> Vec<Checkpoint>;
    streams() -> Vec<StreamSummary>;
    snapshot() -> Box<dyn LedgerSnapshot>;
    quick_check() -> ();
    free_bytes() -> u64;
});
