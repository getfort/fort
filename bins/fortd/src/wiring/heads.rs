//! The ledger's checkpoint heads kept in `state.db` (SEC-007; design/04 §3.7; SPA-466): read
//! before the start-up check, the durable rollback flag set before its entry is sealed, and
//! saved after every checkpoint, every 60 s and at shutdown, never while a rollback is
//! suspected. The rules for which heads are compared are `fort-ledger`'s (ARC-004).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fort_core::OrgId;
use fort_core::clock::Clock;
use fort_core::ledger::{CheckpointRef, DurableSink};
use fort_ledger::keys::LedgerKey;
use fort_ledger::startup::{
    HeadsCheck, StartupReport, checkpoint_heads, saved_heads_check, startup_check,
};
use fort_ledger::writer::LedgerWriter;
use fort_store::StoreError;
use fort_store::repos::{CheckpointHeadRepo, LedgerRepo};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::startup::StartFailure;

/// How long the flag write or the entry's commit may take before start-up gives up.
const DURABLE: Duration = Duration::from_secs(10);
/// The saver's tick between checkpoints.
const EVERY: Duration = Duration::from_mins(1);

/// A test-only wrapper around a repository: it may delay, fail or count calls, never change
/// an argument or a result (coordinator's Q5 on #281 and `heads_wrap` on #282).
#[cfg(test)]
pub(crate) type Wrap<T> = Arc<dyn Fn(Arc<T>) -> Arc<T> + Send + Sync>;

/// The test seams of start-up. Empty in a release build: no field, no wrapping code.
#[derive(Clone, Default)]
pub(crate) struct Seams {
    /// Wraps the ledger repository the writer commits through.
    #[cfg(test)]
    pub(crate) ledger: Option<Wrap<dyn LedgerRepo>>,
    /// Wraps the `state.db` checkpoint-head repository.
    #[cfg(test)]
    pub(crate) heads: Option<Wrap<dyn CheckpointHeadRepo>>,
    /// A shorter saver tick, so a test sees one without waiting 60 s.
    #[cfg(test)]
    pub(crate) every: Option<Duration>,
}

#[cfg_attr(
    not(test),
    allow(clippy::unused_self, reason = "the seams hold nothing outside tests")
)]
impl Seams {
    /// `repo`, wrapped in tests when a ledger wrapper is set.
    pub(crate) fn ledger(&self, repo: Arc<dyn LedgerRepo>) -> Arc<dyn LedgerRepo> {
        #[cfg(test)]
        if let Some(w) = &self.ledger {
            return w(repo);
        }
        repo
    }

    /// `repo`, wrapped in tests when a heads wrapper is set.
    pub(crate) fn heads(&self, repo: Arc<dyn CheckpointHeadRepo>) -> Arc<dyn CheckpointHeadRepo> {
        #[cfg(test)]
        if let Some(w) = &self.heads {
            return w(repo);
        }
        repo
    }

    /// The saver's tick: 60 s, shorter only in a test that sets it.
    pub(crate) fn every(&self) -> Duration {
        #[cfg(test)]
        if let Some(every) = self.every {
            return every;
        }
        EVERY
    }
}

fn failed(step: &'static str) -> StartFailure {
    StartFailure { step, exit: 1 }
}

/// What the start-up check found.
pub(crate) struct Checked {
    pub(crate) report: StartupReport,
    /// A rollback is suspected: the flag was already set, the saved heads could not be read,
    /// `ledger.db` is from an earlier epoch, or it is behind the saved heads.
    pub(crate) flagged: bool,
}

/// The heads `startup_check` compares, and whether the answer alone flags a rollback.
pub(crate) fn compared(check: HeadsCheck) -> (Vec<CheckpointRef>, bool) {
    match check {
        HeadsCheck::Compare(heads) => (heads, false),
        HeadsCheck::Recovered => (Vec::new(), false),
        HeadsCheck::EarlierEpoch(heads) => (heads, true),
    }
}

/// Reads the flag (an error refuses: exit 1) and the saved heads (an error is "cannot check",
/// which flags, fail closed), then runs the start-up check against the heads to compare.
pub(crate) async fn check(
    heads: &dyn CheckpointHeadRepo,
    repo: &dyn LedgerRepo,
    key: &LedgerKey,
    verify_entries: u32,
) -> Result<Checked, StartFailure> {
    let already = heads.rollback_suspected().await.map_err(|e| {
        tracing::error!(error = %e, "the ledger rollback flag cannot be read (SEC-007)");
        failed("ledger_rollback_flag")
    })?;
    let check_failed = |e: fort_ledger::startup::StartupError| {
        tracing::error!(error = %e, "ledger start-up check failed (LED-018)");
        failed("ledger_startup_check")
    };
    let (compare, mut flagged) = match heads.saved(&OrgId::default()).await {
        Ok(saved) => compared(saved_heads_check(repo, saved).await.map_err(check_failed)?),
        Err(e) => {
            tracing::error!(error = %e, "saved checkpoint heads cannot be read: rollback check could not run (SEC-007)");
            (Vec::new(), true)
        }
    };
    let report = startup_check(repo, key, verify_entries, &compare).await;
    let report = report.map_err(check_failed)?;
    flagged |= already.is_some() || !report.healthy();
    Ok(Checked { report, flagged })
}

/// Once the writer runs: the flag first, then `ledger_rollback_suspected`. Either failing or
/// timing out ends start-up; a flag set before a failed seal stays, so the next start seals it.
pub(crate) async fn seal(
    heads: &dyn CheckpointHeadRepo,
    writer: &LedgerWriter,
    checked: &Checked,
    now: fort_core::TimestampMs,
) -> Result<(), StartFailure> {
    if !checked.flagged {
        return Ok(());
    }
    tracing::error!(
        "ledger rollback suspected: ledger.db is behind the checkpoint heads saved in state.db (SEC-007)"
    );
    let marked = tokio::time::timeout(DURABLE, heads.mark_rollback_suspected(now)).await;
    if !matches!(marked, Ok(Ok(()))) {
        return Err(failed("ledger_rollback_flag"));
    }
    let record = checked.report.rollback_record(now);
    match record.map_err(|_| failed("ledger_rollback_record"))? {
        Some(r) => writer
            .record_durable(r, DURABLE)
            .await
            .map(drop)
            .map_err(|_| failed("ledger_rollback_record")),
        // Nothing to name (the heads could not be read, or match): the flag alone records it.
        None => Ok(()),
    }
}

/// Saves the ledger's checkpoint heads for this epoch; idle while a rollback is suspected.
pub(crate) struct Heads {
    repo: Arc<dyn CheckpointHeadRepo>,
    ledger: Arc<dyn LedgerRepo>,
    clock: Arc<dyn Clock>,
    epoch: u32,
    every: Duration,
    flagged: AtomicBool,
}

impl Heads {
    pub(crate) fn new(
        repo: Arc<dyn CheckpointHeadRepo>,
        ledger: Arc<dyn LedgerRepo>,
        clock: Arc<dyn Clock>,
        epoch: u32,
        every: Duration,
        flagged: bool,
    ) -> Self {
        Self {
            repo,
            ledger,
            clock,
            epoch,
            every,
            flagged: AtomicBool::new(flagged),
        }
    }

    /// One save of every stream's last checkpoint; a store refusal while flagged stops saving.
    /// While it believes a rollback is suspected it looks at the store's flag first, so it takes
    /// up saving again once an operator accepted the ledger (`fort ledger accept-heads`, SPA-474)
    /// without a restart; a flag it cannot read leaves it idle.
    pub(crate) async fn save(&self) {
        if self.flagged.load(Ordering::SeqCst) {
            match self.repo.rollback_suspected().await {
                Ok(None) => self.flagged.store(false, Ordering::SeqCst),
                Ok(Some(_)) | Err(_) => return,
            }
        }
        match self.replace().await {
            Ok(()) => {}
            Err(StoreError::Constraint("ledger_rollback_suspected")) => {
                self.flagged.store(true, Ordering::SeqCst);
            }
            Err(e) => tracing::warn!(error = %e, "checkpoint heads not saved"),
        }
    }

    /// The ledger's checkpoint heads now, made the saved set of this epoch.
    async fn replace(&self) -> Result<(), StoreError> {
        let heads = checkpoint_heads(self.ledger.as_ref())
            .await
            .map_err(|_| StoreError::Io)?;
        let org = OrgId::default();
        let now = self.clock.now();
        self.repo.replace_all(&org, self.epoch, &heads, now).await
    }

    /// The saver: now, after each committed checkpoint, and every tick (60 s), until `stop`.
    pub(crate) fn spawn_saver(
        self: &Arc<Self>,
        mut checkpoints: watch::Receiver<u64>,
        stop: CancellationToken,
        tasks: &TaskTracker,
    ) {
        let heads = Arc::clone(self);
        tasks.spawn(async move {
            let mut tick = tokio::time::interval(heads.every);
            loop {
                tokio::select! {
                    // A stop wins over a checkpoint: the shutdown's `final_save` covers it.
                    biased;
                    () = stop.cancelled() => return,
                    _ = tick.tick() => {}
                    changed = checkpoints.changed() => {
                        if changed.is_err() {
                            return;
                        }
                    }
                }
                heads.save().await;
            }
        });
    }

    /// The last save, at shutdown once the writer has closed, within `within`.
    pub(crate) async fn final_save(&self, within: Duration) {
        if tokio::time::timeout(within, self.save()).await.is_err() {
            tracing::warn!("checkpoint heads not saved at shutdown");
        }
    }
}

#[cfg(test)]
#[path = "heads_tests.rs"]
mod tests;
