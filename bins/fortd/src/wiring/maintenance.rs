//! The maintenance task (design/15 §3.2): every store job, timed by the injected `Clock`.
//! `Schedule` decides what is due and is pure; `run` does one job. A failed job is logged with
//! its name and error kind only (SEC-002) and runs again at its next cadence.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_config::DaemonConfig;
use fort_core::Clock;
use fort_store::repos::{
    ApiRequestRepo, ApplyStepUpRepo, ApprovalRepo, LedgerRepo, RuntimeOpRepo, StepUpRepo,
};
use fort_store::types::TimestampMs;
use fort_store::{Maintenance, PageCounts, StoreError};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{Deps, WiringError};

const MINUTE: Duration = Duration::from_mins(1);
const HOUR: Duration = Duration::from_hours(1);
const DAY: Duration = Duration::from_hours(24);
const DAILY_START: Duration = Duration::from_mins(30);
/// Pages per `incremental_vacuum`, the gap between rounds, and the rounds of one run.
const VACUUM_PAGES: u32 = 4000;
const VACUUM_GAP: Duration = Duration::from_millis(50);
const VACUUM_ROUNDS: u32 = 100;
/// A vacuum runs until the free list is under this share of the file.
const VACUUM_TARGET: f64 = 0.02;
/// Rows per purge statement, and the most statements one job issues.
const OCSF_BATCH: u32 = 10_000;
/// `api_requests` rows per purge statement (design/15 §3.2).
const API_BATCH: u32 = 10_000;
const PURGE_BATCH: u32 = 1000;
const MAX_BATCHES: u32 = 1000;

/// One row of design/15 §3.2 (a full `VACUUM` is manual). `Vacuum { more: true }` continues
/// a run that stopped at its round cap; `Retention` checks `ledger.db`'s free list afterwards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Job {
    Optimize,
    Vacuum { more: bool },
    OcsfPrune,
    ApiRequests,
    Retention,
    RuntimeOps,
    Challenges,
    Approvals,
    Wal,
}

/// The ledger retention run (design/04 §3.8, M06e). M08i adapts `fort-ledger`'s entry point.
#[async_trait]
pub(crate) trait RetentionRun: Send + Sync {
    /// One pass over every stream at `now`.
    async fn run_once(&self, now: TimestampMs) -> Result<(), StoreError>;
}

/// What the task works on; built by `startup.rs` (M08i).
#[derive(Clone)]
pub(crate) struct MaintenanceDeps {
    pub(crate) state: Arc<dyn Maintenance>,
    pub(crate) ledger: Arc<dyn Maintenance>,
    pub(crate) ledger_repo: Arc<dyn LedgerRepo>,
    pub(crate) ops: Arc<dyn RuntimeOpRepo>,
    pub(crate) approvals: Arc<dyn ApprovalRepo>,
    pub(crate) api_requests: Arc<dyn ApiRequestRepo>,
    pub(crate) challenges: Arc<dyn StepUpRepo>,
    /// The apply step-up rows, purged by the same daily job and cutoff as `challenges`.
    pub(crate) apply_step_ups: Arc<dyn ApplyStepUpRepo>,
    pub(crate) retention: Arc<dyn RetentionRun>,
    pub(crate) clock: Arc<dyn Clock>,
    /// Cancelled at shutdown.
    pub(crate) cancel: CancellationToken,
}

/// Each job's next run and cadence. A next run only ever moves forward, so a wall clock that
/// steps back never runs a job twice.
pub(crate) struct Schedule {
    jobs: Vec<(Job, TimestampMs, Duration)>,
    continuation: Option<TimestampMs>,
}

fn secs(s: u32) -> Duration {
    Duration::from_secs(u64::from(s))
}

impl Schedule {
    pub(crate) fn new(cfg: &DaemonConfig, start: TimestampMs) -> Self {
        let (m, r) = (&cfg.store.maintenance, &cfg.ledger.retention);
        let optimize = secs(m.optimize_every_secs);
        let mut jobs = vec![
            (Job::Optimize, optimize, optimize),
            (
                Job::Vacuum { more: false },
                15 * MINUTE,
                secs(m.vacuum_every_secs),
            ),
            (Job::OcsfPrune, HOUR, HOUR),
            // The 24 h is the API-007 replay window, not a setting: always on.
            (Job::ApiRequests, HOUR, HOUR),
            // Daily jobs start 30 min in, so a daemon restarted more often still runs them.
            (Job::RuntimeOps, DAILY_START, DAY),
            (Job::Challenges, DAILY_START, DAY),
            (Job::Wal, DAILY_START, DAY),
        ];
        if r.max_age_days > 0 {
            jobs.push((Job::Retention, 10 * MINUTE, secs(r.run_every_secs)));
        }
        if cfg.store.retention.approvals_days > 0 {
            jobs.push((Job::Approvals, DAILY_START, DAY));
        }
        let jobs = jobs.into_iter();
        Self {
            jobs: jobs
                .map(|(j, first, every)| (j, start.saturating_add(first), every))
                .collect(),
            continuation: None,
        }
    }

    /// The jobs due at `now`, each moved on by its cadence.
    pub(crate) fn due(&mut self, now: TimestampMs) -> Vec<Job> {
        let mut out = vec![];
        for (job, next, every) in &mut self.jobs {
            if now >= *next {
                out.push(*job);
                *next = now.saturating_add(*every);
            }
        }
        if self.continuation.is_some_and(|at| now >= at) {
            self.continuation = None;
            out.retain(|j| !matches!(j, Job::Vacuum { .. }));
            out.push(Job::Vacuum { more: true });
        }
        out
    }

    /// A vacuum stopped at its round cap: it continues a minute after `now`.
    pub(crate) fn unfinished(&mut self, now: TimestampMs) {
        self.continuation = Some(now.saturating_add(MINUTE));
    }
}

/// Whether more than `ratio` of the pages are free.
fn over(p: PageCounts, ratio: f64) -> bool {
    let n = |v: u64| f64::from(u32::try_from(v).unwrap_or(u32::MAX));
    p.total > 0 && n(p.free) > ratio * n(p.total)
}

/// Vacuums `db` if more than `start` is free, until under 2 %; `true` if it stopped at the cap.
async fn vacuum(db: &dyn Maintenance, start: f64) -> Result<bool, StoreError> {
    if !over(db.page_counts().await?, start) {
        return Ok(false);
    }
    for _ in 0..VACUUM_ROUNDS {
        db.incremental_vacuum(VACUUM_PAGES).await?;
        if !over(db.page_counts().await?, VACUUM_TARGET) {
            return Ok(false);
        }
        tokio::time::sleep(VACUUM_GAP).await;
    }
    Ok(true)
}

/// A purge job, repeated while its batches come back full; never unfinished.
async fn purge(m: &MaintenanceDeps, cfg: &DaemonConfig, job: Job) -> Result<bool, StoreError> {
    let (now, r, b) = (m.clock.now(), &cfg.store.retention, PURGE_BATCH);
    let ago = |days: u32| now.saturating_sub(DAY * days);
    let ttl = now.saturating_sub(secs(cfg.ledger.dedupe_ttl_secs));
    for _ in 0..MAX_BATCHES {
        let (n, batch) = match job {
            Job::OcsfPrune => (
                m.ledger_repo.prune_ocsf_seen(ttl, OCSF_BATCH).await,
                OCSF_BATCH,
            ),
            Job::RuntimeOps => (
                m.ops.purge_final_before(ago(r.runtime_ops_days), b).await,
                b,
            ),
            Job::Challenges => {
                let cutoff = ago(r.challenges_days);
                let approvals = m.challenges.purge_finished_before(cutoff, b).await;
                let apply = m.apply_step_ups.purge_finished_before(cutoff, b).await;
                // A full batch of either runs the job again.
                (approvals.and_then(|a| apply.map(|x| a.max(x))), b)
            }
            _ => (
                m.approvals
                    .purge_terminal_before(ago(r.approvals_days), b)
                    .await,
                b,
            ),
        };
        if n? < u64::from(batch) {
            break;
        }
    }
    Ok(false)
}

/// The `api_requests` purge (design/15 §3.2): rows committed before `now − 24 h`, in batches of
/// [`API_BATCH`] while they come back full. The cutoff is the API-007 replay window
/// (`RequestBacklog::since` in `fort-api`): a record inside it still answers a retry, so the
/// cutoff is never shorter. Only a count is logged (SEC-002); a purge is never unfinished.
async fn purge_requests(m: &MaintenanceDeps) -> Result<bool, StoreError> {
    let cutoff = m.clock.now().saturating_sub(DAY);
    let mut total = 0u64;
    for _ in 0..MAX_BATCHES {
        let n = m.api_requests.purge_before(cutoff, API_BATCH).await?;
        total = total.saturating_add(n);
        if n < u64::from(API_BATCH) {
            break;
        }
    }
    if total > 0 {
        tracing::info!(
            job = "api_requests",
            purged = total,
            "maintenance purge done"
        );
    }
    Ok(false)
}

/// Runs one job; `Ok(true)` when a vacuum stopped at its round cap.
pub(crate) async fn run(
    m: &MaintenanceDeps,
    cfg: &DaemonConfig,
    job: Job,
) -> Result<bool, StoreError> {
    let ratio = cfg.store.maintenance.vacuum_freelist_ratio;
    match job {
        Job::Optimize => {
            m.state.optimize().await?;
            m.ledger.optimize().await.map(|()| false)
        }
        Job::Vacuum { more } => {
            let start = if more { VACUUM_TARGET } else { ratio };
            let state = vacuum(m.state.as_ref(), start).await?;
            Ok(vacuum(m.ledger.as_ref(), start).await? || state)
        }
        // `Schedule` never yields these two when they are off; a stray run deletes nothing.
        Job::Retention if cfg.ledger.retention.max_age_days == 0 => Ok(false),
        Job::Approvals if cfg.store.retention.approvals_days == 0 => Ok(false),
        Job::Retention => {
            m.retention.run_once(m.clock.now()).await?;
            vacuum(m.ledger.as_ref(), ratio).await
        }
        Job::OcsfPrune | Job::RuntimeOps | Job::Challenges | Job::Approvals => {
            purge(m, cfg, job).await
        }
        Job::ApiRequests => purge_requests(m).await,
        Job::Wal => {
            m.state.wal_truncate().await?;
            m.ledger.wal_truncate().await.map(|()| false)
        }
    }
}

/// Spawns the task, which looks for due jobs every minute until shutdown.
pub(crate) fn spawn(deps: &Deps, tasks: &TaskTracker) -> Result<(), WiringError> {
    let Some(m) = deps.maintenance.clone() else {
        return Err(WiringError::NotImplemented {
            component: "maintenance",
        });
    };
    let cfg = deps.config.clone();
    let schedule = Schedule::new(&cfg, m.clock.now());
    tasks.spawn(work(m, cfg, schedule));
    Ok(())
}

/// Looks for due jobs every minute until `m.cancel`. At shutdown no further job starts, and a
/// job in flight is dropped at its next await, so its open transaction rolls back.
async fn work(m: MaintenanceDeps, cfg: Arc<DaemonConfig>, mut schedule: Schedule) {
    let mut tick = tokio::time::interval(MINUTE);
    while m.cancel.run_until_cancelled(tick.tick()).await.is_some() {
        for job in schedule.due(m.clock.now()) {
            match m.cancel.run_until_cancelled(run(&m, &cfg, job)).await {
                None => return,
                Some(Ok(true)) => schedule.unfinished(m.clock.now()),
                Some(Ok(false)) => {}
                Some(Err(e)) => tracing::warn!(?job, error = ?e, "maintenance job failed"),
            }
        }
    }
}

#[cfg(test)]
#[path = "maintenance_tests.rs"]
mod tests;
