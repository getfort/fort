//! The start-up probe cleanup (design/06 §3.5.1; R89, R97, R101, STP-006): runs of earlier
//! processes are taken down with the executor's own steps, through [`super::remove`], before the
//! reconciler starts, the rows last. A failing attempt is logged and recorded on the `system`
//! stream (`probe_cleanup_failed`) and retried in the background; start-up never waits on the
//! retry and never fails because of it.

use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::StreamRef;
use fort_core::ledger::payload::{EntryBody, ProbeCleanupFailed, ProbeId};
use fort_store::repos::ProbeRepo;
use fort_store::types::ProbeIds;
use tokio_util::task::TaskTracker;

use super::{ProbeMutex, remove};
use crate::backoff::Backoff;
use crate::exec::{Bound, ledger_events};
use crate::{ReconcileError, ReconcilerDeps};

/// The wait for the runtime to answer `info()` before the first attempt (R97): 1 s to 30 s.
const WAIT: Backoff = Backoff {
    initial: Duration::from_secs(1),
    max: Duration::from_secs(30),
    jitter: 0.0,
};

/// The background retry after a failed attempt (R97): 30 s to 5 min.
const RETRY: Backoff = Backoff {
    initial: Duration::from_secs(30),
    max: Duration::from_mins(5),
    jitter: 0.0,
};

/// One attempt over `runs`: every run `probes` still lists is removed with the same steps as
/// `Handle::remove_probe`, its enforcer registration made first so a stop covers it, and its
/// rows are removed last. Every run is tried; the first failure is returned once all have been.
/// The number of runs cleaned.
pub(super) async fn attempt(
    deps: &ReconcilerDeps,
    bound: &Bound,
    probes: &dyn ProbeRepo,
    runs: &[ProbeIds],
) -> Result<u32, ReconcileError> {
    let listed = probes.leftovers().await?;
    let (mut cleaned, mut failed) = (0_u32, None);
    for run in runs
        .iter()
        .filter(|r| listed.iter().any(|l| l.probe_id == r.probe_id))
    {
        match one(deps, bound, probes, run).await {
            Ok(()) => cleaned += 1,
            Err(e) => {
                tracing::warn!(run = %run.probe_id, error = %e, "a probe run was not cleaned");
                failed.get_or_insert(e);
            }
        }
    }
    failed.map_or(Ok(cleaned), Err)
}

/// One run: registered with the enforcer, removed, then its rows.
async fn one(
    deps: &ReconcilerDeps,
    bound: &Bound,
    probes: &dyn ProbeRepo,
    run: &ProbeIds,
) -> Result<(), ReconcileError> {
    let enforcer = super::enforcer_of(deps)?;
    for agent in run.agents.values() {
        enforcer.register_probe(agent.id, run);
    }
    remove::run(deps, bound, run).await?;
    probes.remove_rows(run, deps.clock.now()).await?;
    Ok(())
}

/// Waits `wait`; `false` when shutdown comes first.
async fn pause(deps: &ReconcilerDeps, wait: Duration) -> bool {
    tokio::select! {
        () = deps.cancel.cancelled() => false,
        () = tokio::time::sleep(wait) => true,
    }
}

/// How often the wait for the runtime says so (design/06 step 14: at most once per 60 s).
const WAIT_LOG: Duration = Duration::from_mins(1);

/// Waits until the runtime answers `info()`; `false` when shutdown comes first. Each failure
/// is logged at warn, at most once per [`WAIT_LOG`]: the reconciler's start is held until it
/// answers, so the operator must be able to see why.
async fn runtime_up(deps: &ReconcilerDeps) -> bool {
    let mut failures = 0_u32;
    let mut said: Option<tokio::time::Instant> = None;
    loop {
        let Err(e) = crate::beat::within(deps.runtime.info()).await else {
            return true;
        };
        failures = failures.saturating_add(1);
        if said.is_none_or(|at| at.elapsed() >= WAIT_LOG) {
            tracing::warn!(failures, error = %e, "the start-up probe cleanup is waiting for the runtime");
            said = Some(tokio::time::Instant::now());
        }
        if !pause(deps, WAIT.delay(failures, 0.5)).await {
            return false;
        }
    }
}

/// The `snake_case` variant of a [`ReconcileError`].
const fn error_kind(e: &ReconcileError) -> &'static str {
    match e {
        ReconcileError::Runtime(_) => "runtime",
        ReconcileError::Store(_) => "store",
        ReconcileError::ToolHost(_) => "tool_host",
        ReconcileError::Ledger(_) => "ledger",
        ReconcileError::Deadline => "deadline",
        ReconcileError::NotImplemented { .. } => "not_implemented",
    }
}

/// `probe_cleanup_failed` for `attempt`; a ledger that cannot take it is logged, never fatal.
async fn record_failure(
    deps: &ReconcilerDeps,
    runs: &[ProbeIds],
    error: &ReconcileError,
    attempt: u32,
) {
    let probe_ids = runs
        .iter()
        .map(|r| ProbeId::from_ulid(r.probe_id.ulid()))
        .collect();
    let body = EntryBody::ProbeCleanupFailed(ProbeCleanupFailed {
        probe_ids,
        error_kind: error_kind(error).to_owned(),
        attempt,
    });
    if let Err(e) = ledger_events::observed(deps, StreamRef::System, body).await {
        tracing::warn!(error = %e, "probe_cleanup_failed could not be recorded");
    }
}

/// One attempt holding the probe mutex (R101).
async fn locked(
    deps: &ReconcilerDeps,
    bound: &Bound,
    probes: &dyn ProbeRepo,
    runs: &[ProbeIds],
    lock: &ProbeMutex,
) -> Result<u32, ReconcileError> {
    let _held = lock.lock().await;
    attempt(deps, bound, probes, runs).await
}

/// A failed attempt: logged, recorded on the `system` stream, and counted as `attempt`.
async fn failed(deps: &ReconcilerDeps, runs: &[ProbeIds], error: &ReconcileError, attempt: u32) {
    tracing::warn!(attempt, runs = runs.len(), error = %error, "probe cleanup failed");
    record_failure(deps, runs, error, attempt).await;
}

/// The start-up failure policy (R97).
pub(super) async fn startup(
    deps: &ReconcilerDeps,
    probes: Arc<dyn ProbeRepo>,
    runs: Vec<ProbeIds>,
    lock: ProbeMutex,
    tasks: &TaskTracker,
) -> u32 {
    if runs.is_empty() || !runtime_up(deps).await {
        return 0;
    }
    match locked(deps, &Bound::default(), probes.as_ref(), &runs, &lock).await {
        Ok(cleaned) => {
            tracing::info!(runs = cleaned, "probe cleanup finished");
            cleaned
        }
        Err(e) => {
            failed(deps, &runs, &e, 1).await;
            tasks.spawn(retry(deps.clone(), probes, runs, lock));
            0
        }
    }
}

/// Tries again after each failure, with the delay growing from 30 s to 5 min, until an attempt
/// cleans every run or shutdown comes.
async fn retry(
    deps: ReconcilerDeps,
    probes: Arc<dyn ProbeRepo>,
    runs: Vec<ProbeIds>,
    lock: ProbeMutex,
) {
    let bound = Bound::default();
    let mut failures = 1_u32;
    while pause(&deps, RETRY.delay(failures, 0.5)).await {
        match locked(&deps, &bound, probes.as_ref(), &runs, &lock).await {
            Ok(cleaned) => {
                tracing::info!(runs = cleaned, "probe cleanup finished after a retry");
                return;
            }
            Err(e) => {
                failures = failures.saturating_add(1);
                failed(&deps, &runs, &e, failures).await;
            }
        }
    }
}
