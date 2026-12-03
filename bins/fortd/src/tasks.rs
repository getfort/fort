//! fortd's task groups and timers (design/06 §3.1): one `TaskTracker` and child token per
//! group, so shutdown stops them in §3.3's order; the periodic flushes and the approval
//! sweeper; and the signals that end the process or reload the gate's JWT keys.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use fort_api::ApiDeps;
use fort_config::DaemonConfig;
use fort_core::ledger_payload::StopCause;
use fort_core::{Clock, Heartbeat};
use fort_openshell::interceptor::InterceptorHandles;
use fort_openshell::middleware::KeyReload;
use fort_warden_approvals::book::ApprovalBook;
use fort_warden_gate::Gate;
use tokio::signal::unix::{SignalKind, signal};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::keys::{self, Owners};
use crate::watchdog::IDLE_TICK;

/// How often the gate's overload refusals are flushed to the ledger (design/02 §6.2).
const OVERLOAD_FLUSH: Duration = Duration::from_secs(10);

/// One group's tasks and the token that stops them.
#[derive(Debug)]
pub(crate) struct Group {
    pub(crate) tracker: TaskTracker,
    pub(crate) token: CancellationToken,
}

impl Group {
    fn child(root: &CancellationToken) -> Self {
        Self {
            tracker: TaskTracker::new(),
            token: root.child_token(),
        }
    }

    /// Cancels the group and waits up to `within` for its tasks; `false` if some outlived it.
    pub(crate) async fn stop(&self, within: Duration) -> bool {
        self.token.cancel();
        self.tracker.close();
        tokio::time::timeout(within, self.tracker.wait())
            .await
            .is_ok()
    }
}

/// The §3.1 groups, each a child of one root token.
#[derive(Debug)]
pub(crate) struct Groups {
    pub(crate) root: CancellationToken,
    /// The API, admin and metrics servers, and the console.
    pub(crate) ingress: Group,
    /// The gate, its middleware shell and the interceptor.
    pub(crate) enforcement: Group,
    /// OTLP and the relay.
    pub(crate) ingest: Group,
    /// The reconciler and the start-up runtime task.
    pub(crate) control: Group,
    /// Slack, providers, maintenance, the timers.
    pub(crate) background: Group,
    /// The ledger writer.
    pub(crate) ledger: Group,
}

impl Groups {
    pub(crate) fn new() -> Self {
        let root = CancellationToken::new();
        Self {
            ingress: Group::child(&root),
            enforcement: Group::child(&root),
            ingest: Group::child(&root),
            control: Group::child(&root),
            background: Group::child(&root),
            ledger: Group::child(&root),
            root,
        }
    }
}

/// What the timers act on.
pub(crate) struct TimerDeps<'a> {
    pub(crate) gate: Arc<Gate>,
    pub(crate) book: Arc<ApprovalBook>,
    pub(crate) api: &'a ApiDeps,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) sweep_interval: Duration,
    /// Apply step-up challenges, expired on the same tick (AUTH-019).
    pub(crate) apply_step_ups: Arc<dyn fort_store::repos::ApplyStepUpRepo>,
}

/// Starts the overload flush, the denial flush and the approval sweeper on the background
/// group. The first sweep already ran before serving (start-up's bundle step). Returns the
/// sweeper's beat, for the watchdog (OPS-012).
pub(crate) fn timers(groups: &Groups, d: TimerDeps<'_>) -> Heartbeat {
    let bg = &groups.background;
    let token = bg.token.clone();
    let gate = d.gate;
    bg.tracker
        .spawn(every(OVERLOAD_FLUSH, token.clone(), move || {
            gate.flush_overload();
            async {}
        }));
    let denials = fort_api::server::spawn_denial_flush(d.api, token.clone());
    bg.tracker.spawn(async move {
        let _ = denials.await;
    });
    let beat = Heartbeat::ticking();
    beat.tick();
    let (book, clock, apply) = (d.book, d.clock, d.apply_step_ups);
    let sweep = move || {
        let (book, apply, now) = (Arc::clone(&book), Arc::clone(&apply), clock.now());
        async move {
            if let Err(error) = book.sweep(now).await {
                tracing::warn!(%error, "approval sweep failed");
            }
            crate::wiring::approvals::sweep_apply_step_ups(&*apply, now).await;
        }
    };
    bg.tracker
        .spawn(sweeper(d.sweep_interval, beat.clone(), token, sweep));
    beat
}

/// The approval sweeper: `sweep` every `every`, and a tick of `beat` after each sweep and each
/// [`IDLE_TICK`] between them. A sweep that never returns never gets back to the loop, so its
/// beat goes stale (OPS-012).
async fn sweeper<F>(
    every: Duration,
    beat: Heartbeat,
    stop: CancellationToken,
    sweep: impl Fn() -> F,
) where
    F: Future<Output = ()>,
{
    let mut sweeps = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    sweeps.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut idle = tokio::time::interval(IDLE_TICK);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = sweeps.tick() => {
                sweep().await;
                beat.tick();
            }
            _ = idle.tick() => beat.tick(),
        }
    }
}

/// Runs `tick` every `period` (the first after one period) until `stop`.
async fn every<F, Fut>(period: Duration, stop: CancellationToken, mut tick: F)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    let mut interval = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = interval.tick() => tick().await,
        }
    }
}

/// SIGHUP's reload of both gateway JWT verifiers, the gate's and the interceptor's (design/06
/// §3.1). Each loads its own files, and one that fails keeps its last good key; the error names
/// which, never the key.
pub(crate) fn reload_keys(
    gate: &KeyReload,
    interceptor: &InterceptorHandles,
) -> Result<(), String> {
    let g = gate.reload().map_err(|e| format!("gate: {e}"));
    let i = interceptor
        .reload_keys()
        .map_err(|e| format!("interceptor: {e}"));
    match (g, i) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(a), Err(b)) => Err(format!("{a}; {b}")),
        (Err(e), Ok(())) | (Ok(()), Err(e)) => Err(e),
    }
}

/// Waits for SIGTERM or SIGINT. SIGHUP reloads both gateway JWT verifiers, after the same
/// SEC-005 check as at start-up; a refused or unparsable replacement keeps the keys in force.
pub(crate) async fn signals(
    reload: KeyReload,
    interceptor: &InterceptorHandles,
    cfg: Arc<DaemonConfig>,
    owners: Owners,
) -> io::Result<StopCause> {
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    let mut hup = signal(SignalKind::hangup())?;
    loop {
        tokio::select! {
            _ = term.recv() => return Ok(StopCause::Sigterm),
            _ = int.recv() => return Ok(StopCause::Sigint),
            _ = hup.recv() => {
                on_hangup(&cfg, owners, || reload_keys(&reload, interceptor));
            }
        }
    }
}

/// SIGHUP: check, then reload; `true` when the new keys are in force.
pub(crate) fn on_hangup(
    cfg: &DaemonConfig,
    owners: Owners,
    reload: impl FnOnce() -> Result<(), String>,
) -> bool {
    if let Err(refused) = keys::check_jwt(cfg, owners) {
        log_refused(&refused);
        return false;
    }
    match reload() {
        Ok(()) => {
            log_reloaded();
            true
        }
        Err(reason) => {
            log_unreadable(&reason);
            false
        }
    }
}

fn log_refused(refused: &keys::KeyFailure) {
    tracing::warn!(
        key = refused.key,
        path = %refused.path.display(),
        reason = %refused.fault,
        "SIGHUP: JWT key replacement refused; the keys in force stay"
    );
}

fn log_reloaded() {
    tracing::info!("SIGHUP: JWT keys reloaded");
}

fn log_unreadable(reason: &str) {
    tracing::warn!(
        reason,
        "SIGHUP: JWT keys unreadable; the keys in force stay"
    );
}

#[cfg(test)]
#[path = "tasks_tests.rs"]
mod tests;
