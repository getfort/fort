//! Post-commit events persist on arrival (design/07 §3.6, L-G3, ICP-003): the audit handler
//! hands each event to a bounded queue with no `.await` before it, and one worker translates
//! it and calls `guard.committed()` within the handler budget. The gateway may cancel the call
//! once the event is queued; nothing is lost by that. A full queue drops the event and counts
//! it: post-commit can never deny, and the reconciler does not rely on it.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::Heartbeat;
use fort_core::control_plane::{CommittedOp, ControlPlaneGuard, RuntimePrincipal};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use super::Stats;
use super::listener::CUTOFF;
use super::translate;
use crate::beats::IDLE_TICK;

/// Events the queue holds (plan decision 6).
pub(crate) const CAPACITY: usize = 1024;

/// One committed write as the gateway reported it.
pub(crate) struct Event {
    pub(crate) method: String,
    pub(crate) principal: HashMap<String, String>,
    pub(crate) committed: Option<prost_types::Struct>,
}

/// The handler's end of the queue.
pub(crate) struct Queue {
    tx: mpsc::Sender<Event>,
    stats: Arc<Stats>,
}

/// A queue and the worker's receiver.
pub(crate) fn channel(stats: Arc<Stats>) -> (Queue, mpsc::Receiver<Event>) {
    let (tx, rx) = mpsc::channel(CAPACITY);
    (Queue { tx, stats }, rx)
}

impl Queue {
    /// Queues `ev` without waiting; a full (or closed) queue drops it, counted and logged by
    /// method only.
    pub(crate) fn offer(&self, ev: Event) {
        match self.tx.try_send(ev) {
            Ok(()) => {
                self.stats.audit_queued.fetch_add(1, Ordering::Relaxed);
            }
            Err(mpsc::error::TrySendError::Full(ev) | mpsc::error::TrySendError::Closed(ev)) => {
                self.stats.audit_dropped.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(rpc = %ev.method, "post-commit event dropped: queue full");
            }
        }
    }
}

/// Starts the worker on `tracker` and returns its beat, for the watchdog (OPS-012).
pub(crate) fn start(
    rx: mpsc::Receiver<Event>,
    guard: Arc<dyn ControlPlaneGuard>,
    budget: Duration,
    stats: Arc<Stats>,
    shutdown: CancellationToken,
    tracker: &tokio_util::task::TaskTracker,
) -> Heartbeat {
    let beat = Heartbeat::ticking();
    tracker.spawn(worker(rx, guard, budget, stats, (shutdown, beat.clone())));
    beat
}

/// Records each queued event; stops taking events [`CUTOFF`] after `shutdown` and counts what
/// is left as dropped. `beat` ticks at the top of every turn and every [`IDLE_TICK`] while idle
/// (OPS-012): a `record` that never returns (a `committed()` that blocks its thread, whose
/// aborted task cannot end) never gets back to the loop, so the beat goes stale while the
/// socket handlers, which only queue, keep running.
pub(crate) async fn worker(
    mut rx: mpsc::Receiver<Event>,
    guard: Arc<dyn ControlPlaneGuard>,
    budget: Duration,
    stats: Arc<Stats>,
    (shutdown, beat): (CancellationToken, Heartbeat),
) {
    let cutoff = async {
        shutdown.cancelled().await;
        tokio::time::sleep(CUTOFF).await;
    };
    tokio::pin!(cutoff);
    let mut idle = tokio::time::interval(IDLE_TICK);
    loop {
        beat.tick();
        let ev = tokio::select! {
            biased;
            () = &mut cutoff => break,
            ev = rx.recv() => ev,
            _ = idle.tick() => continue,
        };
        let Some(ev) = ev else { return };
        record(ev, &guard, budget, &stats).await;
    }
    rx.close();
    while rx.try_recv().is_ok() {
        stats.audit_dropped.fetch_add(1, Ordering::Relaxed);
    }
}

/// One event: translated, then `committed()` in its own task, so a panic is caught and a hang
/// is aborted at the budget. The worker waits for an aborted task to end, so at most one guard
/// task is ever alive.
async fn record(ev: Event, guard: &Arc<dyn ControlPlaneGuard>, budget: Duration, stats: &Stats) {
    let op = match translate::committed(&ev.method, ev.committed.as_ref()) {
        Ok(op) => op,
        Err(bad) => {
            stats.audit_malformed.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(rpc = %ev.method, detail = bad.0, "post-commit response unreadable");
            return;
        }
    };
    let caller = translate::principal(&ev.principal);
    run(&ev.method, op, caller, Arc::clone(guard), budget, stats).await;
}

async fn run(
    method: &str,
    op: CommittedOp,
    caller: RuntimePrincipal,
    guard: Arc<dyn ControlPlaneGuard>,
    budget: Duration,
    stats: &Stats,
) {
    let mut task = tokio::spawn(async move { guard.committed(op, caller).await });
    let (counter, what) = match tokio::time::timeout(budget, &mut task).await {
        Ok(Err(e)) if e.is_panic() => (&stats.guard_panics, "panicked"),
        Ok(_) => return,
        Err(_) => {
            task.abort();
            let _ = task.await;
            (&stats.audit_timeouts, "timed out")
        }
    };
    counter.fetch_add(1, Ordering::Relaxed);
    tracing::warn!(rpc = method, what, "post-commit guard call failed");
}

#[cfg(test)]
#[path = "audit_beat_tests.rs"]
mod beat_tests;
