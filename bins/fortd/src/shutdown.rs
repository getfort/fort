//! Shutdown, design/06 §3.3's order (M08i2): ingress first, then control, enforcement, ingest
//! and background, then the outbox barrier, `daemon_stop` and the writer's close, then the
//! stores. Every wait has its own bound and all of them `daemon.shutdown_timeout`; a group past
//! its bound is logged and not waited for further, and `daemon_stop` says `drained = false`.

use std::time::{Duration, Instant};

use fort_api::Readiness;
use fort_core::ledger::payload::StopCause;
use fort_core::ledger::{DurableSink, StreamId};
use fort_store::maintenance::Maintenance;

use crate::startup::Running;
use crate::tasks::Group;
use crate::wiring::ledger;

/// The control group's bound (coordinator decision `M08i2-r9 1a`).
const CONTROL: Duration = Duration::from_secs(10);
/// No cap of its own: only the overall budget.
const ALL: Duration = Duration::MAX;
/// `daemon_stop`'s commit, at most.
const DURABLE: Duration = Duration::from_secs(10);

/// The whole shutdown budget, spent in order.
struct Budget {
    end: Instant,
}

impl Budget {
    fn left(&self, cap: Duration) -> Duration {
        cap.min(self.end.saturating_duration_since(Instant::now()))
    }
}

/// Stops the daemon; returns once the writer is closed and the stores are flushed, with the
/// end of the shutdown budget, which also bounds the runtime's own teardown.
pub(crate) async fn run(mut r: Running, cause: StopCause) -> Instant {
    let budget = Budget {
        end: Instant::now() + r.cfg.daemon.shutdown_timeout.get(),
    };
    // 1.
    r.notify.stopping();
    r.readiness
        .send_replace(Readiness::NotReady(crate::startup::SHUTTING_DOWN));
    let mut drained = ingress(&r, &budget).await;
    // 3. The reconciler stops at once; an in-flight runtime call is journaled (RTM-011).
    let ok = r.groups.control.stop(budget.left(CONTROL)).await;
    drained &= waited("control", &r.groups.control, ok);
    drained &= enforcement(&mut r, &budget).await;
    // 5. Ingest and background.
    for h in &r.refresh {
        h.abort();
    }
    let (a, b) = tokio::join!(
        r.groups.ingest.stop(budget.left(ALL)),
        r.groups.background.stop(budget.left(ALL))
    );
    drained &= waited("ingest", &r.groups.ingest, a);
    drained &= waited("background", &r.groups.background, b);
    // A stop whose row is still being retried may commit after `daemon_stop`: not drained.
    drained &= settled(r.stops.unpersisted());
    seal(&r, &budget, cause, drained).await;
    flush(&r, &budget).await;
    log_stopped(drained);
    budget.end
}

/// Step 2: new mutations refused and every watch stream ended first, then ingress cancelled,
/// all within `daemon.api_drain_timeout`.
async fn ingress(r: &Running, budget: &Budget) -> bool {
    let api = budget.left(r.cfg.daemon.api_drain_timeout.get());
    let approvals = async {
        match &r.approvals {
            Some(a) => tokio::time::timeout(api, a.drain()).await.is_ok(),
            None => true,
        }
    };
    let (running, pollers, ok) = tokio::join!(
        r.handle.drain_mutations(api),
        approvals,
        r.groups.ingress.stop(api)
    );
    remove_admin_socket(&r.cfg.api.admin_socket);
    if running > 0 {
        log_undrained(running);
    }
    waited("ingress", &r.groups.ingress, ok) && running == 0 && pollers
}

/// Step 4: the gate drains its in-flight calls, then the rest of enforcement.
async fn enforcement(r: &mut Running, budget: &Budget) -> bool {
    r.groups.enforcement.token.cancel();
    let gate = budget.left(r.cfg.gate.drain_timeout.get());
    let drained = tokio::time::timeout(gate, &mut r.gate_drained)
        .await
        .is_ok();
    let late = tokio::time::timeout(budget.left(ALL), r.gate.drain_late())
        .await
        .is_ok();
    // The overload and backpressure refusals counted since the last 10 s tick have no entries
    // of their own: flush them while the writer is still open (ENF-022).
    r.gate.flush_overload();
    let ok = r.groups.enforcement.stop(budget.left(ALL)).await;
    // The interceptor's servers have drained with the group: a denial they handled after the
    // timer's final flush is still pending, so flush once more while the writer is open.
    crate::wiring::interceptor::flush_after_drain(&r.interceptor_guard);
    waited("enforcement", &r.groups.enforcement, ok) && drained && late
}

/// Step 6: the outbox barrier, then `daemon_stop` and the writer's close.
async fn seal(r: &Running, budget: &Budget, cause: StopCause, mut drained: bool) {
    r.writer.wake_outbox();
    let sealed = match StreamId::new("system") {
        Ok(system) => r
            .writer
            .force_checkpoint(&system, budget.left(ALL))
            .await
            .is_ok(),
        Err(_) => false,
    };
    drained &= sealed;
    let body = ledger::daemon_stop(cause, r.started.elapsed(), drained);
    // Every wait here is bounded by what is left of the budget: a stalled store must not hold
    // fortd past `daemon.shutdown_timeout` (the writer's close retries storage for ever).
    let now = r.clock.now();
    let within = budget.left(DURABLE);
    let recorded = ledger::record_system_within(&r.writer, body, now, within).await;
    let closed = tokio::time::timeout(budget.left(ALL), r.writer.close())
        .await
        .is_ok();
    let _ = r.groups.ledger.stop(budget.left(ALL)).await;
    // SEC-007: the saver has ended with the ledger group; the heads of the writer's last
    // checkpoints are saved before step 7 closes the stores (never while flagged).
    r.heads.final_save(budget.left(ALL)).await;
    r.groups.root.cancel();
    log_sealed(sealed, recorded.is_ok(), closed);
}

/// Step 7: both stores truncated, optimised and closed, within what is left of the budget.
async fn flush(r: &Running, budget: &Budget) {
    for (name, db) in [("state", &r.stores.state), ("ledger", &r.stores.ledger)] {
        let tidy = async { db.wal_truncate().await.is_ok() && db.optimize().await.is_ok() };
        let tidied = tokio::time::timeout(budget.left(ALL), tidy).await;
        let closed = tokio::time::timeout(budget.left(ALL), db.close()).await;
        if !tidied.unwrap_or(false) || closed.is_err() {
            log_unflushed(name);
        }
    }
}

/// No stop is still being persisted (`Stops` retries on its own tasks, which no group tracks).
fn settled(unpersisted: usize) -> bool {
    if unpersisted > 0 {
        tracing::warn!(
            unpersisted,
            drained = false,
            "stops still being persisted at shutdown"
        );
    }
    unpersisted == 0
}

fn log_undrained(running: usize) {
    tracing::warn!(
        drained = false,
        running,
        "mutations still running at shutdown"
    );
}

fn log_sealed(sealed: bool, recorded: bool, closed: bool) {
    if !(sealed && recorded && closed) {
        tracing::error!(
            sealed,
            recorded,
            closed,
            "shutdown budget ran out: outbox barrier, daemon_stop or the writer's close incomplete"
        );
    }
}

fn log_unflushed(db: &'static str) {
    tracing::warn!(db, "store not flushed at shutdown");
}

fn log_stopped(drained: bool) {
    tracing::info!(drained, "fortd stopped");
}

/// `ok` or one warn line with the group's name and live task count.
fn waited(name: &'static str, group: &Group, ok: bool) -> bool {
    if !ok {
        tracing::warn!(
            group = name,
            live = group.tracker.len(),
            "tasks outlived their shutdown bound"
        );
    }
    ok
}

/// After ingress: the admin socket's pathname, so the next start binds it cleanly.
fn remove_admin_socket(path: &std::path::Path) {
    use std::os::unix::fs::FileTypeExt;
    if let Ok(m) = std::fs::symlink_metadata(path)
        && m.file_type().is_socket()
        && let Err(e) = std::fs::remove_file(path)
    {
        tracing::warn!(path = %path.display(), error = %e, "admin socket not removed");
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn stops_still_persisting_are_not_drained() {
        // Gate 3 round 11: a stop `Stops` is still persisting may commit after `daemon_stop`.
        assert!(super::settled(0));
        assert!(!super::settled(1), "an unpersisted stop counted as drained");
    }
}
