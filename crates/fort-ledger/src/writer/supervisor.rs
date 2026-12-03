//! The writer's single supervised restart (FU-SPA-504; design/04 §4). The queues live outside
//! the task, behind a mutex that the running task holds for its whole life; the supervisor runs
//! the task as a child, and if the child panics, rebuilds a task from the store (never from
//! memory) over the same queues, once per process. Every other end is final: a second panic, a
//! failed rebuild, a panic after a close was requested, the end of every handle, a cancel.
//!
//! A final end leaves the phase `Down`, signals `done`, stops the heartbeat (the watchdog
//! restarts the daemon, OPS-012) and drops the queues, so every sender is closed and every
//! caller fails closed (LED-005). A panic inside the rebuild unwinds the supervisor itself,
//! which ends the same way: the queues and `done` are dropped with it.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use fort_config::ledger::LedgerConfig;
use fort_core::ledger::LedgerError;
use fort_core::{Clock, Heartbeat};
use fort_store::repos::{LedgerOutboxRepo, LedgerRepo};
use tokio::sync::{Mutex, Notify, mpsc, watch};
use tokio::task::JoinError;

use super::Shared;
use super::disk::Disk;
use super::health::Health;
use super::queue::{Cmd, Queued};
use super::task::Task;
use crate::keys::LedgerKey;

/// Whether the writer takes new calls.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Phase {
    /// Taking calls.
    Running,
    /// The task ended unexpectedly and is being rebuilt: every call is refused.
    Restarting,
    /// Final: nothing runs any more.
    Down,
}

/// [`Phase`] as an atomic, so the handle reads it without a lock.
#[derive(Debug)]
pub(super) struct PhaseCell(AtomicU8);

impl PhaseCell {
    pub(super) fn new(p: Phase) -> Self {
        Self(AtomicU8::new(p as u8))
    }

    pub(super) fn get(&self) -> Phase {
        match self.0.load(Ordering::SeqCst) {
            0 => Phase::Running,
            1 => Phase::Restarting,
            _ => Phase::Down,
        }
    }

    pub(super) fn set(&self, p: Phase) {
        self.0.store(p as u8, Ordering::SeqCst);
    }
}

/// The task's ends of the queues. They outlive a task: a command the dead task had not started
/// is still here for the next one, in its order.
pub(super) struct Queues {
    pub(super) rx_dec: mpsc::Receiver<Cmd>,
    pub(super) rx_ing: mpsc::Receiver<Queued>,
    pub(super) close_rx: watch::Receiver<bool>,
    /// Commands taken off the queue while a batch was filling, run next in order.
    pub(super) deferred: VecDeque<Cmd>,
}

/// Everything a rebuilt task needs besides the queues. Holds no sender, so it never keeps the
/// writer alive when every handle is dropped.
pub(super) struct Deps {
    pub(super) ledger: Arc<dyn LedgerRepo>,
    pub(super) outbox_repo: Arc<dyn LedgerOutboxRepo>,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) cfg: LedgerConfig,
    pub(super) key: Arc<LedgerKey>,
    pub(super) outbox_every: Duration,
    pub(super) disk: Arc<Disk>,
    pub(super) wake: Arc<Notify>,
    pub(super) checkpoints: Arc<watch::Sender<u64>>,
    pub(super) beat: Heartbeat,
    pub(super) health: Arc<Health>,
}

/// A close was asked for, or every sender is gone (the same thing as a close): not a restart.
fn close_requested(q: &Queues) -> bool {
    *q.close_rx.borrow() || q.close_rx.has_changed().is_err()
}

/// Says why the writer is down for good. Only the kind of end is logged, never the panic's
/// payload, which can hold record text.
fn log_final(e: &JoinError, restarted: bool) {
    let why = match (e.is_panic(), restarted) {
        (false, _) => "its task was cancelled",
        (true, true) => "it failed again after its one restart",
        (true, false) => "it panicked with a close requested or no handle left",
    };
    tracing::error!(why, "ledger writer is down for good");
}

fn log_restart() {
    tracing::error!(
        "ledger writer task panicked; restarting it once from the store, calls refused meanwhile"
    );
}

fn log_rebuild_failed(error: &LedgerError) {
    tracing::error!(%error, "ledger writer restart could not rebuild from the store; down for good");
}

/// The handle's state when the writer may be restarted after `e`: only after a panic, once, with
/// a handle open and no close requested. A lock that cannot be taken counts as final (the
/// child's guard is gone once it has ended).
fn restartable(
    e: &JoinError,
    restarted: bool,
    shared: &Weak<Shared>,
    queues: &Mutex<Queues>,
) -> Option<Arc<Shared>> {
    let open = shared.upgrade()?;
    let ok = e.is_panic()
        && !restarted
        && !open.closed.load(Ordering::SeqCst)
        && queues.try_lock().is_ok_and(|q| !close_requested(&q));
    ok.then_some(open)
}

/// Runs the writer: the first task, and at most one rebuilt task after a panic. Holds a `Weak`
/// to the handle's state on purpose: an `Arc` would keep the senders alive, and dropping every
/// handle would then never end the writer.
pub(super) async fn supervise(
    shared: Weak<Shared>,
    deps: Deps,
    queues: Arc<Mutex<Queues>>,
    first: Task,
    done: watch::Sender<bool>,
) {
    let mut next = Some(first);
    let mut restarted = false;
    while let Some(task) = next.take() {
        // `run` returns only through its close path: close() was called, or every handle is gone.
        let Err(e) = tokio::spawn(task.run()).await else {
            break;
        };
        let Some(open) = restartable(&e, restarted, &shared, &queues) else {
            log_final(&e, restarted);
            break;
        };
        log_restart();
        restarted = true;
        open.phase.set(Phase::Restarting);
        drop(open); // the rebuild holds no strong handle
        // From the store, never from memory. A panic in here unwinds this task: the queues and
        // `done` drop, every caller is refused, and the phase is left `Restarting`, which the
        // handle treats as refusing and as `Down` once `done` is gone.
        match Task::load(&deps, &queues).await {
            Ok(t) => {
                if let Some(s) = shared.upgrade() {
                    s.phase.set(Phase::Running);
                }
                next = Some(t);
            }
            Err(error) => {
                log_rebuild_failed(&error); // final
                break;
            }
        }
    }
    if let Some(s) = shared.upgrade() {
        s.phase.set(Phase::Down);
        s.closed.store(true, Ordering::SeqCst);
    }
    // `close` returns, even after a panic during the close flush. The queues drop with this
    // task, closing every sender.
    let _ = done.send(true);
}
