//! What fortd's watchdog reads about the reconciler (OPS-012, design/06 §3.2 step 15; coordinator
//! decision `M08i3-reconciler B2`).
//!
//! A lease can legitimately run for many minutes (an image pull, a deletion wait), so the
//! reconciler is judged on **the last step completed in a lease**, per worker: a long loop of
//! quick steps never trips it, and a lease wedged inside one step trips it after one allowance
//! that fortd computes from `fortd.toml`. With no lease open, the idle workers' ticks must be
//! fresh. Nothing here changes what the reconciler does; it only records progress.
//!
//! A step is one completed unit of the reconciler's own work: an awaited runtime or tool-host
//! call, one journalled op step, one planned removal. [`step`] marks it and is a no-op outside a
//! lease (the status task and the start-up cleanup run none), so nothing but a lease's own work
//! can refresh a lease.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fort_core::time::MonotonicInstant;
use fort_core::{Clock, Heartbeat};

/// An idle worker ticks this often, so a quiet pool reads as alive.
pub const IDLE_TICK: Duration = Duration::from_secs(5);

tokio::task_local! {
    /// The lease (or the start-up cleanup) this task is working for.
    static CURRENT: Arc<Open>;
}

/// One open lease: when its last step completed.
struct Open {
    clock: Arc<dyn Clock>,
    last_step: AtomicU64,
    /// The start-up cleanup's beat, ticked by each of its steps too.
    startup: Option<Heartbeat>,
}

impl Open {
    fn new(clock: &Arc<dyn Clock>, startup: Option<Heartbeat>) -> Arc<Self> {
        let open = Arc::new(Self {
            clock: Arc::clone(clock),
            last_step: AtomicU64::new(0),
            startup,
        });
        open.touch();
        open
    }

    fn touch(&self) {
        self.last_step
            .store(self.clock.monotonic().0, Ordering::SeqCst);
    }

    fn idle(&self) -> Duration {
        let last = MonotonicInstant(self.last_step.load(Ordering::SeqCst));
        self.clock.monotonic().saturating_duration_since(last)
    }
}

/// Marks one completed step of the current lease; does nothing outside one.
pub fn step() {
    let _ = CURRENT.try_with(|open| {
        open.touch();
        if let Some(beat) = &open.startup {
            beat.tick();
        }
    });
}

/// Awaits `fut`, then marks a step: one runtime or tool-host call returning is one step.
pub async fn within<F: Future>(fut: F) -> F::Output {
    let out = fut.await;
    step();
    out
}

/// Where the reconciler is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// fortd's start-up cleanup runs before the workers exist.
    Starting,
    /// The workers are up.
    Running,
}

struct Inner {
    clock: Arc<dyn Clock>,
    running: AtomicBool,
    /// Ticked at creation, by each step of the start-up cleanup and by each completed `adopt`
    /// page.
    startup: Heartbeat,
    /// Ticked only by the workers: after each lease, and while idle with no lease open.
    workers: Heartbeat,
    leases: Mutex<HashMap<u64, Arc<Open>>>,
    next: AtomicU64,
    waiting: AtomicBool,
}

/// The reconciler's progress, shared between the reconciler and fortd's watchdog. Created by
/// fortd before anything starts; cheap to clone.
#[derive(Clone)]
pub struct ReconcilerBeat(Arc<Inner>);

impl std::fmt::Debug for ReconcilerBeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReconcilerBeat").finish_non_exhaustive()
    }
}

impl ReconcilerBeat {
    /// A beat in the `Starting` phase, its start-up beat ticked now.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        let startup = Heartbeat::with_clock(Arc::clone(&clock), false);
        startup.tick();
        let workers = Heartbeat::with_clock(Arc::clone(&clock), false);
        Self(Arc::new(Inner {
            clock,
            running: AtomicBool::new(false),
            startup,
            workers,
            leases: Mutex::new(HashMap::new()),
            next: AtomicU64::new(0),
            waiting: AtomicBool::new(false),
        }))
    }

    /// The workers are up: the start-up phase is over.
    pub fn set_running(&self) {
        self.0.workers.tick();
        self.0.running.store(true, Ordering::SeqCst);
    }

    /// The runtime is down as the status task or the start-up cleanup sees it: the reconciler
    /// is waiting for it, not stalled. Never "a call is slow".
    pub fn set_waiting(&self, waiting: bool) {
        self.0.waiting.store(waiting, Ordering::SeqCst);
    }

    /// Whether the reconciler is waiting for the runtime.
    #[must_use]
    pub fn waiting_for_runtime(&self) -> bool {
        self.0.waiting.load(Ordering::SeqCst)
    }

    /// One completed page of the start-up `adopt` listing (`with_page_progress`).
    pub fn startup_tick(&self) {
        self.0.startup.tick();
    }

    /// Runs the start-up cleanup: each [`step`] it makes ticks the start-up beat, and nothing
    /// else does.
    pub async fn startup_scope<F: Future>(&self, fut: F) -> F::Output {
        let open = Open::new(&self.0.clock, Some(self.0.startup.clone()));
        CURRENT.scope(open, fut).await
    }

    /// Opens a lease for the worker that runs `fut`; the lease ends, and the workers' beat
    /// ticks, when it completes or is dropped.
    pub(crate) async fn lease<F: Future>(&self, fut: F) -> F::Output {
        let open = Open::new(&self.0.clock, None);
        let id = self.0.next.fetch_add(1, Ordering::SeqCst);
        self.leases().insert(id, Arc::clone(&open));
        let _guard = Closed { beat: self, id };
        CURRENT.scope(open, fut).await
    }

    /// An idle worker (no lease open) is alive.
    pub(crate) fn idle_tick(&self) {
        self.0.workers.tick();
    }

    /// The longest any open lease has gone without completing a step.
    #[must_use]
    pub fn oldest_idle(&self) -> Option<Duration> {
        self.leases().values().map(|o| o.idle()).max()
    }

    /// `Ok` while the reconciler is making progress, else the name of what stalled. With the
    /// runtime down it is waiting, not stalled. Starting, the start-up beat must be fresher
    /// than `allowance`. Running with no lease open, the idle workers must have ticked within
    /// `idle`; with a lease open, **any** lease without a step for `allowance` is a stall, so an
    /// idle worker cannot mask a wedged one.
    ///
    /// # Errors
    /// The stalled part's name, for the watchdog's log.
    pub fn check(&self, idle: Duration, allowance: Duration) -> Result<(), &'static str> {
        if self.waiting_for_runtime() {
            return Ok(());
        }
        if self.phase() == Phase::Starting {
            return fresher(self.0.startup.age(), allowance, "reconciler_startup");
        }
        match self.oldest_idle() {
            Some(age) => fresher(age, allowance, "reconciler_lease"),
            None => fresher(self.0.workers.age(), idle, "reconciler_workers"),
        }
    }

    fn phase(&self) -> Phase {
        if self.0.running.load(Ordering::SeqCst) {
            Phase::Running
        } else {
            Phase::Starting
        }
    }

    fn leases(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<Open>>> {
        self.0.leases.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn fresher(age: Duration, than: Duration, part: &'static str) -> Result<(), &'static str> {
    if age < than { Ok(()) } else { Err(part) }
}

/// Removes the lease when its pass ends, however it ends, and ticks the workers' beat.
struct Closed<'a> {
    beat: &'a ReconcilerBeat,
    id: u64,
}

impl Drop for Closed<'_> {
    fn drop(&mut self) {
        self.beat.leases().remove(&self.id);
        self.beat.0.workers.tick();
    }
}

#[cfg(test)]
#[path = "beat_tests.rs"]
mod tests;
