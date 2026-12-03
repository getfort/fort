//! When to extend systemd's start timeout while the pre-migration backup is copied and checked
//! and the migrations run (OPS-004, design/11 §3.7.1, §3.10). The rule: extend only while
//! progress continues, so a hung step stops the extensions and systemd ends the start.
//!
//! What "stops" means depends on the last thing reported (M08i3 plan):
//! - after a **check** or **analyze** report (every 10,000 entries, or the end): 120 s of silence;
//! - after a **space**, **copy** or **migration** report, or when the backup check returns, the
//!   next work is silent (`quick_check` on the copy, the next migration, which report nothing):
//!   a budget of `max(10 min, database size / 5 MiB/s)`, the size taken from the copy.
//!
//! The tracker is pure (it reads an injected [`Clock`]); [`spawn`] is the task that sends
//! `EXTEND_TIMEOUT_USEC` every [`EVERY`] while [`Tracker::due`] holds.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fort_core::Clock;
use fort_core::time::MonotonicInstant;
use fort_store::sqlite::Progress;
use tokio::task::JoinHandle;

use crate::notify::Notifier;

/// Silence allowed after a report whose successor is expected soon.
pub(crate) const STALL: Duration = Duration::from_mins(2);
/// How often the extension is sent while it is due.
pub(crate) const EVERY: Duration = Duration::from_mins(1);
/// Each extension asks systemd for this much more time (design/11 §3.7.1).
pub(crate) const EXTEND_BY: Duration = Duration::from_mins(2);
/// The silent-stage budget never falls below this.
const BUDGET_FLOOR: Duration = Duration::from_mins(10);
/// The slowest sustained rate a silent stage is assumed to run at: bytes of database per second.
/// M08i1 measured about 28 min for a 30 GB ledger (6 MiB/s end to end); a stage past this rate
/// is wedged. Together with the floor this gives about 100 min at 30 GB.
const BUDGET_BYTES_PER_SEC: u64 = 5 * 1024 * 1024;

struct State {
    started: bool,
    last: MonotonicInstant,
    window: Duration,
    copy_bytes: u64,
}

/// Progress of the start-up's backup, check and migrations, as `due` needs it.
pub(crate) struct Tracker {
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

impl Tracker {
    pub(crate) fn new(clock: Arc<dyn Clock>) -> Self {
        let last = clock.monotonic();
        Self {
            clock,
            state: Mutex::new(State {
                started: false,
                last,
                window: Duration::ZERO,
                copy_bytes: 0,
            }),
        }
    }

    /// `migrate`'s progress callback.
    pub(crate) fn report(&self, p: Progress) {
        let mut s = self.lock();
        s.started = true;
        s.last = self.clock.monotonic();
        s.window = match p {
            Progress::Copy { bytes } => {
                s.copy_bytes = bytes;
                budget(bytes)
            }
            Progress::Check { .. } | Progress::Analyze => STALL,
            // Space, a finished migration, and anything `Progress` adds later: the next work
            // reports nothing until it is done, so it gets the size-scaled budget.
            _ => budget(s.copy_bytes),
        };
    }

    /// The backup check returned: the first migration starts now and reports only when it is
    /// done, so its budget starts here.
    pub(crate) fn checked(&self) {
        let mut s = self.lock();
        s.started = true;
        s.last = self.clock.monotonic();
        s.window = budget(s.copy_bytes);
    }

    /// Whether the start timeout should be extended now: progress was reported and the silence
    /// since is still inside the window of the last report.
    pub(crate) fn due(&self) -> bool {
        let s = self.lock();
        s.started && self.clock.monotonic().saturating_duration_since(s.last) < s.window
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The running extension task; dropping it stops the extensions (start-up is over).
pub(crate) struct Extender(JoinHandle<()>);

impl Drop for Extender {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Every `every`, extends systemd's start timeout by `by` while `tracker` says progress
/// continues. It logs once when the progress stops and keeps running, so progress that resumes
/// is extended again; it sends nothing before the first report.
pub(crate) fn spawn(
    tracker: Arc<Tracker>,
    notifier: Notifier,
    every: Duration,
    by: Duration,
) -> Extender {
    Extender(tokio::spawn(async move {
        let mut tick = tokio::time::interval(every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut extending = false;
        loop {
            tick.tick().await;
            if tracker.due() {
                notifier.extend_timeout(by);
                extending = true;
            } else if extending {
                tracing::warn!(
                    "start-up made no progress; the systemd start timeout is no longer extended"
                );
                extending = false;
            }
        }
    }))
}

/// The silent-stage budget for a database of `bytes`.
fn budget(bytes: u64) -> Duration {
    Duration::from_secs(bytes / BUDGET_BYTES_PER_SEC).max(BUDGET_FLOOR)
}

#[cfg(test)]
#[path = "extend_tests.rs"]
mod tests;
