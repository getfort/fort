//! `Heartbeat`: the "last progress" signal of a part of fortd that the watchdog watches
//! (OPS-012, design/06 §3.2 step 15). A part ticks it when it makes progress; the watchdog
//! reads [`Heartbeat::age`] and keeps the systemd keep-alives going only while every age is
//! small.
//!
//! Two kinds, so a stall cannot hide behind the other kind's healthy state:
//! - [`Heartbeat::ticking`] is for a part that ticks by itself (a loop with an idle timer). A beat
//!   that has never ticked reads as stale, so a part that never started stops the keep-alives.
//! - [`Heartbeat::on_demand`] is for a part driven by requests. Idle is its healthy state; once
//!   work is in flight, [`Heartbeat::age`] is the time since the work began (when the part was
//!   idle) or since a unit of work last finished, and starting more work does not refresh it.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::Duration;

use crate::clock::{Clock, SystemClock};
use crate::time::MonotonicInstant;

/// Marks a beat that has not ticked yet.
const NEVER: u64 = u64::MAX;

struct Inner {
    clock: Arc<dyn Clock>,
    /// Monotonic nanoseconds of the last tick, or [`NEVER`].
    last: AtomicU64,
    /// Units of work in flight (an on-demand beat only).
    busy: AtomicU32,
    on_demand: bool,
}

/// The last-progress signal of one part. Clones share one beat. There is deliberately no
/// `Default`: a beat has to say which kind it is.
#[derive(Clone)]
pub struct Heartbeat(Arc<Inner>);

impl std::fmt::Debug for Heartbeat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Heartbeat")
            .field("on_demand", &self.0.on_demand)
            .finish_non_exhaustive()
    }
}

impl Heartbeat {
    /// A part that ticks by itself, on the system clock. Stale until its first tick.
    pub fn ticking() -> Self {
        Self::with_clock(Arc::new(SystemClock), false)
    }

    /// A part driven by requests, on the system clock: fresh while idle.
    pub fn on_demand() -> Self {
        Self::with_clock(Arc::new(SystemClock), true)
    }

    /// A beat read from `clock` (tests drive it).
    pub fn with_clock(clock: Arc<dyn Clock>, on_demand: bool) -> Self {
        Self(Arc::new(Inner {
            clock,
            last: AtomicU64::new(NEVER),
            busy: AtomicU32::new(0),
            on_demand,
        }))
    }

    /// Records progress now.
    pub fn tick(&self) {
        self.0.last.store(self.now().0, Ordering::SeqCst);
    }

    /// Starts one unit of work; dropping the guard ends it. Only the step from idle to busy
    /// ticks at the start, so a stalled part does not look alive because more work arrived;
    /// a finished unit ticks, because finishing is the progress.
    pub fn work(&self) -> Work {
        if self.0.busy.fetch_add(1, Ordering::SeqCst) == 0 {
            self.tick();
        }
        Work(self.clone())
    }

    /// How long since the last progress. An on-demand beat with no work in flight is zero.
    /// A beat that never ticked is [`Duration::MAX`].
    pub fn age(&self) -> Duration {
        if self.0.on_demand && self.0.busy.load(Ordering::SeqCst) == 0 {
            return Duration::ZERO;
        }
        match self.0.last.load(Ordering::SeqCst) {
            NEVER => Duration::MAX,
            last => self.now().saturating_duration_since(MonotonicInstant(last)),
        }
    }

    fn now(&self) -> MonotonicInstant {
        self.0.clock.monotonic()
    }
}

/// One unit of work in flight; see [`Heartbeat::work`].
#[must_use = "dropping the guard ends the unit of work"]
pub struct Work(Heartbeat);

impl Drop for Work {
    fn drop(&mut self) {
        self.0.0.busy.fetch_sub(1, Ordering::SeqCst);
        self.0.tick();
    }
}

#[cfg(test)]
#[path = "heartbeat_tests.rs"]
mod tests;
