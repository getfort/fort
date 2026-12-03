//! `TestClock`: time that moves only when a test moves it (engineering-standards §7: no sleeping
//! in tests). Clones share one clock, so a test keeps a handle while the code under test holds
//! another.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use fort_core::Clock;
use fort_core::time::{MonotonicInstant, TimestampMs};

/// A manual [`Clock`]. Wall time can be set backwards (APR-018 regressions); monotonic time
/// only ever advances.
#[derive(Clone, Debug, Default)]
pub struct TestClock {
    inner: Arc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    wall_ms: AtomicI64,
    mono_ns: AtomicU64,
}

impl TestClock {
    /// A clock whose wall time is `now` and whose monotonic time is 0.
    pub fn new(now: TimestampMs) -> Self {
        let c = Self::default();
        c.inner.wall_ms.store(now.as_millis(), Ordering::SeqCst);
        c
    }

    /// Moves both clocks forward by `d` (saturating).
    pub fn advance(&self, d: Duration) {
        let ms = i64::try_from(d.as_millis()).unwrap_or(i64::MAX);
        let ns = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        // `fetch_update` with a closure that always returns `Some` cannot fail.
        let _ = self
            .inner
            .wall_ms
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |w| {
                Some(w.saturating_add(ms))
            });
        let _ = self
            .inner
            .mono_ns
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |m| {
                Some(m.saturating_add(ns))
            });
    }

    /// Sets the wall clock to `now`, forwards or backwards (an NTP step); monotonic time is
    /// unchanged.
    pub fn set_wall(&self, now: TimestampMs) {
        self.inner.wall_ms.store(now.as_millis(), Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> TimestampMs {
        TimestampMs::from_millis(self.inner.wall_ms.load(Ordering::SeqCst))
    }

    fn monotonic(&self) -> MonotonicInstant {
        MonotonicInstant(self.inner.mono_ns.load(Ordering::SeqCst))
    }
}

#[cfg(test)]
#[path = "clock_tests.rs"]
mod tests;
