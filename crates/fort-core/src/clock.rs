//! The injected `Clock` trait and the production `SystemClock`.
//!
//! Code that needs the time takes a `Clock` instead of reading the system clock, so tests drive
//! time explicitly (engineering-standards §7). The test clock lives in `fort-testkit` (M01g).

use std::sync::OnceLock;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use crate::time::{MonotonicInstant, TimestampMs};

/// A source of wall-clock and monotonic time.
pub trait Clock: Send + Sync {
    /// Wall-clock time, ms UTC. May go backwards (NTP); callers that compare stored
    /// timestamps handle a regression explicitly (APR-018).
    fn now(&self) -> TimestampMs;

    /// Monotonic time for deadlines and latency; never goes backwards within a process.
    fn monotonic(&self) -> MonotonicInstant;
}

/// The operating system's clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> TimestampMs {
        unix_millis(SystemTime::now())
    }

    fn monotonic(&self) -> MonotonicInstant {
        // `Instant` has no fixed origin; readings are measured from the first call in the process.
        static ORIGIN: OnceLock<Instant> = OnceLock::new();
        let elapsed = ORIGIN.get_or_init(Instant::now).elapsed();
        MonotonicInstant(u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX))
    }
}

/// `t` as milliseconds from the epoch, negative before it, saturating at the `i64` range.
fn unix_millis(t: SystemTime) -> TimestampMs {
    let ms = match t.duration_since(UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_millis()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_millis()).map_or(i64::MIN, |ms| -ms),
    };
    TimestampMs(ms)
}

#[cfg(test)]
#[path = "clock_tests.rs"]
mod tests;
