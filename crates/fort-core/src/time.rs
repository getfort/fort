//! `TimestampMs`, the one storage-facing time type (R54, design/15 S4), and `MonotonicInstant`,
//! the clock reading deadlines are measured from (design/02 §2.3).

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Milliseconds since the Unix epoch, UTC. Every storage-facing timestamp is one (R54); the ledger
/// renders it as RFC 3339 with milliseconds (design/04 §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
#[must_use]
pub struct TimestampMs(pub i64);

impl TimestampMs {
    /// The Unix epoch.
    pub const EPOCH: Self = Self(0);

    /// The timestamp `ms` milliseconds after the epoch.
    pub const fn from_millis(ms: i64) -> Self {
        Self(ms)
    }

    /// Milliseconds since the epoch.
    pub const fn as_millis(self) -> i64 {
        self.0
    }

    /// `self + d`, saturating at `i64::MAX` milliseconds.
    pub fn saturating_add(self, d: Duration) -> Self {
        Self(self.0.saturating_add(duration_ms(d)))
    }

    /// `self - d`, saturating at `i64::MIN` milliseconds.
    pub fn saturating_sub(self, d: Duration) -> Self {
        Self(self.0.saturating_sub(duration_ms(d)))
    }

    /// The time from `earlier` to `self`, or `None` if `earlier` is later (a clock regression,
    /// which callers must handle explicitly, APR-018) or the difference overflows `i64`
    /// milliseconds (only for timestamps about 292 million years apart).
    pub fn duration_since(self, earlier: Self) -> Option<Duration> {
        let ms = self.0.checked_sub(earlier.0)?;
        u64::try_from(ms).ok().map(Duration::from_millis)
    }
}

fn duration_ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Nanoseconds from the clock's monotonic source (`Clock::monotonic`). Comparable only with
/// readings from the same clock in the same process; never stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[must_use]
pub struct MonotonicInstant(pub u64);

impl MonotonicInstant {
    /// The time from `earlier` to `self`, zero if `earlier` is later.
    pub fn saturating_duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }

    /// `self + d`, saturating at `u64::MAX` nanoseconds.
    pub fn saturating_add(self, d: Duration) -> Self {
        Self(
            self.0
                .saturating_add(u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)),
        )
    }
}

#[cfg(test)]
#[path = "time_tests.rs"]
mod tests;
