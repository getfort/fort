use std::time::Duration;

use fort_core::Clock;
use fort_core::time::{MonotonicInstant, TimestampMs};

use super::TestClock;

#[test]
fn advance_moves_both_clocks_and_clones_share_them() {
    let c = TestClock::new(TimestampMs::from_millis(1_000));
    let other = c.clone();
    c.advance(Duration::from_millis(250));
    assert_eq!(other.now(), TimestampMs::from_millis(1_250));
    assert_eq!(other.monotonic(), MonotonicInstant(250_000_000));
}

#[test]
fn wall_time_can_go_back_but_monotonic_time_cannot() {
    // APR-018 tests step the wall clock back; deadlines keep running forward.
    let c = TestClock::new(TimestampMs::from_millis(5_000));
    c.advance(Duration::from_secs(1));
    c.set_wall(TimestampMs::from_millis(1_000));
    assert_eq!(c.now(), TimestampMs::from_millis(1_000));
    assert_eq!(c.monotonic(), MonotonicInstant(1_000_000_000));
}

#[test]
fn advance_saturates() {
    let c = TestClock::new(TimestampMs::from_millis(i64::MAX - 1));
    c.advance(Duration::MAX);
    assert_eq!(c.now(), TimestampMs::from_millis(i64::MAX));
    assert_eq!(c.monotonic(), MonotonicInstant(u64::MAX));
}
