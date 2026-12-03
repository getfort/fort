use std::time::{Duration, UNIX_EPOCH};

use super::{Clock, SystemClock, unix_millis};

#[test]
fn unix_millis_before_and_after_the_epoch() {
    let ms = |t| unix_millis(t).as_millis();
    assert_eq!(ms(UNIX_EPOCH), 0);
    assert_eq!(ms(UNIX_EPOCH + Duration::from_millis(5)), 5);
    assert_eq!(ms(UNIX_EPOCH - Duration::from_millis(5)), -5);
}

#[test]
fn system_clock_is_after_2026() {
    // 2026-01-01T00:00:00Z
    assert!(SystemClock.now().as_millis() > 1_767_225_600_000);
}

#[test]
fn system_clock_monotonic_never_decreases() {
    let clock = SystemClock;
    let a = clock.monotonic();
    let b = clock.monotonic();
    assert!(b >= a);
}

#[test]
fn clock_is_object_safe() {
    let clock: &dyn Clock = &SystemClock;
    let _ = clock.now();
}
