use std::time::Duration;

use super::{MonotonicInstant, TimestampMs};

#[test]
fn timestamp_serialises_as_integer_ms() {
    let t = TimestampMs::from_millis(1_792_656_000_123);
    assert_eq!(serde_json::to_string(&t).unwrap(), "1792656000123");
    let back: TimestampMs = serde_json::from_str("1792656000123").unwrap();
    assert_eq!(back, t);
}

#[test]
fn timestamp_arithmetic_saturates() {
    let t = TimestampMs::from_millis(i64::MAX - 1);
    assert_eq!(
        t.saturating_add(Duration::from_secs(1)).as_millis(),
        i64::MAX
    );
    let t = TimestampMs::from_millis(i64::MIN + 1);
    assert_eq!(
        t.saturating_sub(Duration::from_secs(1)).as_millis(),
        i64::MIN
    );
    assert_eq!(
        TimestampMs::EPOCH.saturating_add(Duration::MAX).as_millis(),
        i64::MAX
    );
}

#[test]
fn duration_since_reports_regression() {
    let a = TimestampMs::from_millis(1_000);
    let b = TimestampMs::from_millis(4_500);
    assert_eq!(b.duration_since(a), Some(Duration::from_millis(3_500)));
    assert_eq!(a.duration_since(b), None);
    assert_eq!(TimestampMs(i64::MAX).duration_since(TimestampMs(-1)), None);
}

#[test]
fn monotonic_arithmetic_saturates() {
    let a = MonotonicInstant(10);
    let b = MonotonicInstant(25);
    assert_eq!(b.saturating_duration_since(a), Duration::from_nanos(15));
    assert_eq!(a.saturating_duration_since(b), Duration::ZERO);
    assert_eq!(a.saturating_add(Duration::MAX), MonotonicInstant(u64::MAX));
}
