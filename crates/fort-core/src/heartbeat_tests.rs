//! `Heartbeat` (OPS-012): the three behaviours the watchdog relies on.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use super::Heartbeat;
use crate::clock::Clock;
use crate::time::{MonotonicInstant, TimestampMs};

/// A clock the test moves by hand.
#[derive(Default)]
struct Manual(AtomicU64);

impl Manual {
    fn advance(&self, d: Duration) {
        self.0
            .fetch_add(u64::try_from(d.as_nanos()).unwrap(), Ordering::SeqCst);
    }
}

impl Clock for Manual {
    fn now(&self) -> TimestampMs {
        TimestampMs(0)
    }
    fn monotonic(&self) -> MonotonicInstant {
        MonotonicInstant(self.0.load(Ordering::SeqCst))
    }
}

fn beat(on_demand: bool) -> (Heartbeat, Arc<Manual>) {
    let clock = Arc::new(Manual::default());
    (Heartbeat::with_clock(clock.clone(), on_demand), clock)
}

const SEC: Duration = Duration::from_secs(1);

#[test]
fn heartbeat_type_never_ticked_is_stale() {
    let (b, _) = beat(false);
    assert_eq!(b.age(), Duration::MAX);
    b.tick();
    assert_eq!(b.age(), Duration::ZERO);
}

#[test]
fn heartbeat_type_age_and_work() {
    let (b, clock) = beat(false);
    b.tick();
    clock.advance(10 * SEC);
    assert_eq!(b.age(), 10 * SEC);
    // A finished unit of work is progress.
    drop(b.work());
    assert_eq!(b.age(), Duration::ZERO);
}

#[test]
fn heartbeat_type_on_demand_idle_is_fresh() {
    let (b, clock) = beat(true);
    clock.advance(1000 * SEC);
    assert_eq!(b.age(), Duration::ZERO, "idle is healthy");
    let w = b.work();
    clock.advance(20 * SEC);
    assert_eq!(b.age(), 20 * SEC, "work in flight and nothing finished");
    drop(w);
    assert_eq!(b.age(), Duration::ZERO, "idle again");
}

#[test]
fn heartbeat_type_new_work_does_not_refresh() {
    let (b, clock) = beat(true);
    let first = b.work();
    clock.advance(10 * SEC);
    // More work starts while the first is still blocked: the window does not restart.
    let second = b.work();
    clock.advance(10 * SEC);
    let third = b.work();
    assert_eq!(b.age(), 20 * SEC);
    // One unit finishing is progress.
    drop(second);
    assert_eq!(b.age(), Duration::ZERO);
    clock.advance(5 * SEC);
    assert_eq!(b.age(), 5 * SEC);
    drop((first, third));
}
