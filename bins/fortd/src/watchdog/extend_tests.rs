//! The extension rule of OPS-004 over a hand-moved clock.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use fort_core::Clock;
use fort_core::time::{MonotonicInstant, TimestampMs};
use fort_store::sqlite::Progress;

use super::{BUDGET_BYTES_PER_SEC, STALL, Tracker};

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

fn tracker() -> (Tracker, Arc<Manual>) {
    let clock = Arc::new(Manual::default());
    (Tracker::new(clock.clone()), clock)
}

const SEC: Duration = Duration::from_secs(1);
const MIN: Duration = Duration::from_mins(1);

// contract: OPS-004
#[test]
fn ops_004_extend_nothing_before_progress() {
    let (t, clock) = tracker();
    clock.advance(10 * MIN);
    assert!(!t.due(), "no stage has reported: the plain timeout applies");
}

// contract: OPS-004
#[test]
fn ops_004_extend_check_stage_stalls_after_120s() {
    let (t, clock) = tracker();
    t.report(Progress::Check { entries: 10_000 });
    clock.advance(STALL.saturating_sub(SEC));
    assert!(t.due());
    clock.advance(2 * SEC);
    assert!(!t.due(), "a check that reports nothing for 120 s is hung");
    // Progress resumes: due again.
    t.report(Progress::Check { entries: 20_000 });
    assert!(t.due());
}

// contract: OPS-004
#[test]
fn ops_004_extend_silent_stage_gets_a_size_scaled_budget() {
    // A 30 GiB copy: quick_check on it reports nothing, for up to size / 5 MiB/s (about 100 min).
    let (t, clock) = tracker();
    let bytes = 30 * 1024 * 1024 * 1024;
    t.report(Progress::Copy { bytes });
    let budget = Duration::from_secs(bytes / BUDGET_BYTES_PER_SEC);
    clock.advance(budget.saturating_sub(SEC));
    assert!(
        t.due(),
        "inside the budget, far beyond the 120 s stall window"
    );
    clock.advance(2 * SEC);
    assert!(!t.due(), "past its budget the extensions stop");
}

// contract: OPS-004
#[test]
fn ops_004_extend_small_database_keeps_a_ten_minute_floor() {
    let (t, clock) = tracker();
    t.report(Progress::Copy { bytes: 1024 * 1024 });
    clock.advance(9 * MIN);
    assert!(t.due());
    clock.advance(2 * MIN);
    assert!(!t.due());
}

// contract: OPS-004
#[test]
fn ops_004_extend_first_migration_starts_its_budget_when_the_check_returns() {
    // The last report before the first migration is a `Check`, which allows only 120 s; the
    // check returning (fortd's own hook) must start the migration's budget at once.
    let (t, clock) = tracker();
    t.report(Progress::Copy {
        bytes: 10 * 1024 * 1024 * 1024,
    });
    t.report(Progress::Check { entries: 1_000_000 });
    clock.advance(30 * SEC);
    t.checked();
    clock.advance(5 * MIN);
    assert!(
        t.due(),
        "a healthy first migration of several minutes keeps being extended"
    );
    clock.advance(25 * MIN);
    assert!(
        t.due(),
        "10 GiB: the budget is about 34 min and 30 have passed"
    );
    clock.advance(10 * MIN);
    assert!(!t.due(), "past the budget it stops");
}

/// The whole extension path over a fake `NOTIFY_SOCKET`, on tokio's paused time.
mod task {
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    use fort_core::Clock;
    use fort_core::time::{MonotonicInstant, TimestampMs};
    use fort_store::sqlite::Progress;
    use fort_testkit::supervisor::TempDir;

    use super::super::{EVERY, EXTEND_BY, Tracker, spawn};
    use crate::notify::Notifier;
    use std::sync::Arc;

    /// Monotonic time that follows tokio's (paused) clock.
    struct Paused(tokio::time::Instant);

    impl Clock for Paused {
        fn now(&self) -> TimestampMs {
            TimestampMs(0)
        }
        fn monotonic(&self) -> MonotonicInstant {
            MonotonicInstant(u64::try_from(self.0.elapsed().as_nanos()).unwrap())
        }
    }

    /// Datagrams received since the last call.
    fn drain(rx: &UnixDatagram) -> Vec<String> {
        let mut got = Vec::new();
        let mut buf = [0u8; 64];
        while let Ok(n) = rx.recv(&mut buf) {
            got.push(String::from_utf8(buf[..n].to_vec()).unwrap());
        }
        got
    }

    const MIN: Duration = Duration::from_mins(1);
    const EXTENSION: &str = "EXTEND_TIMEOUT_USEC=120000000";

    // contract: OPS-004
    #[tokio::test(start_paused = true)]
    async fn ops_004_extend_timeout_during_backup() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("notify.sock");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_nonblocking(true).unwrap();
        let tracker = Arc::new(Tracker::new(Arc::new(Paused(tokio::time::Instant::now()))));
        let _extender = spawn(tracker.clone(), Notifier::at(&path), EVERY, EXTEND_BY);
        // Nothing has reported: nothing is extended.
        tokio::time::sleep(3 * MIN + EVERY / 2).await;
        assert_eq!(drain(&rx), Vec::<String>::new());
        // The copy: extended once a minute while it goes on, up to its 10 min floor.
        tracker.report(Progress::Copy { bytes: 1 << 20 });
        tokio::time::sleep(5 * MIN).await;
        assert_eq!(drain(&rx), vec![EXTENSION; 5]);
        // The check: 120 s of silence is a stall, and the extensions stop.
        tracker.report(Progress::Check { entries: 10_000 });
        tokio::time::sleep(5 * MIN).await;
        let sent = drain(&rx).len();
        assert!(
            (1..=2).contains(&sent),
            "{sent} extensions after a stalled check"
        );
        // The extender is still running: progress resumes, and extensions resume.
        tracker.report(Progress::Check { entries: 20_000 });
        tokio::time::sleep(EVERY + EVERY / 2).await;
        assert!(
            !drain(&rx).is_empty(),
            "extended again after progress resumed"
        );
        // A first migration right after the check returns is silent for longer than 120 s, and
        // inside its budget it keeps being extended.
        tracker.checked();
        tokio::time::sleep(5 * MIN).await;
        assert!(
            drain(&rx).len() >= 4,
            "a silent migration inside its budget"
        );
        // Past its budget (10 min floor) it is not, and the task is still alive.
        tokio::time::sleep(10 * MIN).await;
        drain(&rx);
        tokio::time::sleep(3 * MIN).await;
        assert_eq!(
            drain(&rx),
            Vec::<String>::new(),
            "a hung migration is not extended"
        );
        tracker.report(Progress::Analyze);
        tokio::time::sleep(EVERY + EVERY / 2).await;
        assert!(!drain(&rx).is_empty());
    }

    // contract: OPS-004
    #[tokio::test(start_paused = true)]
    async fn ops_004_extend_stops_with_its_guard() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("notify.sock");
        let rx = UnixDatagram::bind(&path).unwrap();
        rx.set_nonblocking(true).unwrap();
        let tracker = Arc::new(Tracker::new(Arc::new(Paused(tokio::time::Instant::now()))));
        tracker.report(Progress::Copy { bytes: 1 << 20 });
        let extender = spawn(tracker, Notifier::at(&path), EVERY, EXTEND_BY);
        tokio::time::sleep(2 * MIN).await;
        assert!(!drain(&rx).is_empty());
        drop(extender);
        tokio::time::sleep(5 * MIN).await;
        assert_eq!(drain(&rx), Vec::<String>::new());
    }
}
