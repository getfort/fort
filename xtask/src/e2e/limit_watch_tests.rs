//! The process-wide watcher of `cargo xtask e2e` (SPA-548): one per process, a tracker for the
//! running command's group, and a signal that arrived before the suite started.

use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use super::{Bound, Cancel, cancel, run_with, signal_group};

#[test]
fn the_watcher_is_one_per_process() {
    // contract: ENF-011
    let (a, b) = (cancel().unwrap(), cancel().unwrap());
    assert!(Arc::ptr_eq(a, b), "a second watcher was registered");
}

#[test]
fn track_records_the_running_group_and_clears_it() {
    // contract: ENF-011
    let cancel = Cancel::default();
    cancel.track(Some(4242));
    assert_eq!(cancel.group.load(Ordering::SeqCst), 4242);
    cancel.track(None);
    assert_eq!(cancel.group.load(Ordering::SeqCst), 0);
}

/// Whether a live process has `sleep 63` in its command line (a killed orphan can stay a zombie
/// until it is reaped: only a live one counts).
fn sleeper_alive() -> bool {
    Command::new("sh")
        .args([
            "-c",
            "ps -axo stat=,command= | grep 'sleep 63' | grep -v grep | grep -qv '^Z'",
        ])
        .status()
        .unwrap()
        .success()
}

#[test]
fn a_signal_during_setup_stops_the_suite_when_it_starts() {
    // contract: ENF-011
    // The signal arrived before the program started: its run stops at the first poll, so the
    // finish step still runs. The program may be stopped before it writes anything, so it is
    // found by its unique command line.
    let cancel = Arc::new(Cancel::default());
    assert!(!cancel.set(), "the first signal");
    let began = Instant::now();
    let got = run_with(
        Command::new("sh").args(["-c", "printf 'test s ... '; sleep 63"]),
        &["s".to_owned()],
        Bound {
            limit: Duration::from_secs(2),
            grace: Duration::from_secs(1),
            poll: Duration::from_millis(50),
        },
        Box::new(std::io::sink()),
        signal_group,
        &cancel,
    );
    let text = got.unwrap_err().to_string();
    assert!(text.contains("cancelled"), "{text}");
    assert!(
        began.elapsed() < Duration::from_secs(20),
        "{:?}",
        began.elapsed()
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    while sleeper_alive() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!sleeper_alive(), "the program outlived the cancelled run");
}
