// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_api::MetricsSource;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{DiskMetric, ReadError, Reader, statvfs_reader};

const STATE: &str = "/var/lib/fort/state";
const LEDGER: &str = "/var/lib/fort/ledger";

/// What each directory's volume reports, and which reads fail.
#[derive(Clone, Default)]
struct Disks(Arc<Mutex<HashMap<PathBuf, Result<u64, ReadError>>>>);

impl Disks {
    fn set(&self, dir: &str, free: u64) {
        self.0.lock().unwrap().insert(dir.into(), Ok(free));
    }

    fn fail(&self, dir: &str) {
        let e = ReadError {
            kind: "statvfs",
            errno: Some(5),
        };
        self.0.lock().unwrap().insert(dir.into(), Err(e));
    }

    fn reader(&self) -> Reader {
        let me = self.clone();
        Arc::new(move |dir: &Path| {
            me.0.lock()
                .unwrap()
                .get(dir)
                .copied()
                .unwrap_or(Err(ReadError {
                    kind: "unset",
                    errno: None,
                }))
        })
    }

    fn metric(&self) -> Arc<DiskMetric> {
        DiskMetric::new(Path::new(STATE), Path::new(LEDGER), self.reader())
    }
}

/// A log buffer a test's `tracing` subscriber writes to.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    /// Installs a subscriber for the current thread; keep the guard.
    fn capture(&self) -> tracing::subscriber::DefaultGuard {
        let sink = self.clone();
        let sub = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || sink.clone())
            .finish();
        tracing::subscriber::set_default(sub)
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }

    fn warnings(&self) -> usize {
        self.text().matches("WARN").count()
    }
}

const TYPE: &str = "# TYPE fort_disk_free_bytes gauge\n";

fn series(volume: &str, path: &str, n: u64) -> String {
    format!("fort_disk_free_bytes{{volume=\"{volume}\",path=\"{path}\"}} {n}\n")
}

fn state(n: u64) -> String {
    series("state", STATE, n)
}

fn ledger(n: u64) -> String {
    series("ledger", LEDGER, n)
}

// contract: OPS-017
#[test]
fn ops_017_disk_free_bytes_state_series() {
    // contract: OPS-017 (free space on the state filesystem is reported)
    let disks = Disks::default();
    let metric = disks.metric();
    assert_eq!(metric.render(), "", "nothing before the first read");
    disks.set(STATE, 123_456_789);
    metric.poll();
    // The ledger volume has no reading yet: only the state series is printed.
    assert_eq!(metric.render(), format!("{TYPE}{}", state(123_456_789)));
    disks.set(STATE, 42);
    metric.poll();
    assert_eq!(
        metric.render(),
        format!("{TYPE}{}", state(42)),
        "one series"
    );
    // Label escaping, as the text format requires: backslash, quote and newline.
    let odd = DiskMetric::new(Path::new("/a\"b\\c\nd"), Path::new(LEDGER), disks.reader());
    disks.set("/a\"b\\c\nd", 7);
    odd.poll();
    let want = series("state", r#"/a\"b\\c\nd"#, 7);
    assert_eq!(odd.render(), format!("{TYPE}{want}"));
}

// contract: OPS-017
#[test]
fn ops_017_disk_free_bytes_ledger_series() {
    // contract: OPS-017 (the ledger volume's free space is reported, as LED-019 reads it)
    let disks = Disks::default();
    let metric = disks.metric();
    disks.set(LEDGER, 5_000);
    metric.poll();
    assert_eq!(metric.render(), format!("{TYPE}{}", ledger(5_000)));
    disks.set(LEDGER, 4_000);
    metric.poll();
    assert_eq!(
        metric.render(),
        format!("{TYPE}{}", ledger(4_000)),
        "one series"
    );
}

// contract: OPS-017
#[test]
fn ops_017_disk_free_bytes_series_differ_across_volumes() {
    // contract: OPS-017 (a full state filesystem shows even while the ledger volume is fine)
    let disks = Disks::default();
    let metric = disks.metric();
    disks.set(STATE, 100);
    disks.set(LEDGER, 9_000_000);
    metric.poll();
    assert_eq!(
        metric.render(),
        format!("{TYPE}{}{}", state(100), ledger(9_000_000))
    );
    // Only the ledger volume changes: only its series does.
    disks.set(LEDGER, 8_000_000);
    metric.poll();
    assert_eq!(
        metric.render(),
        format!("{TYPE}{}{}", state(100), ledger(8_000_000))
    );
    // On one filesystem, both series report the same value.
    disks.set(STATE, 77);
    disks.set(LEDGER, 77);
    metric.poll();
    assert_eq!(
        metric.render(),
        format!("{TYPE}{}{}", state(77), ledger(77))
    );
}

// contract: OPS-017
#[test]
fn ops_017_disk_free_bytes_kept_across_failed_polls() {
    // contract: OPS-017 (a failed read never shows as a number: each series keeps its last good
    // value, and before its first good one prints nothing)
    let log = Log::default();
    let _guard = log.capture();
    let disks = Disks::default();
    let metric = disks.metric();
    let secret = 987_654_321u64;
    // Both reads fail first: nothing printed, one warning per volume.
    disks.fail(STATE);
    disks.fail(LEDGER);
    metric.poll();
    assert_eq!(metric.render(), "");
    assert_eq!(log.warnings(), 2);
    // Both recover; then only the state read fails, three times: its line keeps the value
    // (never 0), the ledger series keeps updating, and the episode warns once.
    disks.set(STATE, secret);
    disks.set(LEDGER, 10);
    metric.poll();
    assert_eq!(
        metric.render(),
        format!("{TYPE}{}{}", state(secret), ledger(10))
    );
    disks.fail(STATE);
    for n in [11, 12, 13] {
        disks.set(LEDGER, n);
        metric.poll();
        assert_eq!(
            metric.render(),
            format!("{TYPE}{}{}", state(secret), ledger(n)),
            "never 0"
        );
    }
    assert_eq!(
        log.warnings(),
        3,
        "the state series' second episode warned once"
    );
    let text = log.text();
    assert!(text.contains("statvfs"), "the error kind");
    assert!(text.contains("state"), "the volume");
    assert!(!text.contains("/var/lib/fort"), "no path in the log");
    assert!(!text.contains(&secret.to_string()), "no number in the log");
    // Recovery shows the new value, and a later failure is a new episode that keeps it.
    disks.set(STATE, 7);
    metric.poll();
    assert_eq!(metric.render(), format!("{TYPE}{}{}", state(7), ledger(13)));
    disks.fail(STATE);
    metric.poll();
    assert_eq!(metric.render(), format!("{TYPE}{}{}", state(7), ledger(13)));
    assert_eq!(log.warnings(), 4, "a new episode warns once more");
}

#[tokio::test(start_paused = true)]
async fn disk_metric_polls_on_a_clock_and_stops_at_shutdown() {
    let disks = Disks::default();
    let metric = disks.metric();
    let (tasks, cancel) = (TaskTracker::new(), CancellationToken::new());
    disks.set(STATE, 1);
    disks.set(LEDGER, 1);
    metric.spawn(Duration::from_secs(5), &tasks, cancel.clone());
    let settle = || async {
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    };
    let both = |n| format!("{TYPE}{}{}", state(n), ledger(n));
    settle().await;
    assert_eq!(metric.render(), both(1), "polls at once");
    disks.set(STATE, 2);
    disks.set(LEDGER, 2);
    tokio::time::advance(Duration::from_secs(4)).await;
    settle().await;
    assert_eq!(metric.render(), both(1), "not before 5 s");
    tokio::time::advance(Duration::from_secs(1)).await;
    settle().await;
    assert_eq!(metric.render(), both(2), "at 5 s");
    cancel.cancel();
    disks.set(STATE, 3);
    tokio::time::advance(Duration::from_secs(20)).await;
    settle().await;
    assert_eq!(metric.render(), both(2), "no poll after shutdown");
    tasks.close();
    tokio::time::timeout(Duration::from_secs(1), tasks.wait())
        .await
        .expect("the poller ends at shutdown");
}

#[test]
fn statvfs_reader_reads_a_real_directory_and_fails_on_a_missing_one() {
    let read = statvfs_reader();
    let free = read(&std::env::temp_dir()).expect("the temp directory's volume");
    assert!(free > 0, "a positive byte count");
    let missing = std::env::temp_dir().join("fortd-no-such-dir-0a1b2c");
    let err = read(&missing).unwrap_err();
    assert_eq!(err.kind, "statvfs");
    assert!(err.errno.is_some());
}
