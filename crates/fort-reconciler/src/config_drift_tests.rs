#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Each check is driven by calling [`Watch::check`] after the fixture is fully written, so
//! no test sleeps or races the watcher (engineering-standards §7). `spawn` itself is covered
//! for its first check and its cancellation.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32};
use std::time::Duration;

use fort_config::install_record::{FirewallMode, InstallRecord, Previous};
use fort_core::TimestampMs;
use fort_core::ledger::payload::{ConfigDrift, EntryBody};
use fort_core::ledger::{Hash32, StreamRef};
use fort_testkit::{FakeLedger, TestClock};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{ConfigDriftDeps, ConfigDriftWatcher, ROOT_ONLY, Watch, sha256};

/// A fresh directory, removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("fort-m15d-drift-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn record(rendered: BTreeMap<String, String>) -> String {
    InstallRecord {
        fort_version: "0.1.0".into(),
        openshell_version: "0.1.5".into(),
        previous: Previous::default(),
        docker0_ip: "172.17.0.1".into(),
        api_addr: "127.0.0.1:7443".into(),
        tools_subnet: "172.31.0.0/24".into(),
        firewall: FirewallMode::Nftables,
        rendered,
        held_packages: vec![],
        time_wait_unit: None,
        overrides: vec![],
        inputs: None,
        updated_at: "2026-11-03T00:00:00Z".into(),
    }
    .to_json()
    .unwrap()
}

fn hash_of(text: &str) -> Hash32 {
    sha256(text.as_bytes())
}

fn path_str(p: &Path) -> String {
    p.display().to_string()
}

fn drifts(ledger: &FakeLedger) -> Vec<ConfigDrift> {
    ledger
        .records()
        .into_iter()
        .filter(|r| *r.stream() == StreamRef::System)
        .filter_map(|r| match r.body() {
            EntryBody::ConfigDrift(d) => Some(d.clone()),
            _ => None,
        })
        .collect()
}

/// `fortd.toml` holds "A"; the record also lists both root-only files with bogus hashes.
struct Rig {
    dir: Scratch,
    ledger: Arc<FakeLedger>,
    deps: ConfigDriftDeps,
}

impl Rig {
    fn new() -> Self {
        let dir = Scratch::new();
        let file = dir.0.join("fortd.toml");
        std::fs::write(&file, "A").unwrap();
        let mut rendered = BTreeMap::new();
        rendered.insert(path_str(&file), format!("sha256:{}", hash_of("A")));
        for p in ROOT_ONLY {
            rendered.insert((*p).to_string(), format!("sha256:{}", "0".repeat(64)));
        }
        let record_path = dir.0.join("install.json");
        std::fs::write(&record_path, record(rendered)).unwrap();
        let ledger = Arc::new(FakeLedger::new());
        let deps = ConfigDriftDeps {
            install_record: record_path,
            ledger: ledger.clone(),
            clock: Arc::new(TestClock::new(TimestampMs::from_millis(1_000))),
            interval: Duration::from_mins(1),
        };
        Self { dir, ledger, deps }
    }

    fn file(&self) -> PathBuf {
        self.dir.0.join("fortd.toml")
    }

    /// The watcher's state machine, without the task around it.
    fn watch(&self) -> (Watch, Arc<AtomicBool>) {
        let drifted = Arc::new(AtomicBool::new(false));
        let watch = Watch {
            deps: self.deps.clone(),
            drifted: Arc::clone(&drifted),
            seen: BTreeMap::new(),
        };
        (watch, drifted)
    }
}

fn is(flag: &AtomicBool) -> bool {
    flag.load(std::sync::atomic::Ordering::Acquire)
}

// contract: OPS-007
#[tokio::test]
async fn ops_007_drift_detected() {
    let rig = Rig::new();
    let (mut w, drifted) = rig.watch();
    w.check().await;
    assert!(!is(&drifted), "a matching install is not drift");
    assert!(drifts(&rig.ledger).is_empty());

    // A→B: one entry and degraded.
    std::fs::write(rig.file(), "B").unwrap();
    w.check().await;
    assert!(is(&drifted));
    let d = drifts(&rig.ledger);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].path, path_str(&rig.file()));
    assert_eq!(d[0].expected, hash_of("A"));
    assert_eq!(d[0].actual, hash_of("B"));

    // More checks on B record nothing new.
    w.check().await;
    w.check().await;
    assert_eq!(drifts(&rig.ledger).len(), 1);

    // B→C is a second change.
    std::fs::write(rig.file(), "C").unwrap();
    w.check().await;
    assert_eq!(drifts(&rig.ledger).len(), 2);
    assert_eq!(drifts(&rig.ledger)[1].actual, hash_of("C"));

    // Back to A (the `fort up` repair) clears degraded without a restart, and re-arms it.
    std::fs::write(rig.file(), "A").unwrap();
    w.check().await;
    assert!(!is(&drifted));
    assert_eq!(drifts(&rig.ledger).len(), 2);
    std::fs::write(rig.file(), "B").unwrap();
    w.check().await;
    assert_eq!(
        drifts(&rig.ledger).len(),
        3,
        "the same edit after a repair is recorded"
    );

    // The root-only files were never drift, though their recorded hashes are bogus.
    assert!(
        drifts(&rig.ledger)
            .iter()
            .all(|d| !ROOT_ONLY.contains(&d.path.as_str()))
    );

    // A deleted watched file is drift, recorded with a zero hash.
    std::fs::remove_file(rig.file()).unwrap();
    w.check().await;
    assert!(is(&drifted));
    assert_eq!(drifts(&rig.ledger)[3].actual, Hash32::ZERO);
}

// contract: OPS-007 (an unreadable file fails closed)
#[cfg(unix)]
#[tokio::test]
async fn ops_007_unreadable_file_is_drift() {
    use std::os::unix::fs::PermissionsExt as _;
    let rig = Rig::new();
    let (mut w, drifted) = rig.watch();
    let file = rig.file();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&file).is_ok() {
        // Running as root: permissions do not stop the read, so there is nothing to test.
        return;
    }
    w.check().await;
    assert!(is(&drifted));
    assert_eq!(drifts(&rig.ledger).len(), 1);
    assert_eq!(drifts(&rig.ledger)[0].actual, Hash32::ZERO);
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
}

// contract: OPS-007 (an unreadable record is drift, and a refused append is retried)
#[tokio::test]
async fn ops_007_bad_record_and_ledger_retry() {
    let rig = Rig::new();
    let (mut w, drifted) = rig.watch();
    std::fs::write(rig.dir.0.join("install.json"), "{not json").unwrap();
    rig.ledger.fail_next_append(1);
    w.check().await;
    assert!(is(&drifted));
    assert!(
        drifts(&rig.ledger).is_empty(),
        "the refused append left no entry"
    );

    // The next check appends it.
    w.check().await;
    let d = drifts(&rig.ledger);
    assert_eq!(d.len(), 1);
    assert_eq!(d[0].path, path_str(&rig.dir.0.join("install.json")));
    assert_eq!(d[0].expected, Hash32::ZERO);
    assert_eq!(d[0].actual, hash_of("{not json"));
}

// contract: OPS-007 (a record listing no rendered file is no baseline, so it is drift)
#[tokio::test]
async fn ops_007_empty_record_is_drift() {
    let rig = Rig::new();
    let (mut w, drifted) = rig.watch();
    std::fs::write(rig.dir.0.join("install.json"), record(BTreeMap::new())).unwrap();
    w.check().await;
    assert!(is(&drifted), "an empty record never reads as healthy");
    assert_eq!(
        drifts(&rig.ledger)[0].path,
        path_str(&rig.dir.0.join("install.json"))
    );
}

// contract: OPS-007 (`spawn` checks before it returns, and stops on cancel)
#[tokio::test]
async fn ops_007_spawn_checks_at_start() {
    let rig = Rig::new();
    std::fs::write(rig.file(), "B").unwrap();
    let (tasks, cancel) = (TaskTracker::new(), CancellationToken::new());
    let watcher = ConfigDriftWatcher::spawn(rig.deps.clone(), &tasks, cancel.clone()).unwrap();
    assert!(
        watcher.drifted(),
        "the first check ran before spawn returned"
    );
    cancel.cancel();
    tasks.close();
    tasks.wait().await;
    // The first check's entry was appended before the task saw the cancel.
    assert_eq!(drifts(&rig.ledger).len(), 1);
}
