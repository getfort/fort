//! The fortd half of the pending file (D1): claim, record in order, acknowledge, and fail
//! closed on a file it cannot trust.

use std::os::unix::fs::PermissionsExt as _;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use fort_core::ledger::{CheckpointRef, EntryRef, Hash32, StreamId};
use fort_core::ledger_payload::{ConfigDrift, RestoredFromBackup, RolledBack, Upgraded};
use fort_testkit::FakeLedger;
use fort_testkit::supervisor::TempDir;
use serde_json::{Value, json};
use tokio::sync::Notify;

use super::*;

const T: Duration = Duration::from_secs(5);

fn tmp() -> (TempDir, u32) {
    let dir = TempDir::new().unwrap();
    let uid = fs::metadata(dir.path()).unwrap().uid();
    (dir, uid)
}

fn id(n: u64) -> Ulid {
    Ulid::from_parts(n, 1)
}

fn at(n: u64) -> i64 {
    1_700_000_000_000 + i64::try_from(n).unwrap()
}

fn upgraded(n: u64) -> EntryBody {
    EntryBody::Upgraded(Upgraded {
        from: "0.1.0".into(),
        to: format!("0.2.{n}"),
    })
}

fn rolled_back() -> EntryBody {
    EntryBody::RolledBack(RolledBack {
        from: "0.2.0".into(),
        to: "0.1.0".into(),
        reason: "verify".into(),
        lost_from: None,
        lost_to: None,
    })
}

fn restored() -> EntryBody {
    EntryBody::RestoredFromBackup(RestoredFromBackup {
        archive_sha256: Hash32::from_bytes([7; 32]),
        created_at: TimestampMs::from_millis(1_600_000_000_000),
    })
}

/// One entry exactly as the CLI writes it.
fn entry(n: u64, body: &EntryBody) -> Value {
    json!({"id": id(n).to_string(), "at_ms": at(n), "body": serde_json::to_value(body).unwrap()})
}

fn write_private(path: &Path, bytes: &[u8]) {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).unwrap();
    fs::rename(&tmp, path).unwrap();
}

/// A copy of the CLI's append: under the lock, read `pending-system.json` (absent is empty), add
/// the entries, replace it.
fn cli_append(dir: &Path, entries: &[Value]) {
    let _lock = lock(dir).unwrap();
    let path = dir.join(PENDING_FILE);
    let mut file = fs::read(&path).map_or_else(
        |_| json!({"format": 1, "entries": []}),
        |b| serde_json::from_slice(&b).unwrap(),
    );
    let list = file["entries"].as_array_mut().unwrap();
    list.extend(entries.iter().cloned());
    write_private(&path, &serde_json::to_vec(&file).unwrap());
}

fn claimed_path(dir: &Path, n: u64) -> PathBuf {
    dir.join(format!(
        "{CLAIMED_PREFIX}{}{CLAIMED_SUFFIX}",
        Ulid::from_parts(n, 9)
    ))
}

fn write_claimed(dir: &Path, n: u64, entries: &[Value]) -> PathBuf {
    let path = claimed_path(dir, n);
    let file = json!({"format": 1, "entries": entries});
    write_private(&path, &serde_json::to_vec(&file).unwrap());
    path
}

fn names(dir: &Path) -> Vec<String> {
    let mut out: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    out.sort();
    out
}

fn bodies(ledger: &FakeLedger) -> Vec<EntryBody> {
    ledger.records().iter().map(|r| r.body().clone()).collect()
}

#[tokio::test]
async fn ops_015_pending_recorded() {
    // contract: OPS-015
    let (dir, uid) = tmp();
    let want = [upgraded(1), rolled_back(), restored()];
    cli_append(
        dir.path(),
        &[entry(1, &want[0]), entry(2, &want[1]), entry(3, &want[2])],
    );
    let ledger = FakeLedger::new();

    assert_eq!(record_pending(dir.path(), &ledger, T, uid).await, Ok(3));
    assert_eq!(
        bodies(&ledger),
        want,
        "recorded in file order with their bodies"
    );
    for (n, rec) in (1..).zip(ledger.records()) {
        assert_eq!(rec.stream(), &StreamRef::System);
        assert_eq!(rec.actor(), &Actor::System {});
        assert_eq!(rec.ts(), TimestampMs::from_millis(at(n)));
    }
    assert_eq!(
        names(dir.path()),
        [LOCK_FILE],
        "claimed file and .done removed"
    );
    assert_eq!(record_pending(dir.path(), &ledger, T, uid).await, Ok(0));
    assert_eq!(ledger.records().len(), 3, "nothing recorded twice");
}

#[tokio::test]
async fn pending_absent_is_zero() {
    let (dir, uid) = tmp();
    let ledger = FakeLedger::new();
    assert_eq!(record_pending(dir.path(), &ledger, T, uid).await, Ok(0));
    cli_append(dir.path(), &[]);
    assert_eq!(record_pending(dir.path(), &ledger, T, uid).await, Ok(0));
    assert!(ledger.records().is_empty());
    assert_eq!(names(dir.path()), [LOCK_FILE]);
}

/// A `FakeLedger` that, when `gated`, waits for a release before each record, and fails the
/// `fail_at`-th record (from 1; 0 is never).
#[derive(Default)]
struct Scripted {
    inner: FakeLedger,
    gated: bool,
    fail_at: usize,
    calls: AtomicUsize,
    entered: Notify,
    release: Notify,
}

#[async_trait]
impl DurableSink for Scripted {
    async fn record_durable(
        &self,
        rec: LedgerRecord,
        timeout: Duration,
    ) -> Result<EntryRef, LedgerError> {
        if self.gated {
            self.entered.notify_one();
            self.release.notified().await;
        }
        if self.calls.fetch_add(1, Ordering::SeqCst) + 1 == self.fail_at {
            return Err(LedgerError::Timeout);
        }
        self.inner.record_durable(rec, timeout).await
    }
    async fn force_checkpoint(
        &self,
        stream: &StreamId,
        timeout: Duration,
    ) -> Result<CheckpointRef, LedgerError> {
        self.inner.force_checkpoint(stream, timeout).await
    }
}

#[tokio::test]
async fn pending_interleaving() {
    let (dir, uid) = tmp();
    cli_append(dir.path(), &[entry(1, &upgraded(1))]);
    let sink = Arc::new(Scripted {
        gated: true,
        ..Scripted::default()
    });
    let pass = tokio::spawn({
        let (dir, sink) = (dir.path().to_path_buf(), Arc::clone(&sink));
        async move { record_pending(&dir, sink.as_ref(), T, uid).await }
    });

    // Batch 1 is claimed and its record is blocked; the CLI appends entry 2 meanwhile.
    sink.entered.notified().await;
    assert!(
        !dir.path().join(PENDING_FILE).exists(),
        "batch 1 was claimed"
    );
    cli_append(dir.path(), &[entry(2, &upgraded(2))]);
    sink.release.notify_one();

    assert_eq!(pass.await.unwrap(), Ok(1));
    assert_eq!(bodies(&sink.inner), [upgraded(1)]);
    assert_eq!(
        names(dir.path()),
        [PENDING_FILE, LOCK_FILE],
        "batch 1 is gone; entry 2 still pending"
    );

    let next = FakeLedger::new();
    assert_eq!(record_pending(dir.path(), &next, T, uid).await, Ok(1));
    assert_eq!(bodies(&next), [upgraded(2)]);
    assert_eq!(names(dir.path()), [LOCK_FILE]);
}

#[tokio::test]
async fn pending_crash_left_claimed_first() {
    let (dir, uid) = tmp();
    write_claimed(dir.path(), 2, &[entry(2, &upgraded(2))]);
    write_claimed(dir.path(), 1, &[entry(1, &upgraded(1))]);
    cli_append(dir.path(), &[entry(3, &restored())]);
    let ledger = FakeLedger::new();

    assert_eq!(record_pending(dir.path(), &ledger, T, uid).await, Ok(3));
    assert_eq!(bodies(&ledger), [upgraded(1), upgraded(2), restored()]);
    assert_eq!(names(dir.path()), [LOCK_FILE]);
}

#[tokio::test]
async fn pending_done_ids_not_recorded_again() {
    let (dir, uid) = tmp();
    let entries = [entry(1, &upgraded(1)), entry(2, &upgraded(2))];
    let claimed = write_claimed(dir.path(), 1, &entries);
    write_private(&done_path(&claimed), format!("{}\n", id(1)).as_bytes());
    let ledger = FakeLedger::new();
    assert_eq!(record_pending(dir.path(), &ledger, T, uid).await, Ok(1));
    assert_eq!(bodies(&ledger), [upgraded(2)]);
    assert_eq!(names(dir.path()), [LOCK_FILE]);

    // A crash mid-append left a partial line: that entry was never acknowledged, so it repeats,
    // and the partial tail is cut off, so a failure after it still leaves a readable `.done`.
    let three = [
        entries[0].clone(),
        entries[1].clone(),
        entry(3, &upgraded(3)),
    ];
    let claimed = write_claimed(dir.path(), 2, &three);
    let partial = id(2).to_string();
    let done = done_path(&claimed);
    write_private(&done, format!("{}\n{}", id(1), &partial[..10]).as_bytes());
    let flaky = Scripted {
        fail_at: 2,
        ..Scripted::default()
    };
    assert!(record_pending(dir.path(), &flaky, T, uid).await.is_err());
    assert_eq!(bodies(&flaky.inner), [upgraded(2)]);
    assert_eq!(
        fs::read_to_string(&done).unwrap(),
        format!("{}\n{}\n", id(1), id(2))
    );
    let ledger = FakeLedger::new();
    assert_eq!(record_pending(dir.path(), &ledger, T, uid).await, Ok(1));
    assert_eq!(bodies(&ledger), [upgraded(3)]);

    // An orphan `.done` (crash after the claimed file was deleted) is cleaned up.
    let orphan = done_path(&claimed_path(dir.path(), 3));
    write_private(&orphan, format!("{}\n", id(1)).as_bytes());
    assert_eq!(record_pending(dir.path(), &ledger, T, uid).await, Ok(0));
    assert_eq!(names(dir.path()), [LOCK_FILE]);
}

#[tokio::test]
async fn pending_failed_record_keeps_claimed() {
    let (dir, uid) = tmp();
    cli_append(
        dir.path(),
        &[entry(1, &upgraded(1)), entry(2, &upgraded(2))],
    );
    let flaky = Scripted {
        fail_at: 2,
        ..Scripted::default()
    };
    let err = record_pending(dir.path(), &flaky, T, uid)
        .await
        .unwrap_err();
    assert_eq!(err, PendingError::Record(LedgerError::Timeout));
    assert_eq!(err.kind(), "record");
    assert_eq!(bodies(&flaky.inner), [upgraded(1)]);
    let claimed = claimed(dir.path()).unwrap();
    assert_eq!(claimed.len(), 1, "the claimed file stays");
    assert_eq!(
        fs::read_to_string(done_path(&claimed[0])).unwrap(),
        format!("{}\n", id(1))
    );

    // The next pass records only what is left.
    let ledger = FakeLedger::new();
    ledger.fail_next_append(1);
    assert!(record_pending(dir.path(), &ledger, T, uid).await.is_err());
    assert_eq!(record_pending(dir.path(), &ledger, T, uid).await, Ok(1));
    assert_eq!(bodies(&ledger), [upgraded(2)]);
    assert_eq!(names(dir.path()), [LOCK_FILE]);
}

async fn refused(dir: &Path, uid: u32) -> PendingError {
    let ledger = FakeLedger::new();
    let err = record_pending(dir, &ledger, T, uid).await.unwrap_err();
    assert!(ledger.records().is_empty(), "{err}");
    assert!(!names(dir).is_empty());
    err
}

#[tokio::test]
async fn pending_untrusted_files_are_errors() {
    let (dir, uid) = tmp();
    let claimed = write_claimed(dir.path(), 1, &[entry(1, &upgraded(1))]);

    fs::set_permissions(&claimed, fs::Permissions::from_mode(0o640)).unwrap();
    let err = refused(dir.path(), uid).await;
    assert_eq!(err, untrusted(&claimed, "group or other access"));

    fs::set_permissions(&claimed, fs::Permissions::from_mode(0o600)).unwrap();
    let err = refused(dir.path(), uid + 1).await;
    assert_eq!(err, untrusted(&claimed, "not owned by fortd's user"));

    let target = dir.path().join("target.json");
    fs::rename(&claimed, &target).unwrap();
    std::os::unix::fs::symlink(&target, &claimed).unwrap();
    let err = refused(dir.path(), uid).await;
    assert_eq!(err, untrusted(&claimed, "not a regular file"));
    assert!(target.exists() && claimed.exists(), "nothing deleted");
}

#[tokio::test]
async fn pending_unparsable_files_are_errors() {
    let (dir, uid) = tmp();
    let path = dir.path().join(PENDING_FILE);

    write_private(
        &path,
        b"{\"format\":1,\"entries\":[{\"id\":\"secret-value\"",
    );
    let err = refused(dir.path(), uid).await;
    assert!(matches!(err, PendingError::Parse { .. }), "{err:?}");
    assert!(!err.to_string().contains("secret-value"), "{err}");
    assert_eq!(claimed(dir.path()).unwrap().len(), 1, "kept, claimed");

    let (dir, uid) = tmp();
    let bad = claimed_path(dir.path(), 1);
    write_private(&bad, br#"{"format":2,"entries":[]}"#);
    let err = refused(dir.path(), uid).await;
    assert_eq!(
        err,
        PendingError::Format {
            path: bad,
            found: 2
        }
    );

    let drift = EntryBody::ConfigDrift(ConfigDrift {
        path: "/etc/fort/fortd.toml".into(),
        expected: Hash32::from_bytes([1; 32]),
        actual: Hash32::from_bytes([2; 32]),
    });
    write_claimed(dir.path(), 1, &[entry(1, &upgraded(1)), entry(2, &drift)]);
    let err = refused(dir.path(), uid).await;
    assert_eq!(
        err,
        PendingError::Kind {
            kind: EntryKind::ConfigDrift
        }
    );
}

#[tokio::test(start_paused = true)]
async fn pending_spawn_picks_up_later_file() {
    let (dir, uid) = tmp();
    let ledger = Arc::new(FakeLedger::new());
    let (tasks, shutdown) = (TaskTracker::new(), CancellationToken::new());
    let sink: Arc<dyn DurableSink> = ledger.clone();
    spawn(
        &tasks,
        dir.path().to_path_buf(),
        sink,
        T,
        uid,
        shutdown.clone(),
    );

    tokio::time::sleep(PERIOD * 2).await;
    assert!(ledger.records().is_empty());
    cli_append(dir.path(), &[entry(1, &upgraded(1))]);
    for _ in 0..100 {
        if !ledger.records().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(bodies(&ledger), [upgraded(1)]);

    shutdown.cancel();
    tasks.close();
    tasks.wait().await;
}
