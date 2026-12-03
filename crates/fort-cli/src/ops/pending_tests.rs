//! The CLI half of the pending file (D1): append, remove, present, the wait, atomic 0600
//! writes and a lock that never follows a symlink.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::sync::atomic::{AtomicU64, Ordering};

use fort_core::ledger::Hash32;
use fort_core::ledger_payload::{ConfigDrift, RestoredFromBackup, Upgraded};
use fort_core::time::TimestampMs;
use fort_testkit::supervisor::TempDir;

use super::*;

fn tmp() -> (TempDir, Ids) {
    let dir = TempDir::new().unwrap();
    let m = fs::metadata(dir.path()).unwrap();
    let me = Ids {
        uid: m.uid(),
        gid: m.gid(),
    };
    (dir, me)
}

fn upgraded(n: u64) -> PendingEntry {
    PendingEntry {
        id: Ulid::from_parts(n, 1),
        at_ms: 1_700_000_000_000,
        body: EntryBody::Upgraded(Upgraded {
            from: "0.1.0".into(),
            to: "0.2.0".into(),
        }),
    }
}

fn restored(n: u64) -> PendingEntry {
    PendingEntry {
        id: Ulid::from_parts(n, 2),
        at_ms: 1_700_000_000_001,
        body: EntryBody::RestoredFromBackup(RestoredFromBackup {
            archive_sha256: Hash32::from_bytes([7; 32]),
            created_at: TimestampMs::from_millis(1_600_000_000_000),
        }),
    }
}

fn ids_in(path: &Path) -> Vec<Ulid> {
    read(path)
        .unwrap()
        .unwrap()
        .entries
        .iter()
        .map(|e| e.id)
        .collect()
}

/// What fortd's claim does: rename the pending file to a claimed one.
fn claim(dir: &Path, n: u64) -> PathBuf {
    let to = dir.join(format!(
        "{CLAIMED_PREFIX}{}{CLAIMED_SUFFIX}",
        Ulid::from_parts(n, 9)
    ));
    fs::rename(dir.join(PENDING_FILE), &to).unwrap();
    to
}

#[derive(Default)]
struct FakeWait(AtomicU64);

impl Wait for FakeWait {
    fn elapsed(&self) -> Duration {
        Duration::from_millis(self.0.load(Ordering::Relaxed))
    }
    fn sleep(&self, d: Duration) {
        let ms = u64::try_from(d.as_millis()).unwrap();
        self.0.fetch_add(ms, Ordering::Relaxed);
    }
}

#[test]
fn pending_append_present_remove() {
    let (dir, me) = tmp();
    let (a, b) = (upgraded(1), restored(2));
    assert!(!present(dir.path(), a.id).unwrap(), "absent file is empty");
    assert!(append(dir.path(), me, &a).unwrap());
    assert!(append(dir.path(), me, &b).unwrap());
    assert!(present(dir.path(), a.id).unwrap());
    assert_eq!(ids_in(&dir.path().join(PENDING_FILE)), [a.id, b.id]);

    assert!(remove(dir.path(), me, a.id).unwrap());
    assert!(!present(dir.path(), a.id).unwrap());
    assert!(present(dir.path(), b.id).unwrap());
    assert!(!remove(dir.path(), me, a.id).unwrap(), "already gone");
}

#[test]
fn pending_file_format_is_fixed() {
    let (dir, me) = tmp();
    let a = upgraded(1);
    append(dir.path(), me, &a).unwrap();
    let json: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join(PENDING_FILE)).unwrap()).unwrap();
    assert_eq!(
        json,
        serde_json::json!({
            "format": 1,
            "entries": [{
                "id": a.id.to_string(),
                "at_ms": 1_700_000_000_000_i64,
                "body": {"kind": "upgraded", "payload": {"from": "0.1.0", "to": "0.2.0"}},
            }],
        })
    );
}

#[test]
fn pending_append_dedupes_by_id() {
    let (dir, me) = tmp();
    let a = upgraded(1);
    assert!(append(dir.path(), me, &a).unwrap());
    assert!(!append(dir.path(), me, &a).unwrap(), "same id twice");
    assert_eq!(ids_in(&dir.path().join(PENDING_FILE)), [a.id]);

    // Claimed by fortd but not yet recorded: still not appended again.
    let claimed = claim(dir.path(), 5);
    assert!(!append(dir.path(), me, &a).unwrap());
    assert!(!dir.path().join(PENDING_FILE).exists());
    assert!(
        present(dir.path(), a.id).unwrap(),
        "a claimed entry is present"
    );
    assert_eq!(ids_in(&claimed), [a.id]);
}

#[test]
fn pending_remove_from_claimed_file() {
    let (dir, me) = tmp();
    let (a, b, c) = (upgraded(1), restored(2), upgraded(3));
    append(dir.path(), me, &a).unwrap();
    append(dir.path(), me, &b).unwrap();
    let claimed = claim(dir.path(), 5);
    append(dir.path(), me, &c).unwrap();

    assert!(remove(dir.path(), me, a.id).unwrap());
    assert_eq!(ids_in(&claimed), [b.id]);
    assert_eq!(ids_in(&dir.path().join(PENDING_FILE)), [c.id]);
    assert!(!present(dir.path(), a.id).unwrap());
    assert!(present(dir.path(), b.id).unwrap());
    assert_eq!(fs::metadata(&claimed).unwrap().mode() & 0o777, 0o600);
}

#[test]
fn pending_write_is_atomic_0600() {
    let (dir, me) = tmp();
    append(dir.path(), me, &upgraded(1)).unwrap();
    append(dir.path(), me, &upgraded(2)).unwrap();
    let meta = fs::metadata(dir.path().join(PENDING_FILE)).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!((meta.uid(), meta.gid()), (me.uid, me.gid));
    let lock = fs::metadata(dir.path().join(LOCK_FILE)).unwrap();
    assert_eq!(lock.mode() & 0o777, 0o600);
    let mut names: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(names, [PENDING_FILE, LOCK_FILE], "no temp file is left");
}

#[test]
fn pending_lock_does_not_follow_symlink() {
    let (dir, me) = tmp();
    let target = dir.path().join("elsewhere");
    fs::write(&target, b"keep").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    std::os::unix::fs::symlink(&target, dir.path().join(LOCK_FILE)).unwrap();

    let err = append(dir.path(), me, &upgraded(1)).unwrap_err();
    assert!(matches!(err, PendingError::Io { .. }), "{err:?}");
    assert!(remove(dir.path(), me, upgraded(1).id).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"keep");
    assert_eq!(fs::metadata(&target).unwrap().mode() & 0o777, 0o644);
    assert!(!dir.path().join(PENDING_FILE).exists());
}

#[test]
fn pending_refuses_other_kinds() {
    let (dir, me) = tmp();
    let entry = PendingEntry {
        id: Ulid::from_parts(1, 1),
        at_ms: 1,
        body: EntryBody::ConfigDrift(ConfigDrift {
            path: "/etc/fort/fortd.toml".into(),
            expected: Hash32::from_bytes([1; 32]),
            actual: Hash32::from_bytes([2; 32]),
        }),
    };
    let err = append(dir.path(), me, &entry).unwrap_err();
    assert_eq!(
        err,
        PendingError::Kind {
            kind: EntryKind::ConfigDrift
        }
    );
    assert!(!dir.path().join(PENDING_FILE).exists());
}

#[test]
fn pending_bad_file_fails_closed() {
    let (dir, me) = tmp();
    let path = dir.path().join(PENDING_FILE);
    let id = upgraded(1).id;

    fs::write(&path, br#"{"format":2,"entries":[]}"#).unwrap();
    let err = append(dir.path(), me, &upgraded(1)).unwrap_err();
    assert!(
        matches!(err, PendingError::Format { found: 2, .. }),
        "{err:?}"
    );
    assert!(present(dir.path(), id).is_err());

    fs::write(
        &path,
        br#"{"format":1,"entries":[],"extra":"secret-value"}"#,
    )
    .unwrap();
    let err = append(dir.path(), me, &upgraded(1)).unwrap_err();
    assert!(matches!(err, PendingError::Parse { .. }), "{err:?}");
    assert!(!err.to_string().contains("secret-value"), "{err}");

    fs::write(&path, b"{not json").unwrap();
    assert!(matches!(
        remove(dir.path(), me, id),
        Err(PendingError::Parse { .. })
    ));
    assert_eq!(fs::read(&path).unwrap(), b"{not json", "never rewritten");
}

#[test]
fn pending_wait_recorded() {
    let (dir, me) = tmp();
    let a = upgraded(1);
    let wait = FakeWait::default();
    wait_recorded(dir.path(), a.id, Duration::from_mins(1), &wait).unwrap();
    assert_eq!(wait.elapsed(), Duration::ZERO, "absent: no wait");

    append(dir.path(), me, &a).unwrap();
    let err = wait_recorded(dir.path(), a.id, Duration::from_mins(1), &wait).unwrap_err();
    assert_eq!(
        err,
        PendingError::NotRecorded {
            id: a.id,
            timeout: Duration::from_mins(1)
        }
    );
    assert!(wait.elapsed() >= Duration::from_mins(1));
}

/// A wait during which "fortd" records the entry: claims it, then deletes the claimed file.
struct Recording<'a> {
    dir: &'a Path,
    inner: FakeWait,
}

impl Wait for Recording<'_> {
    fn elapsed(&self) -> Duration {
        self.inner.elapsed()
    }
    fn sleep(&self, d: Duration) {
        self.inner.sleep(d);
        if self.dir.join(PENDING_FILE).exists() {
            claim(self.dir, 5);
        } else {
            for path in claimed(self.dir).unwrap() {
                fs::remove_file(path).unwrap();
            }
        }
    }
}

#[test]
fn pending_wait_recorded_through_claim() {
    let (dir, me) = tmp();
    let a = upgraded(1);
    append(dir.path(), me, &a).unwrap();
    let wait = Recording {
        dir: dir.path(),
        inner: FakeWait::default(),
    };
    wait_recorded(dir.path(), a.id, Duration::from_mins(1), &wait).unwrap();
    assert_eq!(
        wait.elapsed(),
        POLL * 2,
        "pending, then claimed, then recorded"
    );
}
