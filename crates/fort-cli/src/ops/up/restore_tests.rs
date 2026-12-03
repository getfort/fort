#![allow(clippy::unwrap_used, clippy::panic)]

use std::cell::Cell;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt as _;

use fort_core::time::TimestampMs;

use super::*;
use crate::ops::keys::Layout;

const OLD: &[u8] = b"# the previous fortd.toml\n";
const NEW: &[u8] = b"# the refused fortd.toml\n";
const RUN: i64 = 1_792_659_605_250;

/// A root holding the refused `fortd.toml`, with this run's backup of the previous one.
fn root(name: &str) -> (Layout, Ids) {
    let dir = std::env::temp_dir().join(format!("frest{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("etc/fort")).unwrap();
    let m = fs::metadata(&dir).unwrap();
    let me = Ids {
        uid: m.uid(),
        gid: m.gid(),
    };
    let layout = Layout::new(dir);
    let live = layout.path(FORTD_TOML);
    fs::write(&live, OLD).unwrap();
    backup(&layout, me).save(&live).unwrap();
    fs::write(&live, NEW).unwrap();
    (layout, me)
}

fn backup(layout: &Layout, owner: Ids) -> Backup<'_> {
    Backup {
        layout,
        owner,
        run: TimestampMs::from_millis(RUN),
    }
}

fn saved_copy(layout: &Layout) -> Vec<u8> {
    fs::read(layout.path(&format!("/var/backups/fort/{RUN}{FORTD_TOML}"))).unwrap()
}

/// A [`PutBack`] whose writes fail on demand; otherwise `keep_rejected` is the real one.
struct Stub<'a> {
    real: Backup<'a>,
    fail_keep: bool,
    fail_restore: bool,
    restore_called: Cell<bool>,
}

impl PutBack for Stub<'_> {
    fn keep_rejected(&self, path: &Path, ids: Ids) -> Result<PathBuf, OpsError> {
        if self.fail_keep {
            return Err(OpsError::Io {
                path: rejected_path(path),
                kind: ErrorKind::PermissionDenied,
            });
        }
        self.real.keep_rejected(path, ids)
    }
    fn restore(&self, path: &Path, _: &[u8], _: Ids, _: u32) -> Result<(), OpsError> {
        self.restore_called.set(true);
        if self.fail_restore {
            return Err(OpsError::Io {
                path: path.to_path_buf(),
                kind: ErrorKind::PermissionDenied,
            });
        }
        Ok(())
    }
}

/// Runs [`recover`] with `stub`; returns its result and whether the restart was reached.
fn recover_with(stub: &Stub<'_>, live: &Path) -> (Result<Restored, UpError>, bool) {
    let restarted = Cell::new(false);
    let r = recover(stub, live, OLD, (stub.real.owner, 0o640), |rejected| {
        restarted.set(true);
        Ok(Restored::Started { rejected })
    });
    (r, restarted.get())
}

// contract: OPS-001
#[test]
fn keep_rejected_failure_stops_without_restart() {
    let (layout, me) = root("keep");
    let live = layout.path(FORTD_TOML);
    let stub = Stub {
        real: backup(&layout, me),
        fail_keep: true,
        fail_restore: false,
        restore_called: Cell::new(false),
    };
    let (r, restarted) = recover_with(&stub, &live);
    let e = r.unwrap_err().to_string();
    assert!(e.contains("/etc/fort/fortd.toml.rejected"), "{e}");
    assert!(e.contains("fortd was not restarted"), "{e}");
    assert!(!stub.restore_called.get(), "nothing is put back");
    assert!(!restarted, "no recovery restart");
    assert_eq!(fs::read(&live).unwrap(), NEW);
    assert_eq!(saved_copy(&layout), OLD);
    let _ = fs::remove_dir_all(&layout.root);
}

// contract: OPS-001
#[test]
fn restore_write_failure_stops_without_restart() {
    let (layout, me) = root("write");
    let live = layout.path(FORTD_TOML);
    let stub = Stub {
        real: backup(&layout, me),
        fail_keep: false,
        fail_restore: true,
        restore_called: Cell::new(false),
    };
    let (r, restarted) = recover_with(&stub, &live);
    let e = r.unwrap_err().to_string();
    assert!(
        e.contains(&live.display().to_string()),
        "the live path: {e}"
    );
    assert!(e.contains("/etc/fort/fortd.toml.rejected"), "{e}");
    assert!(stub.restore_called.get());
    assert!(!restarted, "no recovery restart");
    // The failed restore never rewrites the backup; the live file is as the stub left it.
    assert_eq!(saved_copy(&layout), OLD);
    assert_eq!(fs::read(&live).unwrap(), NEW);
    assert_eq!(fs::read(rejected_path(&live)).unwrap(), NEW);
    let _ = fs::remove_dir_all(&layout.root);
}

#[test]
fn recovery_writes_keep_the_refused_file_and_put_the_old_one_back() {
    let (layout, me) = root("real");
    let live = layout.path(FORTD_TOML);
    let b = backup(&layout, me);
    let rejected = put_back(&b, &live, OLD, me, 0o640).unwrap();
    assert_eq!(rejected, rejected_path(&live));
    assert_eq!(fs::read(&live).unwrap(), OLD);
    assert_eq!(fs::metadata(&live).unwrap().mode() & 0o7777, 0o640);
    assert_eq!(fs::read(&rejected).unwrap(), NEW);
    assert_eq!(fs::metadata(&rejected).unwrap().mode() & 0o7777, 0o600);
    assert_eq!(saved_copy(&layout), OLD);
    let _ = fs::remove_dir_all(&layout.root);
}
