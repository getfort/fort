//! The instance lock (design/06 §3.2 step 2): `${run_dir}/fortd.lock`, held until exit, so a
//! second `fortd` on the same install stops before it touches a key or a database.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;

use super::{EX_TEMPFAIL, StartFailure};

/// The lock file's name in `daemon.run_dir`.
pub(crate) const LOCK_FILE: &str = "fortd.lock";

const STEP: &str = "instance_lock";

/// Takes the lock; a lock another process holds exits 75, any other error 1.
pub(crate) fn acquire(run_dir: &Path) -> Result<File, StartFailure> {
    let path = run_dir.join(LOCK_FILE);
    let failed = |exit, error: &dyn std::fmt::Display| {
        tracing::error!(path = %path.display(), error = %error, "cannot take the instance lock");
        StartFailure { step: STEP, exit }
    };
    fs::create_dir_all(run_dir).map_err(|e| failed(1, &e))?;
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| failed(1, &e))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => Err(failed(EX_TEMPFAIL, &"another fortd is running")),
        Err(TryLockError::Error(e)) => Err(failed(1, &e)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use fort_testkit::supervisor::TempDir;

    use super::*;

    #[test]
    fn held_lock_exits_75_until_released() {
        let dir = TempDir::new().unwrap();
        let run = dir.path().join("run");
        let held = acquire(&run).unwrap();
        let refused = acquire(&run).unwrap_err();
        assert_eq!(
            refused,
            StartFailure {
                step: STEP,
                exit: 75
            }
        );
        drop(held);
        assert!(acquire(&run).is_ok(), "free once the holder exits");
    }
}
