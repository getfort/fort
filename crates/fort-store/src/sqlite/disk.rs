//! The filesystem facts the pre-migration backup needs (design/11 §3.10): the free space on the
//! backups' volume, through `statvfs` (decision 2a on #198: `rustix` with only `fs`), and file
//! sizes.

use std::ffi::CString;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::error::StoreError;

/// The bytes an unprivileged writer may still use on the volume holding `path`
/// (`f_bavail × f_frsize`), so root's reserve is never counted. Any error is `Io`, logged
/// with the path and the errno only.
pub(crate) fn free_bytes(path: &Path) -> Result<u64, StoreError> {
    // A C string: `rustix`'s `Path` conversion needs its `std` feature, which is not enabled.
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        tracing::error!(path = %path.display(), "path holds a NUL byte");
        return Err(StoreError::Io);
    };
    match rustix::fs::statvfs(c_path.as_c_str()) {
        Ok(s) => Ok(s.f_bavail.saturating_mul(s.f_frsize)),
        Err(errno) => {
            tracing::error!(path = %path.display(), errno = errno.raw_os_error(), "statvfs failed");
            Err(StoreError::Io)
        }
    }
}

/// The size of `path` in bytes, 0 when it does not exist (a database's `-wal` file).
pub(crate) fn file_len(path: &Path) -> Result<u64, StoreError> {
    match std::fs::metadata(path) {
        Ok(m) => Ok(m.len()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(0),
        Err(e) => {
            tracing::error!(path = %path.display(), error = %e.kind(), "cannot read file size");
            Err(StoreError::Io)
        }
    }
}
