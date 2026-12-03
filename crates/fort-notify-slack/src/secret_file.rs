//! Reading a key or token file as SEC-001/SEC-005 require: a regular file (no symlink, FIFO or
//! device, which could also block start-up), owned by the daemon's user, with no access for
//! group or others, the same file when opened as when checked, and at most `max` bytes, into
//! a buffer wiped on drop.

use std::fs::File;
use std::io::Read as _;
use std::os::fd::OwnedFd;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use zeroize::Zeroizing;

/// The file's identity, to tell hard links apart from copies (SEC-010).
pub(crate) fn identity(path: &Path) -> Option<(u64, u64)> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// The uid this process runs as (a fresh pipe is owned by it; no `unsafe` needed).
fn current_uid() -> Option<u32> {
    let (read, _write) = std::io::pipe().ok()?;
    File::from(OwnedFd::from(read))
        .metadata()
        .ok()
        .map(|m| m.uid())
}

/// Opens `path` for reading without following a symlink (`O_NOFOLLOW`) or waiting on a FIFO
/// (`O_NONBLOCK`), so a file swapped in after the check is refused at once rather than read or
/// waited on; the caller checks the open file again.
fn open_checked(path: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

/// The file's bytes, or why it may not be used (never its contents).
pub(crate) fn read(path: &Path, max: usize) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let before = std::fs::symlink_metadata(path).map_err(|_| "cannot be read")?;
    if !before.file_type().is_file() {
        return Err("is not a regular file");
    }
    let file = open_checked(path).map_err(|_| "cannot be read")?;
    let m = file.metadata().map_err(|_| "cannot be read")?;
    if !m.file_type().is_file() {
        return Err("is not a regular file");
    }
    if (m.dev(), m.ino()) != (before.dev(), before.ino()) {
        return Err("changed while being opened");
    }
    if Some(m.uid()) != current_uid() {
        return Err("is not owned by the daemon user");
    }
    if m.mode() & 0o077 != 0 {
        return Err("must be mode 0600");
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(max + 1));
    file.take(max as u64 + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "cannot be read")?;
    if buf.len() > max {
        return Err("is too large");
    }
    Ok(buf)
}

#[cfg(test)]
#[path = "secret_file_tests.rs"]
mod tests;
