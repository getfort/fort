//! File primitives of `backup`, `verify` and `restore`: a private directory removed on drop,
//! hashing copies, `O_NOFOLLOW` opens and `create_new` files.

use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{
    DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt,
};
use std::path::{Path, PathBuf};

use fort_core::ledger::ts;
use fort_core::time::TimestampMs;
use sha2::{Digest as _, Sha256};

use super::super::keys::{Ids, OpsError, fix_meta, hex, io_err};
use super::super::sys::lookup_user;
use super::super::up::UpCtx;
use super::{BACKUP_DIR, BackupError};

/// A root-only 0700 directory, removed with everything in it when dropped.
#[derive(Debug)]
pub struct PrivateDir {
    path: PathBuf,
    uid: u32,
}

impl PrivateDir {
    /// Creates `<parent>/<prefix>-<random>` with mode 0700; it must not exist.
    pub fn create(parent: &Path, prefix: &str) -> Result<Self, BackupError> {
        let suffix = getrandom::u64().map_err(|_| OpsError::Random)?;
        let path = parent.join(format!("{prefix}-{suffix:016x}"));
        DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(io_err(&path))?;
        let mut made = Self { path, uid: 0 };
        fs::set_permissions(&made.path, Permissions::from_mode(0o700))
            .map_err(io_err(&made.path))?;
        made.uid = fs::symlink_metadata(&made.path)
            .map_err(io_err(&made.path))?
            .uid();
        Ok(made)
    }

    /// The directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Refuses unless it is still a directory with mode 0700 and the owner it was created with
    /// (the effective uid of this process).
    pub fn check_private(&self) -> Result<(), BackupError> {
        let m = fs::symlink_metadata(&self.path).map_err(io_err(&self.path))?;
        if m.is_dir() && m.mode() & 0o7777 == 0o700 && m.uid() == self.uid {
            Ok(())
        } else {
            Err(BackupError::Refused(format!(
                "{} is no longer private (mode 0700, owned by this user)",
                self.path.display()
            )))
        }
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Lowercase hex SHA-256 of `path`'s bytes.
pub(crate) fn sha256_file(path: &Path) -> std::io::Result<String> {
    copy_hashing(&mut File::open(path)?, &mut std::io::sink())
}

/// Copies `src` to `dst`, returning the SHA-256 of the bytes copied.
pub(crate) fn copy_hashing(src: &mut dyn Read, dst: &mut dyn Write) -> std::io::Result<String> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => return Ok(hex(&h.finalize())),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let chunk = buf.get(..n).unwrap_or_default();
        h.update(chunk);
        dst.write_all(chunk)?;
    }
}

/// A writer that counts what passes through it.
struct Counting<'a> {
    inner: &'a mut dyn Write,
    bytes: u64,
}

impl Write for Counting<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// [`copy_hashing`] of exactly `size` bytes, which the caller budgeted for. It reads at most one
/// byte more, so a source another process keeps appending to cannot outgrow the budget, and
/// refuses a source that is not `size` bytes long ("changed while it was being copied").
pub(crate) fn copy_hashing_exactly(
    src: &mut dyn Read,
    dst: &mut dyn Write,
    size: u64,
) -> Result<String, BackupError> {
    let mut bounded = src.take(size.saturating_add(1));
    let mut counted = Counting {
        inner: dst,
        bytes: 0,
    };
    let sha = copy_hashing(&mut bounded, &mut counted).map_err(|e| {
        BackupError::Refused(format!(
            "copying the archive failed: {e}; nothing was changed"
        ))
    })?;
    if counted.bytes == size {
        Ok(sha)
    } else {
        Err(BackupError::Refused(
            "the archive changed size while it was being copied; nothing was changed".into(),
        ))
    }
}

/// Opens `path` for reading without following a final symlink and without blocking on a FIFO,
/// refusing anything but a regular file.
pub(crate) fn open_nofollow(path: &Path) -> Result<File, BackupError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(crate::ops::oflag::O_NOFOLLOW | crate::ops::oflag::O_NONBLOCK)
        .open(path)
        .map_err(io_err(path))?;
    if file.metadata().map_err(io_err(path))?.is_file() {
        Ok(file)
    } else {
        Err(BackupError::Refused(format!(
            "{} is not a regular file",
            path.display()
        )))
    }
}

/// A new file `path` with `mode` (0600 or tighter), failing if it exists.
pub(crate) fn create_new(path: &Path, mode: u32) -> Result<File, BackupError> {
    let f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(crate::ops::oflag::O_NOFOLLOW)
        .open(path)
        .map_err(io_err(path))?;
    f.set_permissions(Permissions::from_mode(mode))
        .map_err(io_err(path))?;
    Ok(f)
}

/// `20261104T123456Z` for `t`.
pub(crate) fn compact_ts(t: TimestampMs) -> Result<String, BackupError> {
    let text =
        ts::format(t).map_err(|_| BackupError::Failed("the clock is out of range".into()))?;
    let whole = text.split('.').next().unwrap_or_default();
    Ok(whole.replace(['-', ':'], "") + "Z")
}

/// `path` without its leading `/`, for a place below a staging or extraction directory.
pub(crate) fn rel(path: &str) -> &str {
    path.trim_start_matches('/')
}

/// The ids of `root` on this host.
pub(crate) fn root_ids(ctx: &UpCtx<'_>) -> Result<Ids, BackupError> {
    lookup_user(ctx.sys, "root")?.ok_or_else(|| BackupError::Refused("no root user".into()))
}

/// `/var/backups/fort` under the layout, created 0700 when missing; never a symlink.
pub(crate) fn backups_dir(ctx: &UpCtx<'_>) -> Result<PathBuf, BackupError> {
    let dir = ctx.layout.path(BACKUP_DIR);
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() => {
            trusted(&m, root_ids(ctx)?.uid, BACKUP_DIR)?;
            Ok(dir)
        }
        Ok(_) => Err(BackupError::Refused(format!(
            "{BACKUP_DIR} is not a directory"
        ))),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(0o700)
                .create(&dir)
                .map_err(io_err(&dir))?;
            fix_meta(&dir, root_ids(ctx)?, 0o700)?;
            Ok(dir)
        }
        Err(e) => Err(io_err(&dir)(e).into()),
    }
}

/// Refuses a backup directory or journal that someone but root could have written: it must be
/// owned by root and not group- or world-writable.
pub(crate) fn trusted(m: &fs::Metadata, root_uid: u32, what: &str) -> Result<(), BackupError> {
    if m.uid() == root_uid && m.mode() & 0o022 == 0 {
        Ok(())
    } else {
        Err(BackupError::Refused(format!(
            "{what} is not owned by root or is writable by others; nothing was changed"
        )))
    }
}

/// Removes the `.staging-*` and `.verify-*` directories an interrupted run left in `dir`. The
/// caller holds the lifecycle lock, so none is in use.
pub(crate) fn sweep(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let ours = name.starts_with(".staging-") || name.starts_with(".verify-");
        if ours && fs::symlink_metadata(e.path()).is_ok_and(|m| m.is_dir()) {
            let _ = fs::remove_dir_all(e.path());
        }
    }
}

/// The free space every backup, verify and restore leaves: the larger of 64 MiB and the
/// ledger's `critical_free_bytes` (below which fortd denies, LED-019), plus 16 MiB of slack.
/// `critical_free_bytes` is the larger of `fortd.toml`'s value (or the default) and every
/// `FORT_LEDGER_CRITICAL_FREE_BYTES` in fortd's unit environment, so an override the daemon
/// honours is never under-reserved. A value that is not a number refuses.
pub(crate) fn headroom(ctx: &UpCtx<'_>) -> Result<u64, BackupError> {
    let text = fs::read_to_string(ctx.layout.path("/etc/fort/fortd.toml")).unwrap_or_default();
    let set = text.parse::<toml::Table>().ok().and_then(|t| {
        let v = t.get("ledger")?.get("critical_free_bytes")?.as_integer()?;
        u64::try_from(v).ok()
    });
    let mut critical =
        set.unwrap_or(fort_config::ledger::LedgerConfig::default().critical_free_bytes);
    for (key, value) in super::layout::unit_env(ctx, "fortd.service")? {
        if key == "FORT_LEDGER_CRITICAL_FREE_BYTES" {
            let bytes = value.parse::<u64>().map_err(|_| {
                BackupError::Refused(
                    "fortd.service's FORT_LEDGER_CRITICAL_FREE_BYTES is not a number".into(),
                )
            })?;
            critical = critical.max(bytes);
        }
    }
    Ok(critical.max(64 << 20).saturating_add(16 << 20))
}

/// `path` as UTF-8, for a `tar` argument.
pub(crate) fn utf8(path: &Path) -> Result<&str, BackupError> {
    path.to_str()
        .ok_or_else(|| BackupError::Refused(format!("{} is not UTF-8", path.display())))
}

#[cfg(test)]
#[path = "io_tests.rs"]
mod tests;
