//! The filesystem facts and moves `verify` and `restore` depend on, behind [`Disk`] so tests can
//! put paths on separate filesystems, shrink free space or fail one placement. A move is a
//! `rename` on one filesystem, else a copy (owner and mode kept, `fsync`ed, renamed into
//! place) followed by an unlink: either way the destination is complete or absent.

use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::super::keys::{OpsError, io_err, sync_dir};
use super::super::sys::{Cmd, Sys, bin, must};
use super::BackupError;
use super::io::{copy_hashing, create_new, open_nofollow, utf8};

/// What `verify` and `restore` ask of the filesystems.
pub trait Disk: Send + Sync {
    /// The filesystem (device id) of `path`, or of its nearest existing ancestor.
    fn device(&self, path: &Path) -> Result<u64, BackupError>;
    /// Free bytes on the filesystem of `path` (or its nearest existing ancestor).
    fn free(&self, path: &Path) -> Result<u64, BackupError>;
    /// The filesystem type of `path` (or its nearest existing ancestor): `ext4`, `xfs`, `tmpfs`.
    fn fs_type(&self, path: &Path) -> Result<String, BackupError>;
    /// Renames `from` to `to` on one filesystem (a journalled move).
    fn rename(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        fs::rename(from, to)
    }
    /// Renames a prepared file onto its target (one placement).
    fn place(&self, from: &Path, to: &Path) -> std::io::Result<()> {
        fs::rename(from, to)
    }
    /// `fsync`s a directory, so the links in it survive a power loss.
    fn sync_dir(&self, dir: &Path) -> Result<(), BackupError> {
        Ok(sync_dir(dir)?)
    }
    /// Removes the source of a finished cross-filesystem copy.
    fn unlink(&self, path: &Path) -> std::io::Result<()> {
        fs::remove_file(path)
    }
}

/// The real filesystems: device ids from `stat`, free space from `df` through [`Sys`].
pub struct HostDisk<'a> {
    /// The host.
    pub sys: &'a dyn Sys,
}

/// `path`, or its nearest ancestor that exists.
pub fn existing(path: &Path) -> PathBuf {
    let mut p = path.to_path_buf();
    while fs::symlink_metadata(&p).is_err() {
        if !p.pop() {
            return PathBuf::from("/");
        }
    }
    p
}

impl Disk for HostDisk<'_> {
    fn device(&self, path: &Path) -> Result<u64, BackupError> {
        let p = existing(path);
        Ok(fs::symlink_metadata(&p).map_err(io_err(&p))?.dev())
    }

    fn free(&self, path: &Path) -> Result<u64, BackupError> {
        let p = existing(path);
        let out = must(
            self.sys,
            &Cmd::read(bin::DF, &["-B1", "--output=avail", utf8(&p)?]),
        )?;
        out.stdout
            .lines()
            .nth(1)
            .and_then(|l| l.trim().parse().ok())
            .ok_or_else(|| BackupError::Failed("df printed output that cannot be read".into()))
    }

    fn fs_type(&self, path: &Path) -> Result<String, BackupError> {
        let p = existing(path);
        let out = must(
            self.sys,
            &Cmd::read(bin::DF, &["--output=fstype", utf8(&p)?]),
        )?;
        out.stdout
            .lines()
            .nth(1)
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .ok_or_else(|| BackupError::Failed("df printed output that cannot be read".into()))
    }
}

/// How one journalled move is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum How {
    /// `rename` (one filesystem).
    Rename,
    /// Copy, `fsync`, rename into place, then unlink the source.
    Copy,
}

/// [`How::Rename`] when `from` and the directory of `to` share a filesystem.
pub fn how(disk: &dyn Disk, from: &Path, to: &Path) -> Result<How, BackupError> {
    let dir = to.parent().unwrap_or(to);
    Ok(if disk.device(from)? == disk.device(dir)? {
        How::Rename
    } else {
        How::Copy
    })
}

/// A fresh temp name beside `path`.
pub fn temp_beside(path: &Path) -> Result<PathBuf, BackupError> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let suffix = getrandom::u64().map_err(|_| OpsError::Random)?;
    Ok(path.with_file_name(format!(".{name}.tmp-{suffix:016x}")))
}

fn parent(path: &Path) -> &Path {
    path.parent().unwrap_or(path)
}

/// Copies `from` to a temp file beside `to` with `from`'s owner and mode, `fsync`s it and
/// renames it to `to`.
pub fn copy_into(from: &Path, to: &Path) -> Result<(), BackupError> {
    let mut src = open_nofollow(from)?;
    let meta = src.metadata().map_err(io_err(from))?;
    let tmp = temp_beside(to)?;
    let done = (|| {
        let mut dst = create_new(&tmp, 0o600)?;
        std::os::unix::fs::fchown(&dst, Some(meta.uid()), Some(meta.gid()))
            .map_err(io_err(&tmp))?;
        copy_hashing(&mut src, &mut dst)
            .and_then(|_| {
                use std::os::unix::fs::PermissionsExt as _;
                dst.set_permissions(fs::Permissions::from_mode(meta.mode() & 0o7777))
            })
            .and_then(|()| dst.sync_all())
            .map_err(io_err(&tmp))?;
        fs::rename(&tmp, to).map_err(io_err(to))?;
        Ok::<(), BackupError>(())
    })();
    if done.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    done?;
    Ok(sync_dir(parent(to))?)
}

/// Moves `from` to `to` as `how` says; `to` must not exist.
pub fn move_file(disk: &dyn Disk, from: &Path, to: &Path, how: How) -> Result<(), BackupError> {
    if fs::symlink_metadata(to).is_ok() {
        return Err(BackupError::Failed(format!(
            "{} already exists",
            to.display()
        )));
    }
    match how {
        How::Rename => match disk.rename(from, to) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::CrossesDevices => {
                return move_file(disk, from, to, How::Copy);
            }
            Err(e) => return Err(io_err(from)(e).into()),
        },
        How::Copy => {
            copy_into(from, to)?;
            disk.unlink(from).map_err(io_err(from))?;
        }
    }
    sync_dir(parent(to))?;
    Ok(sync_dir(parent(from))?)
}

/// Creates `dir` and its missing parents, `fsync`ing the parent of each one it creates, so no
/// recovery directory can vanish after the files moved into it.
pub fn make_dirs(disk: &dyn Disk, dir: &Path) -> Result<(), BackupError> {
    let missing: Vec<&Path> = dir
        .ancestors()
        .take_while(|p| fs::symlink_metadata(p).is_err())
        .collect();
    for d in missing.into_iter().rev() {
        fs::create_dir(d).map_err(io_err(d))?;
        disk.sync_dir(parent(d))?;
    }
    Ok(())
}

/// `(size, SHA-256)` of a regular file.
fn fingerprint(path: &Path) -> Result<(u64, String), BackupError> {
    let mut f = open_nofollow(path)?;
    let len = f.metadata().map_err(io_err(path))?.len();
    let sha = copy_hashing(&mut f, &mut std::io::sink()).map_err(io_err(path))?;
    Ok((len, sha))
}

/// Finishes a copy-move interrupted after `to` was published but before `from` was unlinked:
/// when `to` has `from`'s size and SHA-256, `to` and its directory entry are made durable (the
/// interrupted run may have died before its own `fsync`s), and only then is `from` unlinked. Two
/// files that differ are both left as they are and refuse, so nothing is lost.
pub fn finish_copy(disk: &dyn Disk, from: &Path, to: &Path) -> Result<(), BackupError> {
    if fingerprint(from)? != fingerprint(to)? {
        return Err(BackupError::Failed(format!(
            "{} and {} both exist and differ; both are left as they are",
            from.display(),
            to.display()
        )));
    }
    // The copy that outlives `from` must be on disk, with its name, before `from` goes.
    sync_file(to)?;
    disk.sync_dir(parent(to))?;
    disk.unlink(from).map_err(io_err(from))?;
    disk.sync_dir(parent(from))
}

/// `fsync`s an existing file.
pub fn sync_file(path: &Path) -> Result<(), BackupError> {
    Ok(File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(io_err(path))?)
}
