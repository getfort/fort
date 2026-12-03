//! Reading and fixing existing key files without following a symlink (SPA-338, M15c review):
//! each file is opened once with `O_NOFOLLOW`, and everything after the check is done on that
//! handle, so a path swapped for a link in between is never read or changed.

use std::fs::{File, OpenOptions, Permissions};
use std::io::Read as _;
use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::Path;

use zeroize::Zeroizing;

use super::keys::{Ids, OpsError, existing, io_err};
use super::oflag::{ELOOP, O_NOFOLLOW, O_NONBLOCK};

// Tests only: runs between each function's check of the file and its read or change of it, so
// a test can swap the path for a symlink at exactly that point.
#[cfg(test)]
pub(crate) type Hook = Box<dyn Fn(&Path)>;

#[cfg(test)]
thread_local! {
    pub(crate) static AFTER_CHECK: std::cell::RefCell<Option<Hook>> =
        const { std::cell::RefCell::new(None) };
}

fn after_check(path: &Path) {
    #[cfg(test)]
    AFTER_CHECK.with(|hook| {
        if let Some(f) = hook.borrow().as_ref() {
            f(path);
        }
    });
    #[cfg(not(test))]
    let _ = path;
}

/// Opens `path` read-only without following a symlink at the last component and without
/// blocking on a FIFO. `Ok(None)` if absent; a symlink (dangling or not) is `refused`.
fn open_nofollow(path: &Path, refused: &'static str) -> Result<Option<File>, OpsError> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
    {
        Ok(file) => Ok(Some(file)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if e.raw_os_error() == Some(ELOOP) => Err(existing(path, refused)),
        Err(e) => Err(io_err(path)(e)),
    }
}

/// Reads an existing key file, refusing anything but a regular file; `None` if absent.
pub(crate) fn read_existing(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, OpsError> {
    let Some(mut file) = open_nofollow(path, "not a regular file")? else {
        return Ok(None);
    };
    if !file.metadata().map_err(io_err(path))?.file_type().is_file() {
        return Err(existing(path, "not a regular file"));
    }
    after_check(path);
    let mut bytes = Zeroizing::new(Vec::new());
    file.read_to_end(&mut bytes).map_err(io_err(path))?;
    Ok(Some(bytes))
}

/// Whether an existing file or directory has another owner, group or mode than `ids` and `mode`
/// (what [`fix_meta`] would change), reading only. Anything unreadable counts as right: the
/// real run refuses it.
pub(crate) fn meta_differs(path: &Path, ids: Ids, mode: u32) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| {
        (m.file_type().is_file() || m.file_type().is_dir())
            && ((m.uid(), m.gid()) != (ids.uid, ids.gid) || m.mode() & 0o7777 != mode)
    })
}

/// Sets the owner, then the mode, of an existing file or directory; true if either changed.
/// Both changes are made on the opened handle (`fchown`, `fchmod`), never by path.
pub(crate) fn fix_meta(path: &Path, ids: Ids, mode: u32) -> Result<bool, OpsError> {
    let file = open_nofollow(path, "is a symlink")?
        .ok_or_else(|| io_err(path)(std::io::Error::from(std::io::ErrorKind::NotFound)))?;
    let meta = file.metadata().map_err(io_err(path))?;
    let kind = meta.file_type();
    if !(kind.is_file() || kind.is_dir()) {
        return Err(existing(path, "not a regular file or directory"));
    }
    after_check(path);
    let mut changed = false;
    if (meta.uid(), meta.gid()) != (ids.uid, ids.gid) {
        std::os::unix::fs::fchown(&file, Some(ids.uid), Some(ids.gid)).map_err(io_err(path))?;
        changed = true;
    }
    if meta.mode() & 0o7777 != mode {
        file.set_permissions(Permissions::from_mode(mode))
            .map_err(io_err(path))?;
        changed = true;
    }
    Ok(changed)
}
