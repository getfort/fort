//! The directory of the interceptor sockets (design/07 §3.10, design/11 §3.3, R39): `fortd`
//! creates it with the owner, group and mode design/11 lists, and refuses an existing one that
//! differs. A refusal is a host-setup fault a restart cannot fix, so it names the rule that
//! failed with a fixed word (never anything read from the path) and changes nothing.
//!
//! `fortd` runs as `fort`, without capabilities. That is enough: the directory it creates is its
//! own, and an owner may give a directory to a group it belongs to (`SupplementaryGroups=`
//! `fort-icp`).

use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _, chown};
use std::path::Path;

use super::InterceptorStartError;

/// The mode design/11 §3.3 gives `/run/fort/icp`, exactly: the gateway user, in the group, has to
/// get in, and nobody else does.
pub(crate) const MODE: u32 = 0o750;

/// Called between the steps of creating a directory; production passes [`Hooks::NONE`]. The tests
/// look at the directory in between: that it did not start in the requested group, and that group
/// access opens only after the group is right.
pub(crate) struct Hooks<'a> {
    /// After the directory exists (mode `0700`), before its group is set.
    pub(crate) after_create: &'a dyn Fn(),
    /// After its group is set, before its mode opens to the group.
    pub(crate) after_group: &'a dyn Fn(),
}

impl Hooks<'_> {
    /// Nothing between the steps.
    pub(crate) const NONE: Hooks<'static> = Hooks {
        after_create: &|| {},
        after_group: &|| {},
    };
}

fn refuse(dir: &Path, reason: &'static str) -> InterceptorStartError {
    InterceptorStartError::SocketDir {
        path: dir.to_owned(),
        reason,
    }
}

/// This process's own uid: the owner of a pipe it creates. `std` has no `geteuid` and `nix` is
/// reserved to other crates (ARC-017), as `fortd`'s own `effective_uid` does.
fn own_uid() -> io::Result<u32> {
    let (read, _write) = io::pipe()?;
    Ok(File::from(OwnedFd::from(read)).metadata()?.uid())
}

/// An existing directory is exactly what design/11 says, or the first thing that is not.
fn check(dir: &Path, meta: &Metadata, gid: u32) -> Result<(), InterceptorStartError> {
    if !meta.file_type().is_dir() {
        return Err(refuse(dir, "not_a_directory"));
    }
    match own_uid() {
        Ok(me) if me == meta.uid() => {}
        _ => return Err(refuse(dir, "owner")),
    }
    if meta.gid() != gid {
        return Err(refuse(dir, "group"));
    }
    if meta.permissions().mode() & 0o7777 != MODE {
        return Err(refuse(dir, "mode"));
    }
    Ok(())
}

fn look(dir: &Path) -> io::Result<Option<Metadata>> {
    match fs::symlink_metadata(dir) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Refuses an existing `dir` that is not as design/11 says, and passes a missing one; creates
/// nothing. `spawn` runs it on every socket directory before it creates any.
pub(crate) fn validate(dir: &Path, gid: u32) -> Result<(), InterceptorStartError> {
    match look(dir) {
        Ok(Some(m)) => check(dir, &m, gid),
        Ok(None) => Ok(()),
        Err(_) => Err(refuse(dir, "unreadable")),
    }
}

/// Makes `dir` if it is missing (its parent is systemd's, not ours: a missing parent is an
/// error), and checks it either way.
pub(crate) fn prepare(dir: &Path, gid: u32) -> Result<(), InterceptorStartError> {
    prepare_with(dir, gid, &Hooks::NONE)
}

pub(crate) fn prepare_with(
    dir: &Path,
    gid: u32,
    hooks: &Hooks<'_>,
) -> Result<(), InterceptorStartError> {
    match look(dir) {
        Ok(Some(m)) => check(dir, &m, gid),
        Ok(None) => create(dir, gid, hooks),
        Err(_) => Err(refuse(dir, "unreadable")),
    }
}

/// Creates `dir` closed (`0700`), gives it to `gid`, then opens it to the group (`0750`): group
/// access never exists before the group is right. A step that fails removes what was made, so a
/// refused start does not leave a directory the next start would refuse for its mode.
fn create(dir: &Path, gid: u32, hooks: &Hooks<'_>) -> Result<(), InterceptorStartError> {
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => return Err(refuse(dir, "parent_missing")),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => return validate(dir, gid),
        Err(_) => return Err(refuse(dir, "cannot_create")),
    }
    let made = (|| {
        (hooks.after_create)();
        chown(dir, None, Some(gid)).map_err(|_| refuse(dir, "group"))?;
        (hooks.after_group)();
        fs::set_permissions(dir, Permissions::from_mode(MODE)).map_err(|_| refuse(dir, "mode"))?;
        let meta = fs::symlink_metadata(dir).map_err(|_| refuse(dir, "unreadable"))?;
        check(dir, &meta, gid)
    })();
    if made.is_err() {
        let _ = fs::remove_dir(dir);
    }
    made
}

#[cfg(test)]
#[path = "dir_tests.rs"]
mod tests;
