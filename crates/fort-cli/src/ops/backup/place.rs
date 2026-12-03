//! Restore's step 6: create the missing directories, place each archived file with its
//! recorded mode and its owner resolved by name, then rewrite the placed `install.json` so it
//! names what is installed on this host.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;

use fort_config::install_record::{INSTALL_RECORD, InstallRecord};

use super::super::keys::{Ids, fix_meta, io_err, rename_into, sync_dir};
use super::super::sys::{lookup_group, lookup_user};
use super::super::up::UpCtx;
use super::super::up::params::load_record;
use super::BackupError;
use super::disk::{Disk, sync_file, temp_beside};
use super::io::{copy_hashing, create_new, open_nofollow};
use super::journal::Journalled;
use super::manifest::{BackupManifest, DATABASES, FileEntry, allowed_file};
use super::verify::Verified;

/// The ids of each `(owner, group)` pair the manifest names, resolved on this host.
pub(crate) type Owners = BTreeMap<(String, String), Ids>;

/// Resolves every owner and group name; one that does not exist refuses.
pub(crate) fn resolve(ctx: &UpCtx<'_>, m: &BackupManifest) -> Result<Owners, BackupError> {
    let pairs = m
        .dirs
        .iter()
        .map(|d| (d.owner.clone(), d.group.clone()))
        .chain(m.files.iter().map(|f| (f.owner.clone(), f.group.clone())));
    let mut out = Owners::new();
    for (owner, group) in pairs {
        if out.contains_key(&(owner.clone(), group.clone())) {
            continue;
        }
        let missing = |n: &str| BackupError::Refused(format!("account {n} does not exist here"));
        let uid = lookup_user(ctx.sys, &owner)?
            .ok_or_else(|| missing(&owner))?
            .uid;
        let gid = lookup_group(ctx.sys, &group)?.ok_or_else(|| missing(&group))?;
        out.insert((owner, group), Ids { uid, gid });
    }
    Ok(out)
}

fn ids(owners: &Owners, owner: &str, group: &str) -> Result<Ids, BackupError> {
    owners
        .get(&(owner.to_owned(), group.to_owned()))
        .copied()
        .ok_or_else(|| BackupError::Failed(format!("no ids for {owner}:{group}")))
}

/// Refuses while a `-wal` or `-shm` sits beside a database target.
pub(crate) fn check_sidecars(ctx: &UpCtx<'_>) -> Result<(), BackupError> {
    for db in DATABASES {
        for side in ["-wal", "-shm"] {
            let p = ctx.layout.path(&format!("{db}{side}"));
            if fs::symlink_metadata(&p).is_ok() {
                return Err(BackupError::Failed(format!(
                    "{db}{side} appeared beside its database; it is never replayed over a backup"
                )));
            }
        }
    }
    Ok(())
}

/// Refuses when any directory on the way to a restore target is a symlink or not a directory:
/// moving and placing through a symlinked directory would act on files outside Fort's paths.
/// Checked before anything stops, and again after the stop.
pub(crate) fn check_target_dirs(ctx: &UpCtx<'_>, m: &BackupManifest) -> Result<(), BackupError> {
    let paths = m.dirs.iter().map(|d| (d.path.as_str(), true));
    let files = m.files.iter().map(|f| (f.path.as_str(), false));
    for (abs, is_dir) in paths.chain(files) {
        let mut parts: Vec<&str> = abs.split('/').filter(|p| !p.is_empty()).collect();
        if !is_dir {
            parts.pop();
        }
        let mut at = String::new();
        for part in parts {
            at.push('/');
            at.push_str(part);
            match fs::symlink_metadata(ctx.layout.path(&at)) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
                    return Err(BackupError::Refused(format!(
                        "{at} is not a plain directory (a symlink or a file); nothing was changed"
                    )));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(io_err(&ctx.layout.path(&at))(e).into()),
            }
        }
    }
    Ok(())
}

/// Creates each missing directory with its recorded mode and owner, journalled first.
pub(crate) fn create_dirs(
    ctx: &UpCtx<'_>,
    m: &BackupManifest,
    owners: &Owners,
    jr: &mut Journalled,
) -> Result<(), BackupError> {
    for d in &m.dirs {
        let p = ctx.layout.path(&d.path);
        match fs::symlink_metadata(&p) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => continue,
            Ok(_) => {
                return Err(BackupError::Refused(format!(
                    "{} is not a plain directory",
                    d.path
                )));
            }
            Err(_) => {}
        }
        jr.j.created_dirs.push(d.path.clone());
        jr.save()?;
        DirBuilder::new()
            .mode(d.mode & 0o700)
            .create(&p)
            .map_err(io_err(&p))?;
        fix_meta(&p, ids(owners, &d.owner, &d.group)?, d.mode)?;
        if let Some(parent) = p.parent() {
            sync_dir(parent)?;
        }
    }
    Ok(())
}

/// A copy of `from` at a temp name beside `to`, owner and mode set before any byte.
fn copy_as(from: &Path, to: &Path, who: Ids, mode: u32) -> Result<std::path::PathBuf, BackupError> {
    let tmp = temp_beside(to)?;
    let done = (|| {
        let mut dst = create_new(&tmp, 0o600)?;
        std::os::unix::fs::fchown(&dst, Some(who.uid), Some(who.gid)).map_err(io_err(&tmp))?;
        copy_hashing(&mut open_nofollow(from)?, &mut dst)
            .and_then(|_| dst.sync_all())
            .map_err(io_err(&tmp))?;
        fix_meta(&tmp, who, mode)?;
        Ok::<(), BackupError>(())
    })();
    if let Err(e) = done {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(tmp)
}

/// Places one file: a rename from the extraction directory when both are on one filesystem,
/// else a copy beside the target renamed into place.
fn place(
    ctx: &UpCtx<'_>,
    disk: &dyn Disk,
    v: &Verified,
    f: &FileEntry,
    who: Ids,
) -> Result<(), BackupError> {
    let (src, dst) = (v.extracted(&f.path), ctx.layout.path(&f.path));
    let dir = dst.parent().unwrap_or(&dst);
    if fs::symlink_metadata(&dst).is_ok() {
        return Err(BackupError::Failed(format!("{} reappeared", f.path)));
    }
    let staged = if disk.device(&src)? == disk.device(dir)? {
        fix_meta(&src, who, f.mode)?;
        sync_file(&src)?;
        src
    } else {
        copy_as(&src, &dst, who, f.mode)?
    };
    if let Err(e) = disk.place(&staged, &dst) {
        if staged != v.extracted(&f.path) {
            let _ = fs::remove_file(&staged);
        }
        return Err(io_err(&dst)(e).into());
    }
    Ok(sync_dir(dir)?)
}

/// Places every file of the archive, each journalled before it is placed.
pub(crate) fn place_all(
    ctx: &UpCtx<'_>,
    disk: &dyn Disk,
    v: &Verified,
    owners: &Owners,
    jr: &mut Journalled,
) -> Result<(), BackupError> {
    for f in &v.manifest.files {
        jr.j.placed.push(f.path.clone());
        jr.save()?;
        place(ctx, disk, v, f, ids(owners, &f.owner, &f.group)?)?;
    }
    Ok(())
}

/// Rewrites the placed `install.json`: versions, `previous` and the entries of `rendered` for
/// anything outside the backup (binaries, units) come from this host's record before the
/// restore; the config entries stay the archive's.
pub(crate) fn rewrite_install(
    ctx: &UpCtx<'_>,
    v: &Verified,
    host: &InstallRecord,
    owners: &Owners,
) -> Result<(), BackupError> {
    let placed = load_record(&ctx.layout)?.ok_or(BackupError::NotInstalled)?;
    let mut rendered: BTreeMap<String, String> = placed
        .rendered
        .into_iter()
        .filter(|(k, _)| allowed_file(k))
        .collect();
    rendered.extend(
        host.rendered
            .iter()
            .filter(|(k, _)| !allowed_file(k))
            .map(|(k, h)| (k.clone(), h.clone())),
    );
    let merged = InstallRecord {
        fort_version: host.fort_version.clone(),
        openshell_version: host.openshell_version.clone(),
        previous: host.previous.clone(),
        rendered,
        ..placed
    };
    let entry = v
        .manifest
        .file(INSTALL_RECORD)
        .ok_or(BackupError::NotInstalled)?;
    let json = merged
        .to_json()
        .map_err(|_| BackupError::Failed("install.json cannot be written".into()))?;
    let who = ids(owners, &entry.owner, &entry.group)?;
    Ok(rename_into(
        &ctx.layout.path(INSTALL_RECORD),
        json.as_bytes(),
        who,
        entry.mode,
    )?)
}
