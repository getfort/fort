//! `fort backup verify <file>` (design/11 §3.15.4, D10): the archive is first copied into a
//! root-only 0700 directory, hashing as it goes (that hash is what restore records, and only the
//! copy is read again). Its listing is pre-scanned before anything is created; it is extracted
//! into a child of that directory, which must still be private afterwards; then every file is
//! checked against `MANIFEST.json` and the databases' own checks run. Nothing outside the
//! temporary directory changes.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};

use fort_store::StoreError;
use fort_store::sqlite::files::{Check, check_file};

use super::super::archive::{self, MemberKind, list_args, normal_name, parse_listing};
use super::super::keys::io_err;
use super::super::sys::{Cmd, Sys, bin, must};
use super::super::up::UpCtx;
use super::disk::{Disk, HostDisk};
use super::io::{
    PrivateDir, backups_dir, copy_hashing, copy_hashing_exactly, create_new, headroom,
    open_nofollow, rel, sweep, utf8,
};
use super::manifest::{
    BackupManifest, DATABASES, FILES, LEDGER_DB, MANIFEST, ManifestError, check_tree,
};
use super::{BACKUP_DIR, BackupError};

/// A verified archive, extracted. Its directory is removed when this is dropped.
#[derive(Debug)]
pub struct Verified {
    /// The private directory: `x/` holds the extracted tree.
    pub dir: PrivateDir,
    /// The checked manifest.
    pub manifest: BackupManifest,
    /// The SHA-256 of the archive bytes that were checked.
    pub archive_sha256: String,
}

impl Verified {
    /// Where the archive's copy of `abs` was extracted.
    pub fn extracted(&self, abs: &str) -> PathBuf {
        self.dir.path().join("x").join(rel(abs))
    }
}

/// An archive copied privately and extracted, not yet checked.
#[derive(Debug)]
pub struct Unpacked {
    /// The private directory (`archive.tar.zst` and `x/`).
    pub dir: PrivateDir,
    /// The SHA-256 of the copied bytes.
    pub archive_sha256: String,
}

fn refused(why: &str) -> BackupError {
    BackupError::Refused(format!("the archive is refused: {why}"))
}

/// What extracting `total` bytes in `count` members needs free: the bytes, a block per member,
/// and the headroom.
fn extraction_need(total: u64, count: u64, headroom: u64) -> u64 {
    total
        .saturating_add(headroom)
        .saturating_add(BLOCK.saturating_mul(count))
}

/// The listing checks: only regular files and directories, normal relative names, no duplicate,
/// and room on `tmp`'s filesystem for the members, a block each and the headroom. Returns the
/// total size.
fn prescan(
    sys: &dyn Sys,
    disk: &dyn Disk,
    archive: &Path,
    tmp: &Path,
    headroom: u64,
) -> Result<u64, BackupError> {
    let size = fs::metadata(archive).map_err(io_err(archive))?.len();
    let args = list_args(utf8(archive)?);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let out = must(
        sys,
        &Cmd::with_deadline(bin::TAR, &args, archive::deadline(size)),
    )?;
    let members = parse_listing(&out.stdout).map_err(|e| refused(&e.to_string()))?;
    let count = u64::try_from(members.len()).unwrap_or(u64::MAX);
    let (mut seen, mut total) = (BTreeSet::new(), 0u64);
    for m in members {
        if let MemberKind::Other(_) = m.kind {
            return Err(refused("it holds a link, device, FIFO or socket"));
        }
        let name = normal_name(&m.name).ok_or_else(|| refused("a member name is not normal"))?;
        if !seen.insert(name) {
            return Err(refused("a member is listed twice"));
        }
        total = total.saturating_add(m.size);
    }
    // Extraction keeps the same headroom as the private copy, plus a block per member for the
    // filesystem's own overhead.
    let need = extraction_need(total, count, headroom);
    let free = disk.free(tmp)?;
    if need > free {
        return Err(BackupError::Space {
            path: tmp.to_path_buf(),
            need,
            free,
        });
    }
    Ok(total)
}

/// Pre-scans `archive`, then extracts it into `<tmp>/x`; `tmp` must still be private after.
fn extract(
    sys: &dyn Sys,
    disk: &dyn Disk,
    archive: &Path,
    tmp: &PrivateDir,
    headroom: u64,
) -> Result<(), BackupError> {
    let total = prescan(sys, disk, archive, tmp.path(), headroom)?;
    let x = tmp.path().join("x");
    DirBuilder::new()
        .mode(0o700)
        .create(&x)
        .map_err(io_err(&x))?;
    let args = [
        "--zstd",
        "-xf",
        utf8(archive)?,
        "-C",
        utf8(&x)?,
        "--no-same-owner",
        "--no-same-permissions",
        "--no-overwrite-dir",
    ];
    let deadline = archive::deadline(total);
    must(sys, &Cmd::with_deadline(bin::TAR, &args, deadline))?;
    tmp.check_private()
}

/// The filesystem's allocation per extracted member, budgeted on top of its bytes.
const BLOCK: u64 = 4096;

/// Copies `file` (never following a symlink) into a new private directory under `parent`,
/// hashing it, then pre-scans and extracts the copy. Public for the real-`tar` test.
pub fn unpack(
    sys: &dyn Sys,
    disk: &dyn Disk,
    parent: &Path,
    file: &Path,
    headroom: u64,
) -> Result<Unpacked, BackupError> {
    let mut src = open_nofollow(file)?;
    // The private copy is budgeted before a byte is written, with headroom left for the running
    // services (the backups may share a filesystem with the live databases).
    let size = src.metadata().map_err(io_err(file))?.len();
    let need = size.saturating_add(headroom);
    let free = disk.free(parent)?;
    if need > free {
        return Err(BackupError::Space {
            path: parent.to_path_buf(),
            need,
            free,
        });
    }
    let tmp = PrivateDir::create(parent, ".verify")?;
    let copy = tmp.path().join("archive.tar.zst");
    let mut dst = create_new(&copy, 0o600)?;
    // At most `size` bytes, plus one to notice a source that grew since it was measured.
    let sha = copy_hashing_exactly(&mut src, &mut dst, size)?;
    dst.sync_all().map_err(io_err(&copy))?;
    drop((src, dst));
    extract(sys, disk, &copy, &tmp, headroom)?;
    Ok(Unpacked {
        dir: tmp,
        archive_sha256: sha,
    })
}

/// The manifest, the tree and the database checks (D10: `integrity_check` for `state.db` and
/// `openshell.db`, `quick_check` for `ledger.db`).
fn check(ctx: &UpCtx<'_>, u: Unpacked) -> Result<Verified, BackupError> {
    let x = u.dir.path().join("x");
    let manifest = BackupManifest::read(&x.join(MANIFEST))?;
    check_tree(&x, &manifest)?;
    for needed in DATABASES.iter().chain(FILES.iter()) {
        if manifest.file(needed).is_none() {
            return Err(ManifestError::Missing((*needed).to_owned()).into());
        }
    }
    for db in DATABASES {
        let kind = if db == LEDGER_DB {
            Check::Quick
        } else {
            Check::Integrity
        };
        let path = x.join(rel(db));
        match ctx.rt.block_on(check_file(&path, kind)) {
            Ok(()) => {}
            Err(StoreError::Corrupt) => {
                return Err(refused(&format!("{db} fails its integrity check")));
            }
            Err(error) => return Err(BackupError::Store { db, error }),
        }
    }
    Ok(Verified {
        dir: u.dir,
        manifest,
        archive_sha256: u.archive_sha256,
    })
}

/// `fort backup verify <file>`, under the lifecycle lock: its sweep removes the staging and
/// verify directories a running create or restore is using.
pub fn verify(ctx: &UpCtx<'_>, file: &Path) -> Result<Verified, BackupError> {
    let _lock = super::super::lifecycle::Lock::take(&ctx.layout, true)?;
    verify_with(ctx, &HostDisk { sys: ctx.sys }, file)
}

/// [`verify`] with the filesystems of `disk`.
pub fn verify_with(ctx: &UpCtx<'_>, disk: &dyn Disk, file: &Path) -> Result<Verified, BackupError> {
    if ctx.sys.euid() != 0 {
        return Err(BackupError::NotRoot);
    }
    let parent = backups_dir(ctx)?;
    sweep(&parent);
    check(ctx, unpack(ctx.sys, disk, &parent, file, headroom(ctx)?)?)
}

/// The checks of [`verify`] without the private copy, for an archive Fort made itself inside a
/// 0700 directory owned like `/var/backups/fort` (an upgrade run's own archive).
pub fn verify_owned(
    ctx: &UpCtx<'_>,
    disk: &dyn Disk,
    path: &Path,
) -> Result<Verified, BackupError> {
    if ctx.sys.euid() != 0 {
        return Err(BackupError::NotRoot);
    }
    let backups = backups_dir(ctx)?;
    let owner = fs::symlink_metadata(&backups)
        .map_err(io_err(&backups))?
        .uid();
    let dir = path.parent().unwrap_or(path);
    let d = fs::symlink_metadata(dir).map_err(io_err(dir))?;
    let f = fs::symlink_metadata(path).map_err(io_err(path))?;
    let private = d.is_dir() && d.mode() & 0o7777 == 0o700 && d.uid() == owner;
    if !private || !f.is_file() || f.uid() != owner {
        return Err(BackupError::Refused(format!(
            "{} is not an archive in a private directory under {BACKUP_DIR}",
            path.display()
        )));
    }
    let tmp = PrivateDir::create(&backups, ".verify")?;
    let sha =
        copy_hashing(&mut open_nofollow(path)?, &mut std::io::sink()).map_err(io_err(path))?;
    extract(ctx.sys, disk, path, &tmp, headroom(ctx)?)?;
    check(
        ctx,
        Unpacked {
            dir: tmp,
            archive_sha256: sha,
        },
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn extraction_keeps_headroom_and_block_overhead() {
        assert_eq!(super::extraction_need(0, 0, 5), 5);
        assert_eq!(super::extraction_need(1000, 3, 7), 1000 + 7 + 3 * 4096);
        assert_eq!(super::extraction_need(u64::MAX, 1, 0), u64::MAX);
    }
}
