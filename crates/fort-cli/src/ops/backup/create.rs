//! `fort backup create` (design/11 §3.15.4, M15e plan step 1).

use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt};
use std::path::{Path, PathBuf};

use fort_store::sqlite::files::{backup_file, schema_version_file};

use super::super::archive;
use super::super::keys::{Ids, OpsError, fix_meta, io_err, sync_dir};
use super::super::pending;
use super::super::sys::{Cmd, bin, must};
use super::super::up::UpCtx;
use super::super::up::params::load_record;
use super::BackupError;
use super::disk::{Disk, HostDisk};
use super::io::{
    PrivateDir, backups_dir, compact_ts, copy_hashing, copy_hashing_exactly, create_new, headroom,
    open_nofollow, rel, root_ids, sha256_file, sweep, utf8,
};
use super::layout::check_default_store;
use super::manifest::{
    BackupManifest, DATABASES, DirEntry, FILES, FORMAT, FileEntry, KEK_DIR, LEDGER_DB, MANIFEST,
    ManifestError, STATE_DB, Schema, TREES, mode_for, owner_of,
};
use super::place::check_target_dirs;

/// The host name from `/etc/hostname`, which names the archive.
fn hostname(ctx: &UpCtx<'_>) -> Result<String, BackupError> {
    let text = ctx.sys.read_host("/etc/hostname")?.unwrap_or_default();
    let name = text.trim();
    let ok = !name.is_empty()
        && name.len() <= 253
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.');
    ok.then(|| name.to_owned())
        .ok_or_else(|| BackupError::Refused("/etc/hostname holds no usable host name".into()))
}

/// What `create` is filling in.
struct Staging<'a> {
    ctx: &'a UpCtx<'a>,
    disk: &'a dyn Disk,
    files: PathBuf,
    manifest: BackupManifest,
    bytes: u64,
    /// What [`input_cost`] budgeted, and what the staged members have cost so far.
    allow: u64,
    spent: u64,
}

impl Staging<'_> {
    /// Charges one staged member against the budget. Files that appeared or grew since the
    /// budget was taken refuse the backup rather than outrun the space checked for it.
    fn spend(&mut self, cost: u64) -> Result<(), BackupError> {
        self.spent = self.spent.saturating_add(cost);
        if self.spent > self.allow {
            return Err(BackupError::Failed(
                "the files being backed up grew while the backup was made; nothing was kept, try again".into(),
            ));
        }
        Ok(())
    }

    fn names(path: &str) -> (String, String) {
        let (user, group) = owner_of(path);
        (user.name().to_owned(), group.name().to_owned())
    }

    fn target(&self, path: &str) -> Result<PathBuf, BackupError> {
        let dst = self.files.join(rel(path));
        if let Some(dir) = dst.parent() {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(io_err(dir))?;
        }
        Ok(dst)
    }

    fn push_file(&mut self, path: &str, sha256: String, live: &fs::Metadata) {
        let (owner, group) = Self::names(path);
        self.bytes = self.bytes.saturating_add(live.len());
        self.manifest.files.push(FileEntry {
            path: path.to_owned(),
            sha256,
            mode: mode_for(path, live.mode()),
            owner,
            group,
        });
    }

    fn live(&self, path: &str) -> Result<fs::Metadata, BackupError> {
        let src = self.ctx.layout.path(path);
        let m = fs::symlink_metadata(&src).map_err(io_err(&src))?;
        if m.is_file() {
            Ok(m)
        } else {
            Err(ManifestError::NotRegular(path.to_owned()).into())
        }
    }

    /// A consistent snapshot of database `path`, given its live file's mode and owner.
    fn snapshot(&mut self, path: &'static str, log: &mut dyn Write) -> Result<(), BackupError> {
        let live = self.live(path)?;
        let (src, dst) = (self.ctx.layout.path(path), self.target(path)?);
        // A snapshot is consistent as of its start, so it cannot be larger than the database
        // and its WAL as they are now. The room was budgeted before the earlier files were
        // staged, so it is measured and checked again here, before a byte is written: a
        // database that grew since then is refused rather than snapshotted into the headroom.
        let wal = self.ctx.layout.path(&format!("{path}-wal"));
        let len = |p: &Path| fs::symlink_metadata(p).map_or(0, |m| m.len());
        let need = (len(&src) + len(&wal)).saturating_add(headroom(self.ctx)?);
        let free = self.disk.free(&self.files)?;
        if need > free {
            return Err(BackupError::Space {
                path: self.files.clone(),
                need,
                free,
            });
        }
        let snap = self.ctx.rt.block_on(backup_file(&src, &dst));
        snap.map_err(|error| BackupError::Store { db: path, error })?;
        fs::set_permissions(&dst, Permissions::from_mode(0o600)).map_err(io_err(&dst))?;
        let sha = sha256_file(&dst).map_err(io_err(&dst))?;
        self.spend(cost(fs::metadata(&dst).map_err(io_err(&dst))?.len()))?;
        self.push_file(path, sha, &live);
        let _ = writeln!(log, "snapshot {path}");
        Ok(())
    }

    fn copy(&mut self, path: &str) -> Result<(), BackupError> {
        let live = self.live(path)?;
        let src = self.ctx.layout.path(path);
        let mut from = open_nofollow(&src)?;
        let dst = self.target(path)?;
        let mut to = create_new(&dst, 0o600)?;
        // Charged, then copied no further than the size charged for.
        self.spend(cost(live.len()))?;
        let sha = copy_hashing_exactly(&mut from, &mut to, live.len())?;
        self.push_file(path, sha, &live);
        Ok(())
    }

    fn dir(&mut self, path: &str) -> Result<(), BackupError> {
        let src = self.ctx.layout.path(path);
        let m = fs::symlink_metadata(&src).map_err(io_err(&src))?;
        if !m.is_dir() {
            return Err(ManifestError::NotRegular(path.to_owned()).into());
        }
        self.spend(DIR_COST)?;
        let (owner, group) = Self::names(path);
        self.manifest.dirs.push(DirEntry {
            path: path.to_owned(),
            mode: mode_for(path, m.mode()),
            owner,
            group,
        });
        Ok(())
    }

    /// `root` and everything below it, parents first; a symlink or special file refuses.
    fn tree(&mut self, root: &str) -> Result<(), BackupError> {
        let mut stack = vec![root.to_owned()];
        while let Some(dir) = stack.pop() {
            self.dir(&dir)?;
            let full = self.ctx.layout.path(&dir);
            let mut names: Vec<String> = fs::read_dir(&full)
                .map_err(io_err(&full))?
                .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
                .collect::<Result<_, _>>()
                .map_err(io_err(&full))?;
            names.sort();
            for name in names.into_iter().rev() {
                let path = format!("{dir}/{name}");
                let m = fs::symlink_metadata(self.ctx.layout.path(&path)).map_err(io_err(&full))?;
                if m.is_dir() {
                    stack.push(path);
                } else {
                    self.copy(&path)?;
                }
            }
        }
        Ok(())
    }
}

/// `fort backup create [--out FILE]`: the archive's path. The default is
/// `/var/backups/fort/fort-<host>-<UTCts>.tar.zst`; an existing output refuses.
// lifecycle lock: taken by the caller (cmd/ops.rs)
pub fn create(
    ctx: &UpCtx<'_>,
    out: Option<&Path>,
    log: &mut dyn Write,
) -> Result<PathBuf, BackupError> {
    create_with(ctx, &HostDisk { sys: ctx.sys }, out, log)
}

/// The filesystem's allocation unit: every staged file takes whole blocks.
const BLOCK: u64 = 4096;
/// What each member adds beyond its blocks: a tar header and its padding, and a manifest entry.
const MEMBER: u64 = 1024;
/// A staged directory: an allocation block and its tar and manifest entries.
const DIR_COST: u64 = BLOCK + MEMBER;
/// The manifest, the tar trailer and the archive's own metadata.
const FIXED_COST: u64 = 1 << 20;

/// What staging one file of `len` bytes costs: its blocks, and a member's overhead.
fn cost(len: u64) -> u64 {
    len.div_ceil(BLOCK)
        .saturating_mul(BLOCK)
        .saturating_add(MEMBER)
}

/// What a backup stages, per member: the databases with their `-wal` (a snapshot holds at most
/// both), the single files and the trees, each file by its blocks and each directory by its own,
/// plus a fixed part. An upper bound on the staged set and on the archive; thousands of tiny
/// files count for what they take, not for their bytes.
fn input_cost(ctx: &UpCtx<'_>) -> u64 {
    let size =
        |p: &Path| fs::symlink_metadata(p).map_or(0, |m| if m.is_file() { m.len() } else { 0 });
    let mut total: u64 = DATABASES
        .iter()
        .flat_map(|db| [db.to_string(), format!("{db}-wal")])
        .chain(FILES.iter().map(ToString::to_string))
        .map(|p| cost(size(&ctx.layout.path(&p))))
        .fold(FIXED_COST.saturating_add(DIR_COST), u64::saturating_add);
    let mut stack: Vec<PathBuf> = TREES.iter().map(|t| ctx.layout.path(t)).collect();
    total = total.saturating_add(DIR_COST.saturating_mul(u64::try_from(stack.len()).unwrap_or(0)));
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).into_iter().flatten().flatten() {
            let m = fs::symlink_metadata(e.path());
            if m.as_ref().is_ok_and(fs::Metadata::is_dir) {
                total = total.saturating_add(DIR_COST);
                stack.push(e.path());
            } else {
                total = total.saturating_add(cost(size(&e.path())));
            }
        }
    }
    total
}

/// Room for the staged snapshots and copies plus the archive beside them, and for the archive
/// on the output's filesystem, each with the headroom left. Returns the budgeted cost.
fn budget(
    ctx: &UpCtx<'_>,
    disk: &dyn Disk,
    staging: &Path,
    out: &Path,
) -> Result<u64, BackupError> {
    let (inputs, room) = (input_cost(ctx), headroom(ctx)?);
    let out_dir = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut need = vec![(staging.to_path_buf(), inputs.saturating_mul(2))];
    if disk.device(out_dir)? != disk.device(staging)? {
        need.push((out_dir.to_path_buf(), inputs));
    }
    for (path, bytes) in need {
        let (need, free) = (bytes.saturating_add(room), disk.free(&path)?);
        if need > free {
            return Err(BackupError::Space { path, need, free });
        }
    }
    Ok(inputs)
}

/// Refuses while `pending-system.json` or a claimed batch holds ledger entries fortd has not
/// recorded: the snapshot would hold the ledger without them and the archive no copy of them.
fn check_drained(ctx: &UpCtx<'_>) -> Result<(), BackupError> {
    match pending::is_empty(&pending::dir(&ctx.layout)) {
        Ok(true) => Ok(()),
        Ok(false) => Err(BackupError::Refused(
            "system entries are pending or claimed in /var/lib/fort; start fortd once to drain them, then back up".into(),
        )),
        Err(_) => Err(BackupError::Refused(
            "the pending system-entries files cannot be read; start fortd once to drain them, then back up".into(),
        )),
    }
}

/// [`create`] with the filesystems of `disk`.
pub fn create_with(
    ctx: &UpCtx<'_>,
    disk: &dyn Disk,
    out: Option<&Path>,
    log: &mut dyn Write,
) -> Result<PathBuf, BackupError> {
    if ctx.sys.euid() != 0 {
        return Err(BackupError::NotRoot);
    }
    let record = load_record(&ctx.layout)?.ok_or(BackupError::NotInstalled)?;
    let (host, now) = (hostname(ctx)?, ctx.sys.now());
    let backups = backups_dir(ctx)?;
    sweep(&backups);
    let out = match out {
        Some(p) => p.to_path_buf(),
        None => backups.join(format!("fort-{host}-{}.tar.zst", compact_ts(now)?)),
    };
    if fs::symlink_metadata(&out).is_ok() {
        return Err(BackupError::Exists(out));
    }
    let root = root_ids(ctx)?;
    check_default_store(ctx)?;
    check_drained(ctx)?;
    let allow = budget(ctx, disk, &backups, &out)?;
    let staging = PrivateDir::create(&backups, ".staging")?;
    let files = staging.path().join("files");
    DirBuilder::new()
        .mode(0o700)
        .create(&files)
        .map_err(io_err(&files))?;
    let mut s = Staging {
        ctx,
        disk,
        files,
        bytes: 0,
        allow,
        spent: 0,
        manifest: BackupManifest {
            format: FORMAT,
            created_at: now,
            host,
            fort_version: record.fort_version,
            openshell_version: record.openshell_version,
            schema: Schema {
                state: None,
                ledger: None,
            },
            dirs: vec![],
            files: vec![],
        },
    };
    fill(&mut s, log)?;
    // Never make an archive restore would refuse: no symlinked directory on any path.
    check_target_dirs(ctx, &s.manifest)?;
    let archive = pack(&s, staging.path())?;
    publish(&archive, &out, root)?;
    let _ = writeln!(log, "backup written to {}", out.display());
    Ok(out)
}

fn fill(s: &mut Staging<'_>, log: &mut dyn Write) -> Result<(), BackupError> {
    for db in DATABASES {
        s.snapshot(db, log)?;
    }
    let schema = |db: &'static str| -> Result<Option<i64>, BackupError> {
        let f = s.files.join(rel(db));
        let v = s.ctx.rt.block_on(schema_version_file(&f));
        v.map_err(|error| BackupError::Store { db, error })
    };
    s.manifest.schema = Schema {
        state: schema(STATE_DB)?,
        ledger: schema(LEDGER_DB)?,
    };
    for f in FILES {
        s.copy(f)?;
    }
    s.dir(KEK_DIR)?;
    for t in TREES {
        s.tree(t)?;
    }
    let path = s.files.join(MANIFEST);
    let mut f = create_new(&path, 0o600)?;
    f.write_all(&s.manifest.to_json()?)
        .and_then(|()| f.sync_all())
        .map_err(io_err(&path))?;
    Ok(())
}

/// `tar --zstd` into `<staging>/archive.tar.zst`, made 0600 before tar writes a byte.
fn pack(s: &Staging<'_>, staging: &Path) -> Result<PathBuf, BackupError> {
    let archive = staging.join("archive.tar.zst");
    drop(create_new(&archive, 0o600)?);
    let args = ["--zstd", "-cf", utf8(&archive)?, "-C", utf8(&s.files)?, "."];
    let deadline = archive::deadline(s.bytes);
    must(s.ctx.sys, &Cmd::with_deadline(bin::TAR, &args, deadline))?;
    Ok(archive)
}

/// Makes `archive` 0600 root, `fsync`s it and links it at `out` (which must not exist): a hard
/// link on the same filesystem, else a 0600 copy beside `out` linked into place.
fn publish(archive: &Path, out: &Path, root: Ids) -> Result<(), BackupError> {
    fix_meta(archive, root, 0o600)?;
    File::open(archive)
        .and_then(|f| f.sync_all())
        .map_err(io_err(archive))?;
    // `--out backup.tar.zst` has an empty parent: that is the working directory.
    let dir = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let exists = |e: std::io::Error| match e.kind() {
        ErrorKind::AlreadyExists => BackupError::Exists(out.to_path_buf()),
        _ => io_err(out)(e).into(),
    };
    match fs::hard_link(archive, out) {
        Ok(()) => return Ok(sync_dir(dir)?),
        Err(e) if e.kind() != ErrorKind::CrossesDevices => return Err(exists(e)),
        Err(_) => {}
    }
    let suffix = getrandom::u64().map_err(|_| OpsError::Random)?;
    let tmp = dir.join(format!(".fort-backup.tmp-{suffix:016x}"));
    let copied = (|| {
        let mut to = create_new(&tmp, 0o600)?;
        std::os::unix::fs::fchown(&to, Some(root.uid), Some(root.gid)).map_err(io_err(&tmp))?;
        copy_hashing(&mut open_nofollow(archive)?, &mut to)
            .and_then(|_| to.sync_all())
            .map_err(io_err(&tmp))?;
        fs::hard_link(&tmp, out).map_err(exists)
    })();
    let _ = fs::remove_file(&tmp);
    copied?;
    Ok(sync_dir(dir)?)
}
