//! `fort backup restore <file>` (design/11 §3.15.4, OPS-015). Verify first; refuse another Fort
//! major.minor or another OpenShell version; check free space and resolve every owner before
//! anything stops; wait until no ledger entry is pending; stop the gateway, then fortd; move
//! each live file the archive replaces aside (journalled); place the archive's files; record
//! `restored_from_backup`; start fortd, then the gateway. Any error after the services stop runs
//! the journalled revert (`revert.rs`), so the host ends with either the archive or its
//! original files, never a mix.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use fort_config::install_record::InstallRecord;
use fort_core::ledger::Hash32;
use fort_core::ledger_payload::{EntryBody, RestoredFromBackup};
use ulid::Ulid;

use super::super::fsops::PENDING;
use super::super::keys::{OpsError, io_err};
use super::super::up::UpCtx;
use super::super::up::params::load_record;
use super::disk::{Disk, How, how, make_dirs, move_file};
use super::io::{headroom, rel, root_ids};
use super::journal::{DONE, Journalled, Move, is_sidecar, unfinished};
use super::manifest::{BackupManifest, DATABASES};
use super::place::{
    Owners, check_sidecars, check_target_dirs, create_dirs, place_all, resolve, rewrite_install,
};
use super::revert::revert;
use super::units::{block, start_both, stop_both, unblock};
use super::verify::{Verified, verify_with};
use super::{BACKUP_DIR, BackupError};

/// The consumer side of `pending-system.json` (D1), as restore needs it. `cmd/ops.rs` wires the
/// real writer (`ops::pending`); tests use a fake.
pub trait EntrySink {
    /// Appends `entry_body` with `id` to the pending file.
    fn append(&self, entry_body: EntryBody, id: Ulid) -> Result<(), String>;
    /// Removes entry `id` from the pending file and from every claimed file.
    fn remove(&self, id: Ulid) -> Result<(), String>;
    /// Whether no entry is pending or claimed.
    fn pending_empty(&self) -> Result<bool, String>;
}

/// What restore runs with besides the host.
pub struct RestoreDeps<'a> {
    /// The pending-entries writer.
    pub sink: &'a dyn EntrySink,
    /// The filesystems.
    pub disk: &'a dyn Disk,
    /// Asks the operator to go on (`--yes` answers true without asking).
    pub confirm: &'a dyn Fn(&str) -> bool,
}

/// A completed restore.
#[derive(Debug)]
pub struct Restored {
    /// Where the replaced files were kept.
    pub pre_restore: PathBuf,
    /// The archive's SHA-256.
    pub archive_sha256: String,
}

/// How long restore waits for fortd to record what is already pending.
const PENDING_WAIT: Duration = Duration::from_mins(1);

/// `major.minor` of a version.
fn major_minor(v: &str) -> Option<(&str, &str)> {
    let mut it = v.split(['.', '-', '+']);
    Some((it.next()?, it.next()?))
}

/// Filesystems a reboot empties.
const VOLATILE: [&str; 3] = ["tmpfs", "ramfs", "devtmpfs"];

/// Refuses when the recovery directory is on a filesystem a reboot empties: the originals a
/// restore moves aside, and its journal, would be lost with them.
fn persistent_recovery(ctx: &UpCtx<'_>, disk: &dyn Disk) -> Result<(), BackupError> {
    let ty = disk.fs_type(&ctx.layout.path(BACKUP_DIR))?;
    if VOLATILE.contains(&ty.as_str()) {
        return Err(BackupError::Refused(format!(
            "{BACKUP_DIR} is on {ty}, which a reboot empties; restore keeps the files it replaces there. Mount persistent storage at {BACKUP_DIR} first"
        )));
    }
    Ok(())
}

fn preconditions(ctx: &UpCtx<'_>) -> Result<(), BackupError> {
    if fs::symlink_metadata(ctx.layout.path(PENDING.path)).is_ok() {
        return Err(BackupError::Refused(
            "an interrupted `fort up` is pending; run `fort up` first".into(),
        ));
    }
    if let Some(j) = unfinished(&ctx.layout)?.first() {
        return Err(BackupError::Refused(format!(
            "an earlier restore did not finish ({}); run `fort backup restore --revert-unfinished`",
            j.display()
        )));
    }
    Ok(())
}

/// The same Fort major.minor as this binary, and the same OpenShell version as installed.
fn versions(m: &BackupManifest, host: &InstallRecord) -> Result<(), BackupError> {
    let running = env!("CARGO_PKG_VERSION");
    let same = major_minor(&m.fort_version).is_some_and(|a| Some(a) == major_minor(running));
    if !same {
        return Err(BackupError::Refused(format!(
            "the archive is from Fort {}, this is Fort {running}; restore with the matching release first",
            m.fort_version
        )));
    }
    if m.openshell_version != host.openshell_version {
        return Err(BackupError::Refused(format!(
            "the archive is from OpenShell {}, this host runs {}; restore with the matching release first",
            m.openshell_version, host.openshell_version
        )));
    }
    Ok(())
}

/// Every live path the archive replaces, with each database's `-wal` and `-shm`. A live path
/// that is not a regular file refuses.
fn plan_moves(
    ctx: &UpCtx<'_>,
    disk: &dyn Disk,
    m: &BackupManifest,
    pre: &str,
) -> Result<Vec<Move>, BackupError> {
    let mut paths: Vec<String> = vec![];
    for f in &m.files {
        paths.push(f.path.clone());
        if DATABASES.contains(&f.path.as_str()) {
            paths.extend(["-wal", "-shm"].map(|s| format!("{}{s}", f.path)));
        }
    }
    let mut out = vec![];
    for path in paths {
        let live = ctx.layout.path(&path);
        match fs::symlink_metadata(&live) {
            Err(_) => continue,
            Ok(meta) if !meta.is_file() => {
                return Err(BackupError::Refused(format!(
                    "{path} is not a regular file"
                )));
            }
            Ok(_) => {}
        }
        let saved = format!("{pre}/{}", rel(&path));
        let how = how(disk, &live, &ctx.layout.path(&saved))?;
        out.push(Move {
            live: path,
            saved,
            how,
        });
    }
    Ok(out)
}

/// Free space per filesystem for the cross-filesystem moves and the placement copies.
fn space(
    ctx: &UpCtx<'_>,
    disk: &dyn Disk,
    v: &Verified,
    moves: &[Move],
) -> Result<(), BackupError> {
    let mut need: BTreeMap<u64, (PathBuf, u64)> = BTreeMap::new();
    let margin = headroom(ctx)?;
    let mut add = |path: PathBuf, bytes: u64| -> Result<(), BackupError> {
        let e = need.entry(disk.device(&path)?).or_insert((path, margin));
        e.1 = e.1.saturating_add(bytes);
        Ok(())
    };
    let size = |p: &Path| fs::symlink_metadata(p).map(|m| m.len()).map_err(io_err(p));
    for m in moves.iter().filter(|m| m.how == How::Copy) {
        let live = ctx.layout.path(&m.live);
        add(ctx.layout.path(BACKUP_DIR), size(&live)?)?;
    }
    let backups = ctx.layout.path(BACKUP_DIR);
    let backups_dev = disk.device(&backups)?;
    for f in &v.manifest.files {
        let (src, dst) = (v.extracted(&f.path), ctx.layout.path(&f.path));
        let dir = dst.parent().unwrap_or(&dst).to_path_buf();
        let target_dev = disk.device(&dir)?;
        if disk.device(&src)? != target_dev {
            add(dir, size(&src)?)?;
        }
        // A revert copies a placed file from another filesystem into `pre-restore-<ts>/failed/`
        // while the saved original and the extraction still exist there.
        if target_dev != backups_dev {
            add(backups.clone(), size(&src)?)?;
        }
    }
    for (path, bytes) in need.into_values() {
        let free = disk.free(&path)?;
        if bytes > free {
            return Err(BackupError::Space {
                path,
                need: bytes,
                free,
            });
        }
    }
    Ok(())
}

fn wait_pending(ctx: &UpCtx<'_>, deps: &RestoreDeps<'_>) -> Result<(), BackupError> {
    let start = ctx.wait.elapsed();
    loop {
        if deps.sink.pending_empty().map_err(BackupError::Failed)? {
            return Ok(());
        }
        if ctx.wait.elapsed().saturating_sub(start) >= PENDING_WAIT {
            return Err(BackupError::Refused(
                "ledger entries are still pending for the current ledger; try again once fortd has recorded them".into(),
            ));
        }
        ctx.wait.sleep(Duration::from_secs(1));
    }
}

fn entry(ctx: &UpCtx<'_>, v: &Verified) -> Result<(EntryBody, Ulid), BackupError> {
    let mut sha = [0u8; 32];
    for (i, b) in sha.iter_mut().enumerate() {
        let pair = v.archive_sha256.get(2 * i..2 * i + 2).unwrap_or("zz");
        *b = u8::from_str_radix(pair, 16)
            .map_err(|_| BackupError::Failed("the archive hash cannot be read".into()))?;
    }
    let body = EntryBody::RestoredFromBackup(RestoredFromBackup {
        archive_sha256: Hash32::from_bytes(sha),
        created_at: v.manifest.created_at,
    });
    let hi = getrandom::u64().map_err(|_| OpsError::Random)?;
    let lo = getrandom::u64().map_err(|_| OpsError::Random)?;
    let ms = u64::try_from(ctx.sys.now().as_millis()).unwrap_or(0);
    let random = (u128::from(hi) << 64 | u128::from(lo)) & ((1u128 << 80) - 1);
    Ok((body, Ulid::from_parts(ms, random)))
}

/// Steps 4–8 once the journal exists: stop, move aside, place, record, start.
fn apply(
    ctx: &UpCtx<'_>,
    deps: &RestoreDeps<'_>,
    v: &Verified,
    plan: (&InstallRecord, &Owners, &str),
    jr: &mut Journalled,
    out: &mut dyn Write,
) -> Result<(), BackupError> {
    let (host, owners, pre) = plan;
    stop_both(ctx)?;
    check_target_dirs(ctx, &v.manifest)?;
    // The inventory is taken again now that nothing runs: SQLite may checkpoint and delete a
    // `-wal` or `-shm` while it shuts down.
    let moves = plan_moves(ctx, deps.disk, &v.manifest, pre)?;
    space(ctx, deps.disk, v, &moves)?;
    block(ctx, deps.disk, jr)?;
    for m in moves {
        let (live, saved) = (ctx.layout.path(&m.live), ctx.layout.path(&m.saved));
        if is_sidecar(&m.live) && fs::symlink_metadata(&live).is_err() {
            continue;
        }
        if let Some(dir) = saved.parent() {
            make_dirs(deps.disk, dir)?;
        }
        let how = m.how;
        jr.j.moves.push(m);
        jr.save()?;
        move_file(deps.disk, &live, &saved, how)?;
    }
    check_sidecars(ctx)?;
    create_dirs(ctx, &v.manifest, owners, jr)?;
    place_all(ctx, deps.disk, v, owners, jr)?;
    rewrite_install(ctx, v, host, owners)?;
    let (body, id) = entry(ctx, v)?;
    jr.j.entry = Some(id);
    jr.save()?;
    deps.sink.append(body, id).map_err(BackupError::Failed)?;
    unblock(ctx, jr)?;
    let _ = writeln!(out, "files placed; starting fortd, then the gateway");
    start_both(ctx, out)
}

/// `fort backup restore <file>`.
// lifecycle lock: taken by the caller (cmd/ops.rs), which also defers signals from the stop to
// the end (`lifecycle::Critical`).
pub fn restore(
    ctx: &UpCtx<'_>,
    deps: &RestoreDeps<'_>,
    file: &Path,
    out: &mut dyn Write,
) -> Result<Restored, BackupError> {
    if ctx.sys.euid() != 0 {
        return Err(BackupError::NotRoot);
    }
    preconditions(ctx)?;
    persistent_recovery(ctx, deps.disk)?;
    super::layout::check_default_store(ctx)?;
    let v = verify_with(ctx, deps.disk, file)?;
    super::layout::check_archived_config(&v.extracted("/etc/fort/fortd.toml"))?;
    let host = load_record(&ctx.layout)?.ok_or(BackupError::NotInstalled)?;
    versions(&v.manifest, &host)?;
    let owners = resolve(ctx, &v.manifest)?;
    check_target_dirs(ctx, &v.manifest)?;
    let root = root_ids(ctx)?;
    let now = ctx.sys.now();
    let pre = format!("{BACKUP_DIR}/pre-restore-{}", super::io::compact_ts(now)?);
    // Refuse before anything stops; `apply` takes the final inventory after the stop.
    space(
        ctx,
        deps.disk,
        &v,
        &plan_moves(ctx, deps.disk, &v.manifest, &pre)?,
    )?;
    let ask = format!(
        "restore {} (made {} on {}): this stops fortd and the gateway and replaces {} files; the current ones are kept in {pre}",
        file.display(),
        fort_core::ledger::ts::format(v.manifest.created_at).unwrap_or_default(),
        v.manifest.host,
        v.manifest.files.len()
    );
    if !(deps.confirm)(&ask) {
        return Err(BackupError::Declined);
    }
    wait_pending(ctx, deps)?;
    let mut jr = Journalled::create(&ctx.layout, deps.disk, now, &v.archive_sha256, root)?;
    match apply(ctx, deps, &v, (&host, &owners, &pre), &mut jr, out) {
        Ok(()) => {
            jr.finish(DONE)?;
            let _ = writeln!(out, "restored; the replaced files are in {pre}");
            Ok(Restored {
                pre_restore: jr.dir.clone(),
                archive_sha256: v.archive_sha256.clone(),
            })
        }
        Err(cause) => Err(revert(ctx, deps, &mut jr, &cause, out)),
    }
}
