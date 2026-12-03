//! Restore's revert, driven by its journal. It first stops both services and waits until
//! neither runs, so no process holds a restored database; then it removes the pending
//! `restored_from_backup` entry (from the pending and every claimed file); moves each placed
//! file, and any sidecar fortd made, aside to `pre-restore-<ts>/failed/`; moves each original
//! back; removes the directories restore created; and starts both services again. A failure on
//! the way leaves the journal for `restore --revert-unfinished`.

use std::fs;
use std::io::Write;
use std::path::Path;

use super::super::up::UpCtx;
use super::BackupError;
use super::disk::{finish_copy, how, make_dirs, move_file};
use super::io::{rel, root_ids};
use super::journal::{Journalled, REVERTED};
use super::manifest::DATABASES;
use super::restore::RestoreDeps;
use super::units::{block, start_both, stop_both, unblock};

fn exists(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok()
}

/// Moves what restore placed (and the databases' sidecars) aside to `failed/`. Each path is
/// journalled before its move, and the phase is marked done before any original goes back, so
/// a retry never sets an original aside.
fn set_aside(
    ctx: &UpCtx<'_>,
    deps: &RestoreDeps<'_>,
    jr: &mut Journalled,
) -> Result<(), BackupError> {
    if jr.j.revert.aside_done {
        return Ok(());
    }
    // With nothing placed, every live file is still an original.
    let sidecars: Vec<String> = DATABASES
        .iter()
        .flat_map(|db| ["-wal", "-shm"].map(|s| format!("{db}{s}")))
        .collect();
    let placed = if jr.j.placed.is_empty() {
        vec![]
    } else {
        let mut v: Vec<String> = jr.j.placed.iter().rev().cloned().collect();
        v.extend(sidecars);
        v
    };
    for path in placed {
        let live = ctx.layout.path(&path);
        if !exists(&live) {
            continue;
        }
        if !jr.j.revert.aside.contains(&path) {
            jr.j.revert.aside.push(path.clone());
            jr.save()?;
        }
        let aside = jr.dir.join("failed").join(rel(&path));
        if let Some(dir) = aside.parent() {
            make_dirs(deps.disk, dir)?;
        }
        if exists(&aside) {
            // A copy to `failed/` that was published but whose source was never unlinked.
            finish_copy(deps.disk, &live, &aside)?;
        } else {
            move_file(deps.disk, &live, &aside, how(deps.disk, &live, &aside)?)?;
        }
    }
    jr.j.revert.aside_done = true;
    jr.save()
}

/// Moves every journalled original back, recording each once it is back. A saved copy whose
/// live path still exists is a copy (forward or back) that never finished its unlink: once the
/// two are checked identical, the saved one goes.
fn put_back(
    ctx: &UpCtx<'_>,
    deps: &RestoreDeps<'_>,
    jr: &mut Journalled,
) -> Result<(), BackupError> {
    for m in jr.j.moves.clone().into_iter().rev() {
        if jr.j.revert.back.contains(&m.live) {
            continue;
        }
        let (live, saved) = (ctx.layout.path(&m.live), ctx.layout.path(&m.saved));
        if exists(&saved) {
            if exists(&live) {
                finish_copy(deps.disk, &saved, &live)?;
            } else {
                move_file(deps.disk, &saved, &live, m.how)?;
            }
        }
        jr.j.revert.back.push(m.live);
        jr.save()?;
    }
    for d in jr.j.created_dirs.iter().rev() {
        // Only an empty one goes; anything still in it stays where it is.
        let _ = fs::remove_dir(ctx.layout.path(d));
    }
    Ok(())
}

/// The revert itself; on success, a note when the services did not come back.
fn undo(
    ctx: &UpCtx<'_>,
    deps: &RestoreDeps<'_>,
    jr: &mut Journalled,
    out: &mut dyn Write,
) -> Result<String, BackupError> {
    stop_both(ctx)?;
    if jr.j.blocked || !jr.j.moves.is_empty() {
        block(ctx, deps.disk, jr)?;
    }
    if let Some(id) = jr.j.entry {
        deps.sink.remove(id).map_err(BackupError::Failed)?;
    }
    set_aside(ctx, deps, jr)?;
    put_back(ctx, deps, jr)?;
    unblock(ctx, jr)?;
    jr.finish(REVERTED)?;
    let _ = writeln!(
        out,
        "original files are back; starting fortd, then the gateway"
    );
    Ok(match start_both(ctx, out) {
        Ok(()) => String::new(),
        Err(e) => format!("; the services did not come back up: {e}"),
    })
}

fn manual(jr: &Journalled) -> String {
    format!(
        "fortd and the gateway are not started again, and the journal {} is kept. Once the cause \
         is fixed, run `fort backup restore --revert-unfinished`, or move each `saved` path in it \
         back to its `live` path by hand",
        jr.path.display()
    )
}

/// Reverts after `cause`; the error to exit with (always exit 1).
pub(crate) fn revert(
    ctx: &UpCtx<'_>,
    deps: &RestoreDeps<'_>,
    jr: &mut Journalled,
    cause: &BackupError,
    out: &mut dyn Write,
) -> BackupError {
    let _ = writeln!(out, "restore failed ({cause}); reverting");
    match undo(ctx, deps, jr, out) {
        Ok(note) => BackupError::Reverted(format!("{cause}{note}")),
        Err(e) => BackupError::Failed(format!(
            "restore failed ({cause}) and its revert failed too ({e}); {}",
            manual(jr)
        )),
    }
}

/// `fort backup restore --revert-unfinished`: runs the revert of the journal at `journal`.
// lifecycle lock: taken by the caller (cmd/ops.rs)
pub fn revert_unfinished(
    ctx: &UpCtx<'_>,
    deps: &RestoreDeps<'_>,
    journal: &Path,
    out: &mut dyn Write,
) -> Result<(), BackupError> {
    if ctx.sys.euid() != 0 {
        return Err(BackupError::NotRoot);
    }
    let mut jr = Journalled::load(&ctx.layout, journal, root_ids(ctx)?)?;
    match undo(ctx, deps, &mut jr, out) {
        Ok(note) if note.is_empty() => Ok(()),
        Ok(note) => Err(BackupError::Failed(format!("reverted{note}"))),
        Err(e) => Err(BackupError::Failed(format!(
            "the revert failed ({e}); {}",
            manual(&jr)
        ))),
    }
}
