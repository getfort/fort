//! S18's recovery (SPA-488, design/11 §4): when `fortd` does not become ready after this run
//! replaced `fortd.toml`, the refused file is kept next to it as `fortd.toml.rejected`, the
//! previous one is put back from this run's backup (design/11 §3.4) and `fortd` is restarted on
//! it once. `fortd.toml`, and `install.json`'s settings for it (SPA-525, `record_fix`): the
//! other files the run wrote stay as they are (a full rollback is `fort upgrade`'s, OPS-010).
//! Any error before the restore stops before a restart (fail closed); a record that cannot be
//! corrected is reported and the restart still runs. Only paths and flag names are printed,
//! never a file's content.

use std::io::Write;
use std::path::{Path, PathBuf};

use super::super::fsops::{HostIds, RENDERED};
use super::super::keys::{Backup, Ids, OpsError, read_existing, rejected_path, rename_into};
use super::services::{
    FORTD, READY_TIMEOUT, converge, fortd_ready, phase, print_journals, wait_until,
};
use super::{UpCtx, UpError};

#[path = "restore_record.rs"]
pub(super) mod record_fix;
use record_fix::RecordState;

const FORTD_TOML: &str = "/etc/fort/fortd.toml";

/// What S18's recovery did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Restored {
    /// No previous file to put back (first install, or this run left `fortd.toml` alone).
    Nothing,
    /// Previous file back; `fortd` started on it.
    Started { rejected: PathBuf },
    /// Previous file back; `fortd` fails on it too.
    StillDown { rejected: PathBuf },
}

/// The two writes of recovery, as a seam so a test can make either one fail. [`Backup`] is the
/// only implementation outside tests.
trait PutBack {
    fn keep_rejected(&self, path: &Path, ids: Ids) -> Result<PathBuf, OpsError>;
    fn restore(&self, path: &Path, old: &[u8], ids: Ids, mode: u32) -> Result<(), OpsError>;
}

impl PutBack for Backup<'_> {
    fn keep_rejected(&self, path: &Path, ids: Ids) -> Result<PathBuf, OpsError> {
        Backup::keep_rejected(self, path, ids)
    }
    /// An atomic rename of the backed-up bytes over `path`. It never calls `Backup::save`: this
    /// run's backup already holds them and stays as it is.
    fn restore(&self, path: &Path, old: &[u8], ids: Ids, mode: u32) -> Result<(), OpsError> {
        rename_into(path, old, ids, mode)
    }
}

/// Keeps the refused file, then puts the old one back. Returns before any restart.
fn put_back(
    files: &dyn PutBack,
    path: &Path,
    old: &[u8],
    ids: Ids,
    mode: u32,
) -> Result<PathBuf, UpError> {
    let (live, kept) = (path.display(), rejected_path(path));
    let rejected = files.keep_rejected(path, ids).map_err(|e| {
        UpError::Failed(format!(
            "fortd did not become ready, and the refused {live} could not be kept as {} ({e}); \
             nothing was put back and fortd was not restarted",
            kept.display()
        ))
    })?;
    files.restore(path, old, ids, mode).map_err(|e| {
        UpError::Failed(format!(
            "fortd did not become ready, and the previous {live} could not be put back ({e}); the \
             refused file is kept at {}; fortd was not restarted",
            rejected.display()
        ))
    })?;
    Ok(rejected)
}

/// [`put_back`], then `restart` once, only after both writes succeeded.
fn recover(
    files: &dyn PutBack,
    path: &Path,
    old: &[u8],
    (ids, mode): (Ids, u32),
    restart: impl FnOnce(PathBuf) -> Result<Restored, UpError>,
) -> Result<Restored, UpError> {
    let rejected = put_back(files, path, old, ids, mode)?;
    restart(rejected)
}

/// Runs after S18's wait failed and fortd's journal was printed. Restores only when this run
/// backed `fortd.toml` up and the file on disk differs (this run replaced it); then corrects
/// `install.json` (`record_fix`) and restarts once. Returns what it did and the sentence about
/// `install.json`, if any.
pub(crate) fn try_restore(
    ctx: &UpCtx<'_>,
    ids: &HostIds,
    backup: &Backup<'_>,
    rec: &RecordState<'_>,
    out: &mut dyn Write,
) -> Result<(Restored, Option<String>), UpError> {
    let spec = RENDERED
        .iter()
        .find(|s| s.path == FORTD_TOML)
        .ok_or_else(|| UpError::Failed(format!("{FORTD_TOML} is not a rendered file")))?;
    let path = ctx.layout.path(FORTD_TOML);
    let read = |e: OpsError| {
        UpError::Failed(format!(
            "fortd did not become ready, and the previous {} could not be read back ({e}); \
             nothing was put back and fortd was not restarted",
            path.display()
        ))
    };
    let Some(old) = backup.saved(&path).map_err(read)? else {
        return Ok((Restored::Nothing, None));
    };
    let Some(current) = read_existing(&path).map_err(read)? else {
        return Ok((Restored::Nothing, None));
    };
    if current == old {
        return Ok((Restored::Nothing, None));
    }
    let owner = ids.of(spec.user, spec.group);
    let mut note = None;
    let restored = recover(backup, &path, &old, (owner, spec.mode), |rejected| {
        // The previous file is back: the record's settings for it follow, before the restart.
        let (fix, now) = record_fix::fix(&ctx.layout, ids, rec);
        let stale = now.as_ref().and_then(|r| record_fix::stale_flags(r, &old));
        note = record_fix::line(&fix, stale.as_deref());
        let _ = writeln!(
            out,
            "S18 warn: fortd refused the new {}; putting the previous one back (the refused one is \
             kept at {}) and restarting fortd on it",
            path.display(),
            rejected.display()
        );
        converge(ctx, FORTD, true, out)?;
        let ok = wait_until(
            ctx,
            READY_TIMEOUT,
            || fortd_ready(ctx),
            || phase(ctx, FORTD),
        )?;
        if ok {
            return Ok(Restored::Started { rejected });
        }
        let _ = writeln!(out, "--- after restoring the previous {}:", path.display());
        print_journals(ctx, out);
        Ok(Restored::StillDown { rejected })
    })?;
    Ok((restored, note))
}

/// The line S18's error adds for what the recovery did, with `record`, the sentence about
/// `install.json`, at its end.
pub(crate) fn message(restored: &Restored, layout_live: &Path, record: Option<&str>) -> String {
    let live = layout_live.display();
    let rest = format!(
        "The other files this run wrote (gateway files, units, firewall) stay as they are, and \
         read as drift until `sudo fort up` is run again; a full rollback is `fort upgrade`'s.{}",
        record.map(|r| format!(" {r}")).unwrap_or_default()
    );
    match restored {
        Restored::Nothing => {
            format!("Nothing was restored: this run did not replace an earlier {live}.")
        }
        Restored::Started { rejected } => format!(
            "The new settings were NOT applied: the previous {live} was restored and fortd \
             restarted on it, and it is running. The refused file is kept at {}. {rest}",
            rejected.display()
        ),
        Restored::StillDown { rejected } => format!(
            "The new settings were NOT applied: the previous {live} was restored, and fortd fails \
             on it too (the second journal above), so the cause is not only the new settings. The \
             refused file is kept at {}. {rest}",
            rejected.display()
        ),
    }
}

/// Where `fortd.toml` is under `ctx`'s layout.
pub(crate) fn live_path(ctx: &UpCtx<'_>) -> PathBuf {
    ctx.layout.path(FORTD_TOML)
}

#[cfg(test)]
#[path = "restore_tests.rs"]
mod tests;
