//! Stopping and starting `fortd` and the gateway around a restore, with `fort up`'s waits
//! (design/11 S18–S19, the U8 wait that follows `EXTEND_TIMEOUT_USEC`).

use std::io::Write;
use std::time::Duration;

use super::super::keys::{io_err, rename_into, sync_dir};
use super::super::sys::{Cmd, bin, must};
use super::super::up::UpCtx;
use super::super::up::services::{
    FORTD, GATEWAY, GOVERNED_TIMEOUT, Phase, READY_TIMEOUT, START_DEADLINE, failed, fortd_ready,
    gateway_ready, governed, phase, wait_until,
};
use super::BackupError;
use super::disk::{Disk, make_dirs};
use super::io::root_ids;
use super::journal::{JOURNAL, Journalled};

/// How long a stopped unit may take to report `inactive`.
const STOP_WAIT: Duration = Duration::from_mins(2);
const POLL: Duration = Duration::from_secs(1);

/// Whether `systemctl is-active` reports `unit` `inactive` or `failed`.
fn stopped(ctx: &UpCtx<'_>, unit: &str) -> Result<bool, BackupError> {
    let out = ctx
        .sys
        .run(&Cmd::read(bin::SYSTEMCTL, &["is-active", unit]))?;
    Ok(matches!(out.stdout.trim(), "inactive" | "failed"))
}

/// Stops the gateway, then `fortd`, and waits until both report `inactive` (or `failed`), so
/// no process still holds a database.
pub(crate) fn stop_both(ctx: &UpCtx<'_>) -> Result<(), BackupError> {
    for unit in [GATEWAY, FORTD] {
        must(
            ctx.sys,
            &Cmd::with_deadline(bin::SYSTEMCTL, &["stop", unit], START_DEADLINE),
        )?;
    }
    for unit in [GATEWAY, FORTD] {
        let start = ctx.wait.elapsed();
        while !stopped(ctx, unit)? {
            if ctx.wait.elapsed().saturating_sub(start) >= STOP_WAIT {
                return Err(BackupError::Failed(format!(
                    "{unit} did not stop within {} s",
                    STOP_WAIT.as_secs()
                )));
            }
            ctx.wait.sleep(POLL);
        }
    }
    Ok(())
}

/// Starts `unit` and waits until it serves (fortd: READY, extended while it is still starting;
/// the gateway: `readyz` and the runtime answering). Prints both journals on failure.
pub(crate) fn start_and_wait(
    ctx: &UpCtx<'_>,
    unit: &str,
    out: &mut dyn Write,
) -> Result<(), BackupError> {
    must(
        ctx.sys,
        &Cmd::with_deadline(
            bin::SYSTEMCTL,
            &["start", "--no-block", unit],
            START_DEADLINE,
        ),
    )?;
    let ready = if unit == FORTD {
        wait_until(
            ctx,
            READY_TIMEOUT,
            || fortd_ready(ctx),
            || phase(ctx, FORTD),
        )?
    } else {
        // Then connected and governed with every extension, as `fort up` S20 waits.
        wait_until(
            ctx,
            READY_TIMEOUT,
            || gateway_ready(ctx),
            || Ok(Phase::Settled),
        )? && wait_until(
            ctx,
            GOVERNED_TIMEOUT,
            || Ok(governed(ctx)),
            || Ok(Phase::Settled),
        )?
    };
    if ready {
        Ok(())
    } else {
        let (what, runbook) = if unit == FORTD {
            ("fortd did not become ready", "§3.13.1")
        } else {
            ("the gateway did not become ready and governed", "§3.13.2")
        };
        Err(failed(ctx, out, what, runbook).into())
    }
}

/// The firewall rules `fort up` renders.
const FIREWALL_RULES: &str = "/etc/fort/firewall.nft";
/// The firewall's unit.
const FIREWALL: &str = "fort-firewall.service";

/// Loads the rules now in `/etc/fort/firewall.nft` into the live firewall, as `fort up` S16
/// does: the syntax is checked first; an active unit gets `nft -f` (one transaction that
/// replaces `table inet fort`, never a gap), an inactive one is started (its `ExecStart` loads
/// the file). The unit stays active through a restore, so nothing else would apply them.
fn apply_firewall(ctx: &UpCtx<'_>) -> Result<(), BackupError> {
    // Fail closed: rules that cannot be read are never "nothing to load".
    let path = ctx.layout.path(FIREWALL_RULES);
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return Err(BackupError::Failed(format!(
                "{FIREWALL_RULES} is not a regular file; the firewall rules were not loaded"
            )));
        }
        Err(e) => {
            return Err(BackupError::Failed(format!(
                "{FIREWALL_RULES} cannot be read ({}); the firewall rules were not loaded",
                e.kind()
            )));
        }
    }
    let path = path.to_string_lossy().into_owned();
    must(ctx.sys, &Cmd::read(bin::NFT, &["-c", "-f", &path]))?;
    if crate::ops::up::active(ctx.sys, FIREWALL)? {
        must(ctx.sys, &Cmd::read(bin::NFT, &["-f", &path]))?;
    } else {
        must(
            ctx.sys,
            &Cmd::with_deadline(bin::SYSTEMCTL, &["start", FIREWALL], START_DEADLINE),
        )?;
    }
    Ok(())
}

/// The drop-in that keeps `unit` from starting, at boot or on any request, while a restore's
/// journal is unfinished. A persistent `systemctl mask` cannot be used: it refuses a unit whose
/// file lives in `/etc/systemd/system`, as Fort's do.
fn guard(unit: &str) -> String {
    format!("/etc/systemd/system/{unit}.d/fort-restore.conf")
}

fn daemon_reload(ctx: &UpCtx<'_>) -> Result<(), BackupError> {
    let cmd = Cmd::with_deadline(bin::SYSTEMCTL, &["daemon-reload"], START_DEADLINE);
    Ok(must(ctx.sys, &cmd).map(|_| ())?)
}

/// Puts the guard on both units (journalled first): the start condition is never met while the
/// drop-in exists, so a reboot mid-restore never starts fortd on a half-placed tree, even if the
/// recovery directory and its journal are gone.
pub(crate) fn block(
    ctx: &UpCtx<'_>,
    disk: &dyn Disk,
    jr: &mut Journalled,
) -> Result<(), BackupError> {
    jr.j.blocked = true;
    jr.save()?;
    let text = format!(
        "# fort backup restore is replacing this unit's files. Only `fort backup restore` or its\n\
         # `--revert-unfinished` removes this file; the condition below is never true.\n\
         [Unit]\nConditionPathExists=!/\n# journal: {}/{JOURNAL}\n",
        jr.j.dir
    );
    for unit in [FORTD, GATEWAY] {
        let path = ctx.layout.path(&guard(unit));
        // Each new `<unit>.d` is synced into its parent, so the guard outlives a power loss.
        make_dirs(disk, path.parent().unwrap_or(&path))?;
        rename_into(&path, text.as_bytes(), root_ids(ctx)?, 0o644)?;
    }
    daemon_reload(ctx)
}

/// Removes both guards, then records it.
pub(crate) fn unblock(ctx: &UpCtx<'_>, jr: &mut Journalled) -> Result<(), BackupError> {
    for unit in [FORTD, GATEWAY] {
        let path = ctx.layout.path(&guard(unit));
        match std::fs::remove_file(&path) {
            Ok(()) => sync_dir(path.parent().unwrap_or(&path))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&path)(e).into()),
        }
    }
    daemon_reload(ctx)?;
    jr.j.blocked = false;
    jr.save()
}

/// Loads the firewall rules now on disk, then starts `fortd`, then the gateway, each with its
/// wait. A restore calls it with the archive's rules placed; its revert, with the originals
/// back, so the original rules are live again too.
pub(crate) fn start_both(ctx: &UpCtx<'_>, out: &mut dyn Write) -> Result<(), BackupError> {
    apply_firewall(ctx)?;
    start_and_wait(ctx, FORTD, out)?;
    start_and_wait(ctx, GATEWAY, out)
}
