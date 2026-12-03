//! S18–S20: start or restart `fortd` and the gateway in order and wait until they serve. A
//! service restarts only when it owes a restart (`pending`); otherwise it is started if
//! inactive. Every wait is bounded; on failure the last 50 journal lines of both units and the
//! runbook are printed (design/11 §3.13). When fortd refuses a `fortd.toml` this run wrote, the
//! previous one is put back and fortd restarted on it once (`restore`, SPA-488).

use std::io::Write;
use std::time::Duration;

use super::super::fsops::{Change, Group, HostIds, Planned, User};
use super::super::keys::Backup;
use super::super::sys::{Cmd, bin, must};
use super::pending::{Flag, Pending};
use super::restore::record_fix::RecordState;
use super::restore::{self, Restored};
use super::units::active;
use super::{Step, StepReport, UpCtx, UpError};

/// S18 and S19's wait.
pub(crate) const READY_TIMEOUT: Duration = Duration::from_mins(2);
/// S20's wait.
pub(crate) const GOVERNED_TIMEOUT: Duration = Duration::from_mins(1);
const POLL: Duration = Duration::from_secs(1);
pub(crate) const START_DEADLINE: Duration = Duration::from_mins(2);
const READYZ: &str = "http://127.0.0.1:17671/readyz";

pub(crate) const FORTD: &str = "fortd.service";
pub(crate) const GATEWAY: &str = "openshell-gateway.service";

fn note(what: String, change: Change) -> Planned {
    Planned {
        path: what,
        change,
        user: User::Root,
        group: Group::Root,
        mode: 0,
    }
}

/// `--dry-run` S18–S20: what would be started or restarted. `fortd_stopped`: the KEK flow stops
/// `fortd` before S18, so S18 starts it (as the real run does) unless a restart is owed.
pub(crate) fn plan(
    ctx: &UpCtx<'_>,
    pending: Pending,
    fortd_stopped: bool,
) -> Result<Vec<StepReport>, UpError> {
    let one = |step, unit: &str, owes: bool, stopped: bool| -> Result<StepReport, UpError> {
        let change = if owes {
            Change::Update { diff: None }
        } else if !stopped && active(ctx.sys, unit)? {
            Change::Skip
        } else {
            Change::Create
        };
        Ok(StepReport {
            step,
            items: vec![note(format!("service {unit}"), change)],
        })
    };
    Ok(vec![
        one(Step::S18, FORTD, pending.restart_fortd, fortd_stopped)?,
        one(Step::S19, GATEWAY, pending.restart_gateway, false)?,
    ])
}

/// Restart when owed, else start when inactive. Returns the item. A gateway restart restarts
/// every agent, so it is announced first (design/11 §3.15).
pub(super) fn converge(
    ctx: &UpCtx<'_>,
    unit: &str,
    owes: bool,
    out: &mut dyn Write,
) -> Result<Planned, UpError> {
    // Only a restart of a running gateway restarts agents; starting a stopped one does not.
    if owes && unit == GATEWAY && active(ctx.sys, unit)? {
        let _ = writeln!(out, "S19 warn: restarting the gateway restarts every agent");
        let _ = out.flush();
    }
    let (verb, change) = if owes {
        ("restart", Change::Update { diff: None })
    } else if active(ctx.sys, unit)? {
        return Ok(note(format!("service {unit}"), Change::Skip));
    } else {
        ("start", Change::Create)
    };
    // `--no-block` only queues the job: a `Type=notify` start that runs migrations may take
    // longer than any command deadline, and `wait_until` supervises it instead.
    must(
        ctx.sys,
        &Cmd::with_deadline(bin::SYSTEMCTL, &[verb, "--no-block", unit], START_DEADLINE),
    )?;
    Ok(note(format!("service {unit}"), change))
}

/// Whether `unit` has no queued or running job, so `is-active` describes the new process and
/// not the one a queued restart is about to replace.
fn job_done(ctx: &UpCtx<'_>, unit: &str) -> Result<bool, UpError> {
    let out = ctx.sys.run(&Cmd::read(
        bin::SYSTEMCTL,
        &["show", "-p", "Job", "--value", unit],
    ))?;
    Ok(out.ok() && out.stdout.trim().is_empty())
}

/// Where a starting unit is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    /// Still starting (and extending its own timeout, `EXTEND_TIMEOUT_USEC`).
    Starting,
    /// Failed, or in `Restart=` back-off: it will not become ready by waiting.
    Dead,
    /// Neither.
    Settled,
}

pub(crate) fn phase(ctx: &UpCtx<'_>, unit: &str) -> Result<Phase, UpError> {
    let args = ["show", "-p", "ActiveState", "-p", "SubState", unit];
    let out = ctx.sys.run(&Cmd::read(bin::SYSTEMCTL, &args))?;
    let has = |kv: &str| out.stdout.lines().any(|l| l.trim() == kv);
    Ok(
        if has("ActiveState=failed") || has("SubState=auto-restart") {
            Phase::Dead
        } else if has("ActiveState=activating") {
            Phase::Starting
        } else {
            Phase::Settled
        },
    )
}

/// Polls `ready` until it holds. The wait is `timeout`, extended while `phase` says the unit is
/// still starting, and over at once when it has failed or waits to be restarted. `up` sets no
/// cap of its own (design/11 §3.7.1 leaves one to M08i): systemd bounds it, failing the start
/// once fortd stops sending `EXTEND_TIMEOUT_USEC`.
pub(crate) fn wait_until(
    ctx: &UpCtx<'_>,
    timeout: Duration,
    mut ready: impl FnMut() -> Result<bool, UpError>,
    mut phase: impl FnMut() -> Result<Phase, UpError>,
) -> Result<bool, UpError> {
    let start = ctx.wait.elapsed();
    let mut deadline = timeout;
    loop {
        if ready()? {
            return Ok(true);
        }
        let now = phase()?;
        if now == Phase::Dead {
            return Ok(false);
        }
        let spent = ctx.wait.elapsed().saturating_sub(start);
        if spent >= deadline {
            if now != Phase::Starting {
                return Ok(false);
            }
            deadline = spent.saturating_add(READY_TIMEOUT);
        }
        ctx.wait.sleep(POLL);
    }
}

pub(crate) fn fortd_ready(ctx: &UpCtx<'_>) -> Result<bool, UpError> {
    Ok(job_done(ctx, FORTD)?
        && active(ctx.sys, FORTD)?
        && ctx.rt.block_on(ctx.admin.health()).is_ok())
}

pub(crate) fn gateway_ready(ctx: &UpCtx<'_>) -> Result<bool, UpError> {
    let out = ctx.sys.run(&Cmd::read(
        bin::CURL,
        &[
            "--silent",
            "--output",
            "/dev/null",
            "--max-time",
            "5",
            "--write-out",
            "%{http_code}",
            READYZ,
        ],
    ))?;
    Ok(job_done(ctx, GATEWAY)?
        && out.stdout.trim() == "200"
        && ctx.rt.block_on(ctx.admin.runtime_info()).is_ok())
}

pub(crate) fn governed(ctx: &UpCtx<'_>) -> bool {
    ctx.rt
        .block_on(ctx.admin.runtime_info())
        .is_ok_and(|i| i.connected && i.governed && i.missing_extensions.is_empty())
}

/// Prints the last 50 journal lines of both units.
pub(crate) fn print_journals(ctx: &UpCtx<'_>, out: &mut dyn Write) {
    for unit in [FORTD, GATEWAY] {
        let _ = writeln!(out, "--- journalctl -u {unit} -n 50");
        let args = ["-u", unit, "-n", "50", "--no-pager", "-o", "cat"];
        if let Ok(j) = ctx.sys.run(&Cmd::read(bin::JOURNALCTL, &args)) {
            let _ = out.write_all(j.stdout.as_bytes());
        }
    }
}

/// The error after the journals: what failed, `extra` (what was done about it), the runbook.
fn failure(what: &str, runbook: &str, extra: Option<&str>) -> UpError {
    let extra = extra.map(|e| format!(" {e}")).unwrap_or_default();
    UpError::Failed(format!(
        "{what}; the journal above says why.{extra} Fix that, then run `sudo fort up` again (it restarts what is still owed); see the runbook in design/11 {runbook}"
    ))
}

/// Prints both journals and the runbook, then the error.
pub(crate) fn failed(ctx: &UpCtx<'_>, out: &mut dyn Write, what: &str, runbook: &str) -> UpError {
    print_journals(ctx, out);
    failure(what, runbook, None)
}

/// S18 failed: fortd's journal first (its reason for refusing), then the recovery of
/// `fortd.toml` (SPA-488) and of `install.json`'s settings for it (SPA-525). A restored file
/// that fortd runs on clears the owed restart.
fn fortd_failed(
    ctx: &UpCtx<'_>,
    ids: &HostIds,
    backup: &Backup<'_>,
    pending: &mut Pending,
    rec: &RecordState<'_>,
    out: &mut dyn Write,
) -> UpError {
    const WHAT: &str = "fortd did not become ready (failed, or no progress within 120 s)";
    print_journals(ctx, out);
    let (restored, record) = match restore::try_restore(ctx, ids, backup, rec, out) {
        Ok(r) => r,
        Err(e) => return e,
    };
    let mut line = restore::message(&restored, &restore::live_path(ctx), record.as_deref());
    if matches!(restored, Restored::Started { .. })
        && let Err(e) = pending.clear(Flag::RestartFortd, &ctx.layout, ids)
    {
        // The restore is still reported; a restart left owed only repeats on the next run.
        line = format!("{line} The owed fortd restart could not be cleared ({e}).");
    }
    failure(WHAT, "§3.13.1", Some(&line))
}

/// S18–S20. Each owed restart is cleared once its service is ready. `rec` is what S18's
/// recovery corrects `install.json` from.
pub(crate) fn apply(
    ctx: &UpCtx<'_>,
    ids: &HostIds,
    backup: &Backup<'_>,
    pending: &mut Pending,
    rec: &RecordState<'_>,
    out: &mut dyn Write,
) -> Result<Vec<StepReport>, UpError> {
    let s18 = converge(ctx, FORTD, pending.restart_fortd, out)?;
    let ok = wait_until(
        ctx,
        READY_TIMEOUT,
        || fortd_ready(ctx),
        || phase(ctx, FORTD),
    )?;
    if !ok {
        return Err(fortd_failed(ctx, ids, backup, pending, rec, out));
    }
    pending.clear(Flag::RestartFortd, &ctx.layout, ids)?;

    let s19 = converge(ctx, GATEWAY, pending.restart_gateway, out)?;
    let ok = wait_until(
        ctx,
        READY_TIMEOUT,
        || gateway_ready(ctx),
        || Ok(Phase::Settled),
    )?;
    if !ok {
        return Err(failed(
            ctx,
            out,
            "the gateway did not become ready within 120 s",
            "§3.13.2",
        ));
    }
    pending.clear(Flag::RestartGateway, &ctx.layout, ids)?;

    let ok = wait_until(
        ctx,
        GOVERNED_TIMEOUT,
        || Ok(governed(ctx)),
        || Ok(Phase::Settled),
    )?;
    if !ok {
        return Err(failed(
            ctx,
            out,
            "the runtime is not connected and governed with every extension within 60 s",
            "§3.13.2",
        ));
    }
    let report = |step, items| StepReport { step, items };
    Ok(vec![
        report(Step::S18, vec![s18]),
        report(Step::S19, vec![s19]),
        report(
            Step::S20,
            vec![note("runtime governed".into(), Change::Skip)],
        ),
    ])
}
