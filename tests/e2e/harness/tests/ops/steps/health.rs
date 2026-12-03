//! Health: `fort doctor`'s exit code and schema line (OPS-011), and the watchdog restarting a
//! stalled fortd (OPS-012: an external `BEGIN EXCLUSIVE` on `state.db`, decision 5).

use std::time::{Duration, Instant};

use crate::ctx::Ctx;
use crate::support::sql::{Exclusive, STATE_DB};
use crate::support::{self, show_u64, switch};
use crate::util::{Context as _, Res, ensure, stdout, wait_until};

/// `fort doctor --json`'s exit code and report (the shared `support::doctor` gives only
/// success, and OPS-011 says exit 1 exactly with a failing check).
fn doctor_code(ctx: &Ctx) -> Res<(Option<i32>, serde_json::Value)> {
    let out = ctx.fort(&["doctor", "--json"])?;
    let report = serde_json::from_slice(&out.stdout).ctx("doctor --json")?;
    Ok((out.status.code(), report))
}

/// `ops_011_doctor`.
pub fn ops_011_doctor(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-011
    // A healthy install exits 0, but the derived-supervisor switch is a drift D07 rightly fails:
    // the switch is off for the step and on again after it.
    switch::off(ctx)?;
    ctx.wait_all_ready()?;
    let (code, report) = doctor_code(ctx)?;
    ensure(
        code == Some(0),
        format!("fort doctor exits {code:?} on a healthy install"),
    )?;
    for db in ["state", "ledger"] {
        let s = &report["schema"][db];
        ensure(
            s["applied"].is_u64() && s["supported"].is_u64(),
            format!("no {db} schema versions"),
        )?;
    }
    stdout("systemctl", &["stop", "openshell-gateway"])?;
    let down = doctor_code(ctx);
    stdout("systemctl", &["start", "openshell-gateway"])?;
    let (code, report) = down?;
    ensure(
        code == Some(1),
        format!("fort doctor exits {code:?} with the gateway stopped, want 1"),
    )?;
    for db in ["state", "ledger"] {
        let s = &report["schema"][db];
        ensure(
            s["applied"].is_u64() && s["supported"].is_u64(),
            format!("no {db} schema line with the gateway stopped"),
        )?;
    }
    support::wait_active("openshell-gateway", Duration::from_mins(1))?;
    ctx.wait_all_ready()?;
    switch::on(ctx)?;
    ctx.wait_all_ready()?;
    switch::assert_supervisor_image(ctx, "drv")
}

fn watchdog() -> Res<Duration> {
    // `systemctl show` prints `WatchdogUSec` as a timespan (`30s`), not a number.
    let shown = support::show("fortd", &["WatchdogUSec"])?;
    let text = shown.get("WatchdogUSec").map_or("", String::as_str);
    let period = support::parse_timespan(text)
        .ok_or_else(|| format!("WatchdogUSec {text:?} is not a timespan"))?;
    ensure(!period.is_zero(), "fortd has no watchdog")?;
    Ok(period)
}

fn restarts() -> Res<u64> {
    show_u64("fortd", "NRestarts")
}

/// `ops_012_watchdog`.
pub fn ops_012_watchdog(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-012
    let period = watchdog()?;
    // Positive control: active for more than two periods with no restart.
    let before = restarts()?;
    std::thread::sleep(period * 2 + Duration::from_secs(1));
    ensure(
        support::active("fortd") && restarts()? == before,
        "fortd restarted on its own",
    )?;
    let since = crate::util::now_ms() / 1000;
    let lock = Exclusive::take(STATE_DB)?;
    let restarted = wait_until(Duration::from_secs(45), "the watchdog restart", || {
        let journal = stdout(
            "journalctl",
            &[
                "-u",
                "fortd",
                "--since",
                &format!("@{since}"),
                "-o",
                "cat",
                "--no-pager",
            ],
        )?;
        Ok((restarts()? == before + 1 && journal.contains("Watchdog timeout")).then_some(()))
    });
    lock.release()?;
    restarted?;
    support::wait_active("fortd", Duration::from_mins(1))?;
    let after = restarts()?;
    let start = Instant::now();
    while start.elapsed() < period * 2 {
        ensure(
            restarts()? == after,
            "fortd restarted again after the lock was released",
        )?;
        std::thread::sleep(Duration::from_secs(1));
    }
    ctx.wait_all_ready()
}
