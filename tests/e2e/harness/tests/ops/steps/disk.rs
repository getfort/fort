//! A filling disk (OPS-017, LED-019): warnings, refused ingest, then fail-closed decisions, and
//! recovery once space is freed. The space is taken in the loop filesystem by `Fill`.

use std::time::Duration;

use crate::ctx::Ctx;
use crate::driver::Outcome;
use crate::ledger::{self, decisions};
use crate::setup::free_bytes;
use crate::support::{self, export_since, script};
use crate::util::{Context as _, Res, ensure, now_ms, stdout, wait_until};

const FILL_DIR: &str = "/var/lib/fort/e2e-fill";
const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;

/// Files that take space until dropped.
pub struct Fill {
    n: u32,
}

impl Fill {
    /// An empty fill.
    pub fn new() -> Res<Self> {
        std::fs::create_dir_all(FILL_DIR).ctx("fill dir")?;
        Ok(Self { n: 0 })
    }

    /// Takes space until less than `target` bytes are free.
    pub fn until_free_below(&mut self, target: u64) -> Res<()> {
        let free = free_bytes("/var/lib/fort")?;
        if free < target {
            return Ok(());
        }
        let take = free - target + 16 * MIB;
        self.n += 1;
        stdout(
            "fallocate",
            &[
                "-l",
                &take.to_string(),
                &format!("{FILL_DIR}/fill-{}", self.n),
            ],
        )
        .map(drop)
    }

    /// Frees everything.
    pub fn free(&mut self) {
        let _ = std::fs::remove_dir_all(FILL_DIR);
        self.n = 0;
    }
}

impl Drop for Fill {
    fn drop(&mut self) {
        self.free();
    }
}

fn one_call(ctx: &Ctx) -> Res<crate::driver::CallResult> {
    let report = support::drive(ctx, "drv", &script(ctx, "one_call")?, &[])?;
    Ok(report.one("one")?.clone())
}

fn d14(ctx: &Ctx) -> Res<String> {
    Ok(support::check(&support::doctor(ctx)?.1, "D14")?.0)
}

/// A Prometheus sample value as whole bytes (`5368709120` or `5.36870912e+09`).
pub fn metric_value(text: &str) -> Option<u64> {
    text.parse::<u64>()
        .ok()
        .or_else(|| format!("{:.0}", text.parse::<f64>().ok()?).parse().ok())
}

/// `fort_disk_free_bytes` on the metrics listener.
fn metric_free() -> Res<u64> {
    let text = stdout("curl", &["-sf", "http://127.0.0.1:7449/metrics"])?;
    text.lines()
        .find(|l| l.starts_with("fort_disk_free_bytes"))
        .and_then(|l| metric_value(l.split_whitespace().last()?))
        .ctx("fort_disk_free_bytes")
}

/// D14 reads the disk itself, but the ledger writer measures only every 5 s: the window
/// starts once the daemon refuses ingest (its own low-disk state), so nothing accepted before
/// that is counted. The moment it does.
fn wait_ingest_refused(ctx: &Ctx, sandbox: &str) -> Res<u64> {
    let template = ledger::export(ctx)?
        .into_iter()
        .rev()
        .find(|e| e.kind == "ocsf" && e.payload["sandbox_id"] == sandbox)
        .ctx("an OCSF record of drv's (the positive control's)")?;
    let body = template.payload["body"]
        .as_str()
        .ctx("the kept body")?
        .to_owned();
    wait_until(Duration::from_mins(1), "fortd refusing OCSF ingest", || {
        Ok(crate::replay::ingest_refused(&body, sandbox)?.then_some(()))
    })?;
    Ok(now_ms())
}

/// `ops_017_disk_low`.
pub fn ops_017_disk_low(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-017
    // contract: LED-019
    ensure(
        one_call(ctx)?.outcome == Outcome::Allowed,
        "the positive control was not allowed",
    )?;
    let mut fill = Fill::new()?;
    fill.until_free_below(5 * GIB - 64 * MIB)?;
    wait_until(Duration::from_mins(1), "D14 warns", || {
        Ok((d14(ctx)? == "warn").then_some(()))
    })?;
    // The metric is measured every 5 s, so it may still show the disk from before the fill's
    // last write (run 12 read 5.9 GB against df's 5.3 GB): it must catch up within 30 s.
    wait_until(
        Duration::from_secs(30),
        "fort_disk_free_bytes to match df",
        || {
            let (metric, df) = (metric_free()?, free_bytes("/var/lib/fort")?);
            if metric.abs_diff(df) < 64 * MIB {
                Ok(Some(()))
            } else {
                Err(format!("fort_disk_free_bytes {metric}, df {df}"))
            }
        },
    )?;
    fill.until_free_below(GIB - 64 * MIB)?;
    wait_until(Duration::from_mins(1), "D14 fails", || {
        Ok((d14(ctx)? == "fail").then_some(()))
    })?;
    let sandbox = ctx.agent_field("drv", "sandbox_id")?;
    let refused_from = wait_ingest_refused(ctx, &sandbox)?;
    for _ in 0..6 {
        one_call(ctx)?;
        std::thread::sleep(Duration::from_secs(5));
    }
    let after = export_since(ctx, refused_from)?;
    let decided = decisions(&after, true)
        .iter()
        .filter(|i| i.sandbox == sandbox)
        .count();
    ensure(decided >= 1, "no tool_call_decided while ingest is refused")?;
    let ocsf = ledger::ocsf(&after)
        .iter()
        .filter(|o| o.sandbox == sandbox)
        .count();
    ensure(
        ocsf == 0,
        format!("{ocsf} OCSF records landed for drv with ingest refused"),
    )?;
    fill.until_free_below(256 * MIB - 32 * MIB)?;
    wait_until(Duration::from_secs(10), "arc_fail_ledger_disk", || {
        let r = one_call(ctx)?;
        Ok((r.outcome == Outcome::Denied
            && r.reason_code.as_deref() == Some("arc_fail_ledger_disk"))
        .then_some(()))
    })?;
    fill.free();
    wait_until(Duration::from_secs(10), "allowed again", || {
        Ok((one_call(ctx)?.outcome == Outcome::Allowed).then_some(()))
    })?;
    Ok(())
}
