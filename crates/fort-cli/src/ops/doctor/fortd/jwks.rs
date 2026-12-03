//! D20's JWKS part (SPA-476): the gate's cross-check of the gateway's JWKS, read from fortd's
//! metrics (design/02, design/06 §3.16). A mismatch fails; so does a check that has stopped
//! (the last comparison three intervals old, or none since fortd started that long ago).

use std::time::Duration;

use fort_config::DaemonConfig;

use super::super::{Level, Run};

/// `fort_degraded` for a gateway that signs with a key fortd does not hold.
const MISMATCH: &str = "fort_degraded{reason=\"gate_jwks_mismatch\"}";
/// When the gate last compared the JWKS, in seconds; 0 until the first comparison.
const LAST: &str = "fort_gate_jwks_last_compared_timestamp_seconds";
/// Checks that could not reach the gateway (not a mismatch: information only).
const FAILED: &str = "fort_gate_jwks_check_failed_total";
/// When fortd started, in seconds.
const STARTED: &str = "fort_start_time_seconds";
/// A check is stale at this many intervals (coordinator's decision on #290).
const STALE_AFTER_INTERVALS: i64 = 3;

const FIX_KEYS: &str = "run: fort up (it re-derives public.pem and kid), then restart fortd";
const FIX_JOURNAL: &str = "run fort doctor again; if it persists: journalctl -u fortd.service";
const FIX_UPGRADE: &str = "upgrade fortd";

type Part = (Level, String, &'static str);

/// One metric's value: `None` when the line is absent; present and not a finite number of at
/// least 0 is an error (D20 fails on it, like any unreadable metric).
fn value(metrics: &str, name: &str) -> Result<Option<f64>, String> {
    let line = metrics.lines().find(|l| {
        l.strip_prefix(name)
            .is_some_and(|rest| rest.starts_with(' '))
    });
    let Some(line) = line else { return Ok(None) };
    line.split_whitespace()
        .last()
        .and_then(|t| t.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(Some)
        .ok_or_else(|| format!("fortd's {name} metric is unreadable"))
}

/// The check interval: `fortd.toml`'s, or the built-in default when it cannot be read, with
/// the note the detail carries then.
fn interval(r: &Run<'_>) -> (Duration, String) {
    if let Ok(c) = &r.cfg {
        return (c.gate.jwt.jwks_check_interval.into(), String::new());
    }
    let d: Duration = DaemonConfig::default().gate.jwt.jwks_check_interval.into();
    let note = format!(
        "; used the default {} min interval: fortd.toml cannot be read",
        d.as_secs() / 60
    );
    (d, note)
}

/// Whole seconds of a metric already known to be finite and at least 0.
#[allow(
    clippy::cast_possible_truncation,
    reason = "a metric time is whole seconds, clamped far below i64::MAX"
)]
fn whole(v: f64) -> i64 {
    v.min(9.0e15) as i64
}

/// The run's clock and interval: what ages are judged against.
struct Judge {
    now: i64,
    every_secs: i64,
    note: String,
}

impl Judge {
    /// Seconds since `t`; a time in the future (a clock step) counts as none.
    fn age(&self, t: f64) -> i64 {
        (self.now - whole(t)).max(0)
    }

    fn stale(&self, age: i64) -> bool {
        age >= STALE_AFTER_INTERVALS * self.every_secs
    }

    /// No comparison yet: a fail once fortd has been up three intervals, a warn before that.
    fn never_compared(&self, started: Option<f64>) -> Part {
        let note = &self.note;
        match started.map(|t| self.age(t)) {
            Some(up) if self.stale(up) => (
                Level::Fail,
                format!(
                    "the gate has never compared the gateway's JWKS since fortd started {} min ago: the check is not running{note}",
                    up / 60
                ),
                FIX_JOURNAL,
            ),
            Some(up) => (
                Level::Warn,
                format!(
                    "the gate has not compared the gateway's JWKS yet (not yet compared; fortd started {} min ago){note}",
                    up / 60
                ),
                FIX_JOURNAL,
            ),
            None => (
                Level::Warn,
                format!(
                    "the gate has not compared the gateway's JWKS yet (cannot tell how long fortd has been up){note}"
                ),
                FIX_JOURNAL,
            ),
        }
    }

    /// A comparison at `last`: stale is a fail; otherwise ok, with the unreachable checks.
    fn compared(&self, last: f64, failed: f64) -> Part {
        let since = self.age(last);
        let note = &self.note;
        if self.stale(since) {
            return (
                Level::Fail,
                format!(
                    "the last JWKS comparison was {} min ago (expected every {} min): a key mismatch would go unnoticed{note}",
                    since / 60,
                    self.every_secs / 60
                ),
                FIX_JOURNAL,
            );
        }
        let unreachable = if failed > 0.0 {
            format!(", {failed} check(s) could not reach the gateway")
        } else {
            String::new()
        };
        (
            Level::Ok,
            format!(
                "JWKS matches (last compared {} min ago{unreachable}){note}",
                since / 60
            ),
            "",
        )
    }
}

/// D20's JWKS part over fortd's metrics page `metrics`.
pub(super) fn part(r: &Run<'_>, metrics: &str) -> Result<Part, String> {
    // All four are read first, so a malformed one fails whatever the others say.
    let (mismatch, last) = (value(metrics, MISMATCH)?, value(metrics, LAST)?);
    let (failed, started) = (value(metrics, FAILED)?, value(metrics, STARTED)?);
    if mismatch.is_some_and(|v| v > 0.0) {
        return Ok((
            Level::Fail,
            "the gateway signs with a key fortd does not hold (JWKS mismatch)".to_owned(),
            FIX_KEYS,
        ));
    }
    let (Some(_), Some(last), Some(failed)) = (mismatch, last, failed) else {
        return Ok((
            Level::Warn,
            "fortd does not report the JWKS cross-check (an older fortd)".to_owned(),
            FIX_UPGRADE,
        ));
    };
    let (every, note) = interval(r);
    let judge = Judge {
        now: r.now.as_millis() / 1000,
        every_secs: i64::try_from(every.as_secs()).unwrap_or(i64::MAX / 4),
        note,
    };
    Ok(if last == 0.0 {
        judge.never_compared(started)
    } else {
        judge.compared(last, failed)
    })
}
