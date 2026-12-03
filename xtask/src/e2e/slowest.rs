//! The whole-suite time limit per suite, and what a suite stopped on it spent its time on
//! (SPA-681, coordinator decision #9 on #432). The ops suite installs Fort well over ten times
//! (seven synthetic reinstalls among them) and has never been measured on a runner, so it gets
//! [`OPS_LIMIT`]; every other suite keeps [`super::limit::TEST_LIMIT`]. When a suite is stopped
//! on its limit, the run prints its five slowest steps and `fort up` calls from
//! `<suite>/steps.jsonl` and `<suite>/timings.jsonl`, the step still running included.

use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use super::limit::{Bound, TEST_LIMIT};

/// The ops suite's whole-suite limit: its test program took 9.1 minutes on arm (fort-e2e-arm,
/// 2026-11-25), so this is about ten times that. The bound starts after the synthetic release
/// builds (up to about 95 minutes on GitHub), so 95 + 90 stays under the 210-minute ops job and
/// a stopped suite's slowest steps are printed before the job is killed (decision #9 on #432).
pub const OPS_LIMIT: Duration = Duration::from_mins(90);

/// How many of the slowest entries a stopped suite prints.
pub const SHOWN: usize = 5;

/// The bound for `suite`'s test program: [`OPS_LIMIT`] for ops, the default for every other.
#[must_use]
pub fn bound_for(suite: &str) -> Bound {
    let limit = if suite == "ops" {
        OPS_LIMIT
    } else {
        TEST_LIMIT
    };
    Bound {
        limit,
        ..Bound::DEFAULT
    }
}

/// The slowest [`SHOWN`] entries, longest first, as `<what>: <seconds> s` lines: every finished
/// step (`steps.jsonl`'s `duration_ms`), every `fort up` (`timings.jsonl`'s `fort_up` lines, with
/// the step it ran in and the images it loaded), and a step that started and never finished
/// (still running at `now_ms`).
#[must_use]
pub fn slowest(steps: &str, timings: &str, now_ms: u64) -> Vec<String> {
    let lines = |t: &str| -> Vec<Value> {
        t.lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    };
    let (steps, timings) = (lines(steps), lines(timings));
    let finished: Vec<&str> = steps.iter().filter_map(|s| s["name"].as_str()).collect();
    let mut all: Vec<(u64, String)> = steps
        .iter()
        .filter_map(|s| {
            Some((
                s["duration_ms"].as_u64()?,
                format!("step {}", s["name"].as_str()?),
            ))
        })
        .collect();
    for t in &timings {
        match t["kind"].as_str() {
            Some("fort_up") => {
                if let Some(ms) = t["ms"].as_u64() {
                    all.push((
                        ms,
                        format!(
                            "fort up in {} (exit {}, {} image(s) loaded)",
                            t["step"].as_str().unwrap_or("?"),
                            t["exit"],
                            t["images_loaded"]
                        ),
                    ));
                }
            }
            Some("step_start") => {
                let name = t["name"].as_str().unwrap_or("?");
                if let (false, Some(at)) = (finished.contains(&name), t["at_ms"].as_u64()) {
                    all.push((
                        now_ms.saturating_sub(at),
                        format!("step {name} (still running)"),
                    ));
                }
            }
            _ => {}
        }
    }
    all.sort_by_key(|(ms, _)| std::cmp::Reverse(*ms));
    all.into_iter()
        .take(SHOWN)
        .map(|(ms, what)| format!("{what}: {} s", ms / 1000))
        .collect()
}

/// [`slowest`] for the run's `<suite>` folder, printed to stderr; nothing when it has no record.
pub fn print_for(run_dir: &Path, suite: &str) {
    let read =
        |name: &str| std::fs::read_to_string(run_dir.join(suite).join(name)).unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let shown = slowest(&read("steps.jsonl"), &read("timings.jsonl"), now);
    if !shown.is_empty() {
        eprintln!("xtask e2e: the {suite} suite's slowest, longest first:");
        for line in shown {
            eprintln!("xtask e2e:   {line}");
        }
    }
}

#[cfg(test)]
#[path = "slowest_tests.rs"]
mod tests;
