//! The run record M20a's `release e2e-result` reads, in the format M18c writes:
//! `<run>/enforcement/plan.json` (every step, in run order, before the first) and one
//! `steps.jsonl` line per planned step with `name`, `result` (`passed`, `failed` or
//! `blocked: <reason>`), `binary` and the installed fortd's sha256 at the step's start and end.
//! Setup and restore are not steps. Enforcement never runs synthetic builds: `binary` is always
//! `shipped`, and the gate checks the two hashes against the shipped fortd.

use std::path::Path;
use std::time::Duration;

use serde_json::{Value, json};

use crate::util::{Context as _, Res, now_ms, stdout};

/// The installed fortd (M18a's install layout, `fort up`'s `fortd.service`).
pub const LIVE_FORTD: &str = "/opt/fort/current/bin/fortd";

/// The step name without its module path (`providers::prv_007_…` → `prv_007_…`).
pub fn short(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name).trim()
}

/// sha256 of a file, or `""` when it cannot be read.
pub fn sha256_file(path: &Path) -> String {
    stdout("sha256sum", &[&path.to_string_lossy()])
        .ok()
        .and_then(|o| o.split_whitespace().next().map(str::to_owned))
        .unwrap_or_default()
}

/// `plan.json`'s content: every step name, in run order.
pub fn plan<'a>(names: impl IntoIterator<Item = &'a str>) -> Value {
    json!({"steps": names.into_iter().map(short).collect::<Vec<_>>()})
}

/// Writes `plan.json` into `dir`.
pub fn write_plan<'a>(dir: &Path, names: impl IntoIterator<Item = &'a str>) -> Res<()> {
    std::fs::create_dir_all(dir).ctx("suite dir")?;
    std::fs::write(dir.join("plan.json"), plan(names).to_string()).ctx("plan.json")
}

/// A step's `result` and `detail`: a failure is `failed` whatever else happened; a step that
/// passed with a part blocked is `blocked: <reason>`, never `passed`.
pub fn result_of(result: &Res<()>, blocked: Option<&(String, String)>) -> (String, String) {
    match (result, blocked) {
        (Err(e), _) => ("failed".to_owned(), e.clone()),
        (Ok(()), Some((reason, why))) => (format!("blocked: {reason}"), why.clone()),
        (Ok(()), None) => ("passed".to_owned(), String::new()),
    }
}

/// One `steps.jsonl` line.
pub fn line(
    name: &str,
    (result, detail): (String, String),
    (start_sha, end_sha): (&str, &str),
    took: Duration,
) -> Value {
    json!({"name": short(name), "result": result, "detail": detail, "binary": "shipped",
           "fortd_sha256_start": start_sha, "fortd_sha256_end": end_sha,
           "duration_ms": u64::try_from(took.as_millis()).unwrap_or(u64::MAX), "at_ms": now_ms()})
}
