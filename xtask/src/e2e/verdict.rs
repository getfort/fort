//! The security suite's verdict from its own record, `<run>/security/steps.jsonl`, and libtest's
//! (`--logfile`), as well as libtest's exit (coordinator decision on #211,
//! `issuecomment-7045435318`). The suite passes only when every planned step has exactly one line
//! and each line is `passed`, except exactly one: [`fort_e2e::THREAT_37_STEP`] with exactly
//! [`fort_e2e::THREAT_37_BLOCKED`], whose libtest failure is then accepted. Any other `blocked:`,
//! any `failed` line (a failed restore included, which leaves libtest green), a missing step, a
//! libtest failure no accepted step explains, or a record that cannot be read makes the run red
//! (ENF-011). Other suites keep libtest's exit alone.

use std::path::Path;

use serde_json::Value;

/// The suites judged from their step record.
const STEPPED: &[&str] = &["security"];

/// libtest's own record of each test (`--logfile`): `ok <module>::<name>` or
/// `failed <module>::<name>`, in the run folder.
pub const LIBTEST_LOG: &str = "libtest.log";

/// The suite's verdict: the steps it accepted (by name), or why it failed.
///
/// # Errors
/// When the suite failed, or its record says something other than a pass.
pub fn judge(run_dir: &Path, suite: &str, libtest_passed: bool) -> Result<Vec<String>, String> {
    if !STEPPED.contains(&suite) {
        return if libtest_passed {
            Ok(Vec::new())
        } else {
            Err(format!("suite `{suite}` failed"))
        };
    }
    let read = |name: &str| {
        let path = run_dir.join(suite).join(name);
        std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))
    };
    let log = run_dir.join(LIBTEST_LOG);
    let log = std::fs::read_to_string(&log).map_err(|e| format!("{}: {e}", log.display()))?;
    let failed = failed_tests(&log);
    judge_record(
        &read("plan.json")?,
        &read("steps.jsonl")?,
        libtest_passed,
        &failed,
    )
    .map_err(|why| format!("suite `{suite}` failed: {why}"))
}

/// Whether the suite's one libtest failure is a blocked step it recorded once every step ran and
/// its restore succeeded ([`fort_e2e::BLOCKED_ONLY`]): libtest failed exactly `e2e_<suite>`, and
/// the suite wrote the file. A failed restore or setup panics before writing it, and a crash or a
/// time-limit kill leaves libtest no `failed` line (#212 Fable final at 8526731b5).
#[must_use]
pub fn blocked_only(run_dir: &Path, suite: &str, libtest_passed: bool) -> bool {
    let marked = run_dir.join(suite).join(fort_e2e::BLOCKED_ONLY).is_file();
    let log = std::fs::read_to_string(run_dir.join(LIBTEST_LOG)).unwrap_or_default();
    blocked_only_record(suite, libtest_passed, marked, &log)
}

/// [`blocked_only`] on what it reads: the suite's marker file present, and libtest's log.
#[must_use]
pub fn blocked_only_record(suite: &str, libtest_passed: bool, marked: bool, log: &str) -> bool {
    !libtest_passed && marked && failed_tests(log) == [format!("e2e_{suite}")]
}

/// The short names of the tests libtest recorded as failed in its `--logfile`.
#[must_use]
pub fn failed_tests(log: &str) -> Vec<String> {
    log.lines()
        .filter_map(|l| l.strip_prefix("failed "))
        .map(|t| t.trim().rsplit("::").next().unwrap_or(t).to_owned())
        .collect()
}

/// [`judge`] on the texts of `plan.json` and `steps.jsonl`, with the tests libtest failed.
///
/// # Errors
/// As [`judge`].
pub fn judge_record(
    plan: &str,
    steps: &str,
    libtest_passed: bool,
    failed: &[String],
) -> Result<Vec<String>, String> {
    let plan: Value = serde_json::from_str(plan).map_err(|e| format!("plan.json: {e}"))?;
    let planned: Vec<&str> = plan
        .get("steps")
        .and_then(Value::as_array)
        .ok_or("plan.json has no steps")?
        .iter()
        .map(|s| s.as_str().ok_or("a step name that is not a string"))
        .collect::<Result<_, _>>()?;
    let exempt = format!("blocked: {}", fort_e2e::THREAT_37_BLOCKED);
    let (mut seen, mut accepted, mut bad) = (Vec::new(), Vec::new(), Vec::new());
    for line in steps.lines().filter(|l| !l.trim().is_empty()) {
        let v: Value = serde_json::from_str(line).map_err(|e| format!("steps.jsonl: {e}"))?;
        let field = |k: &str| v.get(k).and_then(Value::as_str);
        let name = field("name").ok_or("a step line with no name")?;
        let result = field("result").unwrap_or("");
        seen.push(name.to_owned());
        if result == "passed" {
            continue;
        }
        if name == fort_e2e::THREAT_37_STEP && result == exempt {
            accepted.push(name.to_owned());
        } else {
            bad.push(format!("{name}: {result}"));
        }
    }
    for name in &planned {
        match seen.iter().filter(|s| s == name).count() {
            1 => {}
            n => bad.push(format!("{name}: {n} lines, not one")),
        }
    }
    bad.extend(
        seen.iter()
            .filter(|s| !planned.contains(&s.as_str()))
            .map(|s| format!("{s}: not in the plan")),
    );
    if !bad.is_empty() {
        return Err(bad.join("; "));
    }
    // libtest's own failures must be exactly accepted steps: a test that failed although its line
    // says otherwise, or a run that failed with no test named (a crash), is never green.
    let unexplained: Vec<&String> = failed.iter().filter(|f| !accepted.contains(f)).collect();
    if !unexplained.is_empty() {
        return Err(format!(
            "libtest failed {unexplained:?}, which no accepted step explains"
        ));
    }
    if !libtest_passed && failed.is_empty() {
        return Err("libtest failed with no test recorded as failed".to_owned());
    }
    Ok(accepted)
}

#[cfg(test)]
#[path = "verdict_tests.rs"]
mod tests;
