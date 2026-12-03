//! `summary.json`: the run's one-page result. `complete` is true only when the run reached its
//! end with every planned step recorded, so a consumer (M20a's release gate) can tell a run
//! that finished from one that aborted, timed out or exited early. The file is written as
//! incomplete the moment the run starts, so a run killed from outside leaves `complete: false`
//! rather than no file.

use std::path::Path;

/// The steps of a run, in order. A step is recorded when it has finished: `suite` when the
/// suite's test binary ran to its exit (passed or not), `verdict` when the egress evidence was
/// read and the result written.
pub const PLANNED: [&str; 8] = [
    "preflight",
    "isolation",
    "stage",
    "stubs",
    "guard",
    "self-test",
    "suite",
    "verdict",
];

/// Whether `done` is exactly the planned steps, in order.
pub fn complete(done: &[&str]) -> bool {
    done == PLANNED
}

/// What `summary.json` reports.
#[derive(Debug, Clone)]
pub struct Facts<'a> {
    /// The suite's name.
    pub suite: &'a str,
    /// The suite passed and nothing outside the allowlist was seen.
    pub passed: bool,
    /// The finish step (network audit, ledger export and artefacts, `fort` stopped, DNS stubs
    /// alive, egress evidence read, teardown) found no failure. Kept apart from `passed`, which a
    /// suite's own failure also clears, so M20a's release gate can tell an exit 1 from an
    /// accepted blocked step from one the finish step caused (#212 Fable final at ab8415dac).
    pub finish_clean: bool,
    /// The suite's one libtest failure is a blocked step it recorded after every step ran and its
    /// restore succeeded, not a failed restore or a crash (`verdict::blocked_only`).
    pub blocked_only: bool,
    /// The steps recorded, in order.
    pub done: &'a [&'a str],
    /// Steps accepted although not passed, by name (the security suite's threat 37).
    pub accepted: &'a [String],
    /// Manifest entries rewritten for this run's binaries.
    pub rewritten: &'a [String],
    /// Connections outside the allowlist.
    pub connections: usize,
    /// Names outside the allowlist.
    pub names: usize,
    /// Names answered with a test fake's address.
    pub fixed_answers: usize,
}

/// The summary text. A run that is not complete never reports `passed`.
pub fn json(f: &Facts) -> String {
    let complete = complete(f.done);
    serde_json::json!({
        "suite": f.suite,
        "passed": f.passed && complete,
        "complete": complete,
        "finish_clean": f.finish_clean && complete,
        "blocked_only": f.blocked_only && complete,
        "steps": f.done,
        "accepted_steps": f.accepted,
        "manifest_rewritten": !f.rewritten.is_empty(),
        "rewritten": f.rewritten,
        "unexpected_connections": f.connections,
        "unexpected_names": f.names,
        // Names answered with a test fake's address (never an allow); see dns/fixed_answers.jsonl.
        "fixed_answers": f.fixed_answers,
    })
    .to_string()
}

/// Writes the incomplete summary a run starts with.
pub fn write_initial(dir: &Path, suite: &str) {
    let facts = Facts {
        suite,
        passed: false,
        finish_clean: false,
        blocked_only: false,
        done: &[],
        accepted: &[],
        rewritten: &[],
        connections: 0,
        names: 0,
        fixed_answers: 0,
    };
    let _ = std::fs::write(dir.join("summary.json"), json(&facts));
}

#[cfg(test)]
#[path = "summary_tests.rs"]
mod tests;
