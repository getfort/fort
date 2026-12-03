//! The finish step's commands as data (SPA-548). Every command in it has a time limit: a
//! command that runs past it is stopped and named, the steps after it still run, and the stalls
//! come back as values that [`record_stalls`] turns into a failed run. A step that exits
//! non-zero, or cannot be started, is ignored: a table that is already gone is normal.

use std::io;
use std::path::Path;
use std::process::{Command, Output};
use std::time::Duration;

use fort_e2e::bounded::{self, Bound};

use super::{guard, isolate, limit, netns};
use crate::report::XtaskError;

/// One command of the finish step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// The program and its arguments.
    pub argv: Vec<String>,
    /// The most it may run.
    pub limit: Duration,
    /// What to run by hand if it stalls.
    pub hand: String,
}

impl Step {
    /// `argv` with a limit of `secs` seconds; the hand command is `argv` itself.
    pub fn new(argv: &[&str], secs: u64) -> Self {
        Self {
            argv: argv.iter().map(|a| (*a).to_owned()).collect(),
            limit: Duration::from_secs(secs),
            hand: argv.join(" "),
        }
    }
}

/// Runs one step: [`real`], or a stand-in in a test.
pub type Runner<'a> = dyn Fn(&Step) -> io::Result<Output> + 'a;

/// Runs **every** step in order, whatever an earlier one did; one line per step that stalled.
#[must_use]
pub fn run_steps(steps: &[Step], run: &Runner<'_>) -> Vec<String> {
    steps
        .iter()
        .filter_map(|step| match run(step) {
            Err(e) if bounded::stalled(&e) => Some(format!("{e}; by hand: {}", step.hand)),
            _ => None,
        })
        .collect()
}

/// The runner the run uses: a bounded command in its own process group, reported to the
/// process-wide watcher so a second signal stops it.
pub fn real() -> impl Fn(&Step) -> io::Result<Output> {
    |step| {
        let (program, args) = step
            .argv
            .split_first()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "an empty command"))?;
        bounded::run_within(
            Command::new(program).args(args),
            Bound::new(step.limit),
            &limit::track,
        )
    }
}

/// Kills every guarded call still alive. `kill`, not `stop`: `stop` can wait up to 90 s for a
/// unit.
pub fn sweep_steps() -> Vec<Step> {
    vec![Step::new(
        &[
            "systemctl",
            "kill",
            "--signal=KILL",
            "fort-e2e-cli-*.service",
        ],
        30,
    )]
}

/// The whole teardown, in order: the sweep of guarded calls, the guard, the resolver's
/// isolation (its drop-ins are in `systemd_dir`), the namespace, and a check that the guard's
/// table is gone. Every part runs; the stalls (and a table still there) come back.
#[must_use]
pub fn teardown_all(systemd_dir: &Path, run: &Runner<'_>) -> Vec<String> {
    let mut stalls = run_steps(&sweep_steps(), run);
    stalls.extend(guard::remove_with(run));
    stalls.extend(isolate::restore_with(systemd_dir, run));
    stalls.extend(netns::remove_with(run));
    stalls.extend(guard::table_still_present(run));
    stalls
}

/// An error naming the stalls, if there are any: setup that removes leftovers first must not
/// go on over a leftover it could not remove.
pub fn stalls_to_error(stalls: &[String]) -> crate::report::Result<()> {
    if stalls.is_empty() {
        Ok(())
    } else {
        Err(XtaskError::E2e(format!(
            "leftover state could not be removed: {}",
            stalls.join("; ")
        )))
    }
}

/// Fails the run for the stalls, naming **all** of them, and prints each as it is recorded. An
/// earlier failure stays first, with the stall lines after it: nothing is lost behind it.
pub fn record_stalls(failure: &mut Option<XtaskError>, stalls: &[String]) {
    if stalls.is_empty() {
        return;
    }
    for stall in stalls {
        eprintln!("xtask e2e: teardown stalled: {stall}");
    }
    let all = format!(
        "teardown stalled ({}): {}",
        stalls.len(),
        stalls.join(" | ")
    );
    *failure = Some(match failure.take() {
        Some(earlier) => XtaskError::E2e(format!("{earlier}; {all}")),
        None => XtaskError::E2e(all),
    });
}

#[cfg(test)]
#[path = "teardown_tests.rs"]
mod tests;
