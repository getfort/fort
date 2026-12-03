//! Keeping guarded sources away from systemd-resolved's own interfaces, so the only way to
//! resolve a name is port 53, which the guard rewrites to the stub: runtime drop-ins on Fort's
//! units; then `docker.service` and `containerd.service` get the guarded set and are restarted so
//! their cgroup IDs enter it. Their mount namespaces are left alone (see
//! [`guard::RUNTIME_UNITS`]). Fort's units pick the drop-ins up when `fort up` first starts them.

use std::path::Path;
use std::process::Command;

use fort_e2e::selftest;

use super::guard;
use super::teardown::{self, Runner, Step, run_steps};
use crate::cmd;
use crate::report::{Result, XtaskError};

/// Where runtime drop-ins go: `/run`, so they are never part of rendered config (no drift).
pub const SYSTEMD_DIR: &str = "/run/systemd/system";

fn systemctl(args: &[&str]) -> Result<()> {
    cmd::stdout(Command::new("systemctl").args(args)).map(drop)
}

/// Writes the drop-ins, reloads systemd and restarts `containerd` and `docker`, so their cgroup
/// IDs enter the guarded set.
pub fn isolate_resolver() -> Result<()> {
    guard::write_dropins(Path::new(SYSTEMD_DIR))?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["restart", "containerd.service", "docker.service"])
}

/// The commands that follow the removal of the drop-ins: reload (60 s), and restart what
/// `isolate_resolver` restarted (180 s).
pub fn restore_steps() -> Vec<Step> {
    vec![
        Step::new(&["systemctl", "daemon-reload"], 60),
        Step::new(
            &[
                "systemctl",
                "restart",
                "containerd.service",
                "docker.service",
            ],
            180,
        ),
    ]
}

/// [`restore`] through `run`, with the drop-ins in `systemd_dir`: the stalls, one line each.
#[must_use]
pub fn restore_with(systemd_dir: &Path, run: &Runner<'_>) -> Vec<String> {
    guard::remove_dropins(systemd_dir);
    run_steps(&restore_steps(), run)
}

/// Removes the drop-ins and restarts what `isolate_resolver` restarted, with time limits: the
/// stalls, one line each.
#[must_use]
pub fn restore() -> Vec<String> {
    restore_with(Path::new(SYSTEMD_DIR), &teardown::real())
}

/// Every guarded running unit's cgroup ID must be in `guarded_cgroups`, or the guard would
/// silently miss it.
pub fn verify_sets() -> Result<()> {
    for unit in guard::UNITS {
        let active = Command::new("systemctl")
            .args(["is-active", "--quiet", unit])
            .status()
            .is_ok_and(|s| s.success());
        if active {
            selftest::in_guarded_set(unit).map_err(XtaskError::E2e)?;
        }
    }
    Ok(())
}
