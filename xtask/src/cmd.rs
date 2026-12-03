//! Running external tools. A tool that is missing or exits non-zero is an error, never a
//! pass.

use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, Output};

use crate::report::{Result, XtaskError};

/// The `cargo` that runs xtask (cargo sets `CARGO`), else `cargo` from `PATH`.
pub fn cargo() -> Command {
    Command::new(std::env::var_os("CARGO").unwrap_or_else(|| OsString::from("cargo")))
}

/// `git -C <root>`.
pub fn git(root: &Path) -> Command {
    let mut command = Command::new("git");
    command.arg("-C").arg(root);
    command
}

pub(crate) fn describe(command: &Command) -> String {
    let mut line = command.get_program().to_string_lossy().into_owned();
    for arg in command.get_args() {
        line.push(' ');
        line.push_str(&arg.to_string_lossy());
    }
    line
}

/// Runs `command` and captures its output, whatever its exit status.
pub fn output(command: &mut Command) -> Result<Output> {
    command.output().map_err(|e| XtaskError::Command {
        command: describe(command),
        detail: e.to_string(),
    })
}

/// Runs `command`, capturing stdout; a non-zero exit is an error carrying stderr.
pub fn stdout(command: &mut Command) -> Result<String> {
    let out = output(command)?;
    if !out.status.success() {
        return Err(XtaskError::Command {
            command: describe(command),
            detail: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        });
    }
    String::from_utf8(out.stdout).map_err(|e| XtaskError::Command {
        command: describe(command),
        detail: e.to_string(),
    })
}

/// Runs `command` with inherited output; returns whether it exited 0.
pub fn status(command: &mut Command) -> Result<bool> {
    eprintln!("xtask: running `{}`", describe(command));
    command
        .status()
        .map(|s| s.success())
        .map_err(|e| XtaskError::Command {
            command: describe(command),
            detail: e.to_string(),
        })
}
