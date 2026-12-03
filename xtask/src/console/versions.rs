//! The exact node and pnpm versions the console is built with (plan M22c). `console/package.json`
//! names the same two versions (`engines.node`, `packageManager`); a mismatch is a finding.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

use crate::cmd;
use crate::report::{Finding, Result};

/// The node version, exactly (`node --version` prints it with a leading `v`).
pub const NODE: &str = "22.23.4";
/// The pnpm version, exactly.
pub const PNPM: &str = "10.28.0";

const CONTRACT: &str = "CONSOLE";

/// Runs `node --version` and `pnpm --version` in `console/` and compares them, and
/// `package.json`, with the pins.
pub fn check_versions(console: &Path) -> Result<Vec<Finding>> {
    let probe = |tool: &str| {
        let mut command = Command::new(tool);
        command.arg("--version").current_dir(console);
        cmd::stdout(&mut command).ok()
    };
    let package = crate::fsutil::read(&console.join("package.json"))?;
    Ok(version_findings(
        probe("node").as_deref(),
        probe("pnpm").as_deref(),
        &package,
    ))
}

/// Findings for the given `--version` outputs (`None`: the tool didn't run) and `package.json`.
pub fn version_findings(
    node: Option<&str>,
    pnpm: Option<&str>,
    package_json: &str,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    match node.map(str::trim) {
        None => findings.push(Finding::new(
            CONTRACT,
            format!("node not found; install exactly v{NODE} (console/README.md)"),
        )),
        Some(found) if found != format!("v{NODE}") => findings.push(Finding::new(
            CONTRACT,
            format!("node {found} found; the console needs exactly v{NODE} (console/README.md)"),
        )),
        Some(_) => {}
    }
    match pnpm.map(str::trim) {
        None => findings.push(Finding::new(
            CONTRACT,
            format!("pnpm not found; install exactly {PNPM} (console/README.md)"),
        )),
        Some(found) if found != PNPM => findings.push(Finding::new(
            CONTRACT,
            format!("pnpm {found} found; the console needs exactly {PNPM} (console/README.md)"),
        )),
        Some(_) => {}
    }
    let package: Value = serde_json::from_str(package_json).unwrap_or(Value::Null);
    let pins = [
        (
            "engines.node",
            package.pointer("/engines/node"),
            NODE.to_owned(),
        ),
        (
            "packageManager",
            package.pointer("/packageManager"),
            format!("pnpm@{PNPM}"),
        ),
    ];
    for (field, found, want) in pins {
        if found.and_then(Value::as_str) != Some(want.as_str()) {
            let shown = found.map_or_else(|| "missing".to_owned(), ToString::to_string);
            findings.push(Finding::new(
                CONTRACT,
                format!(
                    "console/package.json {field} is {shown}; it must be \"{want}\" (xtask/src/console/versions.rs)"
                ),
            ));
        }
    }
    findings.sort();
    findings
}
