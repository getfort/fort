//! `cargo xtask e2e`: an end-to-end suite on a disposable Ubuntu 24.04 machine with Docker and
//! OpenShell (task M18a). The command picks one of two paths ([`host::place`]): a VM it
//! provisions itself, or the machine it runs on when that machine is marked disposable.

use std::path::Path;

use crate::report::{Result, XtaskError};

pub mod artefacts;
pub mod binhome;
pub mod escape;
pub mod guard;
pub mod host;
pub mod images;
pub mod isolate;
pub mod limit;
pub mod modelca;
pub mod netns;
pub mod ownname;
pub mod previous;
pub mod run;
pub mod slowest;
pub mod stage;
pub mod summary;
pub mod synthetic;
pub mod teardown;
pub mod verdict;
pub mod vm;

/// The harness crate's manifest, whose `[[test]]` targets are the suites.
pub const HARNESS_MANIFEST: &str = "tests/e2e/harness/Cargo.toml";
/// The suite `--suite` defaults to.
pub const DEFAULT_SUITE: &str = "smoke";

/// What `cargo xtask e2e` was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opts {
    /// The suite: the name of a `[[test]]` target of `fort-e2e`, run as
    /// `cargo test -p fort-e2e --test <suite> -- --ignored`. A later suite (M18b–M18d, M19,
    /// M22j) adds only its own `[[test]]` entry and directory.
    pub suite: String,
    /// Keep the VM and the egress guard after the run.
    pub keep: bool,
}

/// The `[[test]]` target names in the harness manifest text.
pub fn test_targets(manifest: &str) -> Result<Vec<String>> {
    let doc: toml::Table = manifest
        .parse()
        .map_err(|e: toml::de::Error| XtaskError::E2e(format!("{HARNESS_MANIFEST}: {e}")))?;
    Ok(doc
        .get("test")
        .and_then(toml::Value::as_array)
        .map(|tests| {
            tests
                .iter()
                .filter_map(|t| t.get("name")?.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default())
}

impl Opts {
    /// The options for `--suite <name>` (default `smoke`) and `--keep`; a name that is not a
    /// `[[test]]` target of the harness is refused.
    pub fn parse(root: &Path, suite: Option<&str>, keep: bool) -> Result<Self> {
        let path = root.join(HARNESS_MANIFEST);
        let text = std::fs::read_to_string(&path).map_err(XtaskError::io(&path))?;
        let known = test_targets(&text)?;
        let suite = suite.unwrap_or(DEFAULT_SUITE);
        if !known.iter().any(|k| k == suite) {
            return Err(XtaskError::E2e(format!(
                "unknown suite `{suite}` (a [[test]] target of {HARNESS_MANIFEST}; known: {})",
                known.join(", ")
            )));
        }
        Ok(Self {
            suite: suite.to_owned(),
            keep,
        })
    }
}

/// Prints the suites (the `[[test]]` targets), one per line.
pub fn list(root: &Path) -> Result<()> {
    let path = root.join(HARNESS_MANIFEST);
    let text = std::fs::read_to_string(&path).map_err(XtaskError::io(&path))?;
    for suite in test_targets(&text)? {
        println!("{suite}");
    }
    Ok(())
}

/// Runs the suite on the path this machine allows: a VM it provisions, or this machine when it
/// is marked disposable.
pub fn run(root: &Path, opts: &Opts) -> Result<()> {
    match host::place(&host::Env::real()) {
        host::Place::Vm => vm::run(root, opts),
        host::Place::InPlace => run::in_place(root, opts),
    }
}

#[cfg(test)]
#[path = "mod_tests.rs"]
mod tests;
