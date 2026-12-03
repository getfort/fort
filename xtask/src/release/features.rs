//! The release build graph as `cargo tree` reports it (normal and build edges for the release
//! target; dev-dependencies are not in it), and the refusal of the test-only `testkit-endpoints`
//! feature anywhere in it (design/08 §7.3, card Goal).

use std::path::Path;

use super::exec::{self, Call, Runner, arg};
use crate::report::{Finding, Result};

/// The test-only feature no release binary may carry.
pub const TESTKIT_FEATURE: &str = "testkit-endpoints";

/// One package of the build graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeLine {
    /// Package name.
    pub name: String,
    /// Its version.
    pub version: String,
    /// The features it is built with.
    pub features: Vec<String>,
}

/// `cargo tree -p <packages…> -e normal,build --target <target>`, every package once per line.
pub fn tree(
    runner: &dyn Runner,
    root: &Path,
    packages: &[&str],
    target: &str,
    offline: bool,
) -> Result<Vec<TreeLine>> {
    let mut call = Call::new("cargo", ["tree"]).cwd(&arg(root)?);
    for package in packages {
        call = call.args(["-p", package]);
    }
    call = call.args(["-e", "normal,build", "--target", target]);
    call = call.args([
        "--prefix",
        "none",
        "--no-dedupe",
        "-f",
        "{p}|{f}",
        "--locked",
    ]);
    if offline {
        call = call.args(["--offline"]);
    }
    let text = exec::text(runner, &call)?;
    let mut out: Vec<TreeLine> = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let (package, features) = line.split_once('|').unwrap_or((line, ""));
        let mut words = package.split_whitespace();
        let (Some(name), Some(version)) = (words.next(), words.next()) else {
            return Err(exec::refuse(
                "cargo tree",
                format!("unexpected line `{line}`"),
            ));
        };
        let version = version.strip_prefix('v').unwrap_or(version).to_owned();
        let features: Vec<String> = features
            .split(',')
            .map(str::trim)
            .filter(|f| !f.is_empty() && *f != "(*)")
            .map(str::to_owned)
            .collect();
        match out
            .iter_mut()
            .find(|l| l.name == name && l.version == version)
        {
            Some(seen) => seen.features.extend(features),
            None => out.push(TreeLine {
                name: name.to_owned(),
                version,
                features,
            }),
        }
    }
    for line in &mut out {
        line.features.sort();
        line.features.dedup();
    }
    out.sort_by(|a, b| (&a.name, &a.version).cmp(&(&b.name, &b.version)));
    Ok(out)
}

/// Refuses, naming the package, any `testkit-endpoints` in the build graph of `packages`.
pub fn check_no_testkit(
    runner: &dyn Runner,
    root: &Path,
    packages: &[&str],
    target: &str,
    offline: bool,
) -> Result<Vec<Finding>> {
    Ok(tree(runner, root, packages, target, offline)?
        .into_iter()
        .filter(|l| l.features.iter().any(|f| f == TESTKIT_FEATURE))
        .map(|l| {
            Finding::new(
                "RELEASE",
                format!(
                    "{} {} is built with `{TESTKIT_FEATURE}` for {target}; it is test-only and never in a release",
                    l.name, l.version
                ),
            )
        })
        .collect())
}
