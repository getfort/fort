//! `cargo xtask console {check,build,dev}` (build-plan M22c, design/17 §2.5, §3.8): the checks and
//! the build of the TypeScript console in `console/`. Every step runs even after a failure so one
//! run reports everything; a step that cannot run fails (fail closed). `cargo xtask check` runs
//! `console check` only when the console, the protos or the console checks themselves changed
//! against its baseline ([`WATCHED`]), so Rust-only contributors never need node.

pub mod dist_scan;
pub mod licences;
pub mod versions;

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::report::{Finding, Result};
use crate::{cmd, fsutil};

/// What `cargo xtask console` does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Every check, then a production build and its `dist` scan.
    Check,
    /// The production build into `console/dist`, then the `dist` scan.
    Build,
    /// The demo on `http://127.0.0.1:5173` with the seed data and no fortd (foreground).
    Dev,
}

/// What makes `cargo xtask check` run the console check: the console, the protos it is generated
/// from, and the checks themselves (so a PR that weakens them runs them on the real console).
pub const WATCHED: &[&str] = &[
    "console",
    "proto",
    "xtask/src/console.rs",
    "xtask/src/console",
    ".github/workflows/console.yml",
];

/// Where scratch builds go: inside the git-ignored `node_modules`, which the walkers skip.
const SCRATCH: &str = "node_modules/.fort-xtask";

/// Runs `action` on the repository at `root`; returns whether every step passed.
pub fn run(root: &Path, action: Action) -> Result<bool> {
    let dir = root.join("console");
    let mut steps = Steps::default();
    steps.findings("versions", versions::check_versions(&dir));
    steps.tool("install", pnpm(&dir, &["install", "--frozen-lockfile"]));
    match action {
        Action::Dev => {
            if steps.ok() {
                steps.tool("dev", pnpm(&dir, &["dev"]));
            }
        }
        Action::Build => {
            steps.tool("build", pnpm(&dir, &["build"]));
            steps.findings("dist-scan", scan_dist(&dir));
        }
        Action::Check => {
            steps.findings("generated", gen_up_to_date(&dir));
            for script in ["typecheck", "lint", "knip", "test"] {
                steps.tool(script, pnpm(&dir, &[script]));
            }
            steps.findings("licences", licence_findings(&dir));
            steps.tool(
                "audit",
                pnpm(&dir, &["audit", "--prod", "--audit-level", "high"]),
            );
            steps.tool("build", pnpm(&dir, &["build"]));
            steps.findings("dist-scan", scan_dist(&dir));
            steps.findings("demo-detected", demo_detected(&dir));
        }
    }
    Ok(steps.finish())
}

/// Whether any [`WATCHED`] path differs from `base` (committed, staged, unstaged or untracked).
/// A `base` that doesn't resolve counts as changed, so the console check runs (fail closed).
pub fn changed(root: &Path, base: &str) -> Result<bool> {
    let resolves = cmd::output(cmd::git(root).args([
        "rev-parse",
        "--verify",
        "--quiet",
        &format!("{base}^{{commit}}"),
    ]))?;
    if !resolves.status.success() {
        return Ok(true);
    }
    let diff = cmd::stdout(
        cmd::git(root)
            .args(["diff", "--name-only", base, "--"])
            .args(WATCHED),
    )?;
    let untracked = cmd::stdout(
        cmd::git(root)
            .args(["ls-files", "--others", "--exclude-standard", "--"])
            .args(WATCHED),
    )?;
    Ok(!diff.trim().is_empty() || !untracked.trim().is_empty())
}

fn pnpm(dir: &Path, args: &[&str]) -> Result<bool> {
    cmd::status(Command::new("pnpm").args(args).current_dir(dir))
}

fn scan_dist(dir: &Path) -> Result<Vec<Finding>> {
    let allow = fsutil::read(&dir.join("urls.allow"))?;
    dist_scan::scan(&dir.join("dist"), &allow)
}

/// The demo, built minified in demo mode, must be caught by the `dist` scan: this proves the scan
/// would refuse a production build that pulled the demo in.
fn demo_detected(dir: &Path) -> Result<Vec<Finding>> {
    let out = scratch(dir, "demo-probe")?;
    let out_arg = out.to_string_lossy().into_owned();
    let built = pnpm(
        dir,
        &[
            "exec",
            "vite",
            "build",
            "--mode",
            "demo",
            "--outDir",
            &out_arg,
            "--emptyOutDir",
            "--logLevel",
            "warn",
        ],
    )?;
    let allow = fsutil::read(&dir.join("urls.allow"))?;
    let caught = built
        && dist_scan::scan(&out, &allow)?
            .iter()
            .any(|f| f.message.contains(dist_scan::DEMO_MARKER));
    Ok(if caught {
        Vec::new()
    } else {
        vec![Finding::new(
            "CON-005",
            "a minified demo build was not caught by the dist scan (demo marker missing)",
        )]
    })
}

/// `src/gen` must equal a fresh `buf generate`, file for file and byte for byte.
fn gen_up_to_date(dir: &Path) -> Result<Vec<Finding>> {
    let out = scratch(dir, "gen")?;
    let out_arg = out.to_string_lossy().into_owned();
    if !pnpm(dir, &["exec", "buf", "generate", "-o", &out_arg])? {
        return Ok(vec![Finding::new("CONSOLE", "buf generate failed")]);
    }
    let fresh = out.join("src/gen");
    let committed = dir.join("src/gen");
    let list = |root: &Path| -> Result<Vec<String>> {
        Ok(dist_scan::all_files(root)?
            .iter()
            .map(|p| fsutil::rel(root, p))
            .collect())
    };
    let (want, have) = (list(&fresh)?, list(&committed)?);
    let mut findings = Vec::new();
    for rel in want.iter().chain(have.iter()) {
        let same = std::fs::read(fresh.join(rel)).ok() == std::fs::read(committed.join(rel)).ok();
        if !same {
            findings.push(
                Finding::new(
                    "CONSOLE",
                    "out of date with proto/; run `pnpm --dir console gen`",
                )
                .at(format!("console/src/gen/{rel}")),
            );
        }
    }
    findings.sort();
    findings.dedup();
    Ok(findings)
}

fn licence_findings(dir: &Path) -> Result<Vec<Finding>> {
    let json = cmd::stdout(
        Command::new("pnpm")
            .args(["licenses", "list", "--prod", "--json"])
            .current_dir(dir),
    )?;
    licences::check_licences(&json)
}

/// An empty scratch directory under `console/node_modules`.
fn scratch(dir: &Path, name: &str) -> Result<PathBuf> {
    let path = dir.join(SCRATCH).join(name);
    if path.exists() {
        std::fs::remove_dir_all(&path).map_err(crate::report::XtaskError::io(&path))?;
    }
    std::fs::create_dir_all(&path).map_err(crate::report::XtaskError::io(&path))?;
    Ok(path)
}

/// Step results, printed as `xtask console <step>: ok|FAILED` like `cargo xtask check`.
#[derive(Default)]
struct Steps {
    failed: Vec<&'static str>,
}

impl Steps {
    fn tool(&mut self, name: &'static str, result: Result<bool>) {
        let passed = result.unwrap_or_else(|err| {
            eprintln!("xtask console {name}: error: {err}");
            false
        });
        self.report(name, passed);
    }

    fn findings(&mut self, name: &'static str, result: Result<Vec<Finding>>) {
        let passed = match result {
            Ok(findings) => {
                for finding in &findings {
                    eprintln!("{finding}");
                }
                findings.is_empty()
            }
            Err(err) => {
                eprintln!("xtask console {name}: error: {err}");
                false
            }
        };
        self.report(name, passed);
    }

    fn report(&mut self, name: &'static str, passed: bool) {
        eprintln!(
            "xtask console {name}: {}",
            if passed { "ok" } else { "FAILED" }
        );
        if !passed {
            self.failed.push(name);
        }
    }

    fn ok(&self) -> bool {
        self.failed.is_empty()
    }

    fn finish(self) -> bool {
        if !self.failed.is_empty() {
            eprintln!("xtask console: failed: {}", self.failed.join(", "));
        }
        self.failed.is_empty()
    }
}
