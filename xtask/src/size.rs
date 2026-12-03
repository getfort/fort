//! `check-size` (ARC-008): no Rust source file over 500 counted lines; a warning over 400.

use std::path::Path;

use crate::report::{Finding, Result};
use crate::rules::source::{SIZE_GENERATED, SIZE_MAX, SIZE_WARN, SKIP_PATHS};
use crate::rust_lex;
use crate::{cmd, fsutil};

/// Findings (over the limit) and warnings (over the soft limit).
#[derive(Debug, Default)]
pub struct SizeReport {
    /// Files over [`SIZE_MAX`] counted lines.
    pub findings: Vec<Finding>,
    /// Files over [`SIZE_WARN`] counted lines.
    pub warnings: Vec<String>,
}

/// Counted lines of a Rust source: non-blank lines that are not only comment.
pub fn counted_lines(src: &str) -> usize {
    rust_lex::lex(src).counted_lines
}

/// Whether a repository-relative path is exempt: a listed generated file, or a test fixture
/// under the `tests/fixtures/` of `xtask` or of a crate or bin.
pub fn is_exempt(rel_path: &str) -> bool {
    let in_crate = match rel_path.split_once('/') {
        Some(("crates" | "bins", rest)) => rest.split_once('/').map_or("", |(_, r)| r),
        Some(("xtask", rest)) => rest,
        _ => "",
    };
    SIZE_GENERATED.contains(&rel_path) || in_crate.starts_with("tests/fixtures/")
}

/// Checks every `.rs` file under `root`.
pub fn check_size(root: &Path) -> Result<SizeReport> {
    let mut report = SizeReport::default();
    for path in fsutil::files(root, "", &["rs"])? {
        let rel = fsutil::rel(root, &path);
        if is_exempt(&rel) {
            continue;
        }
        let lines = counted_lines(&fsutil::read(&path)?);
        if lines > SIZE_MAX {
            report.findings.push(
                Finding::new(
                    "ARC-008",
                    format!("{lines} counted lines (limit {SIZE_MAX}; split by responsibility)"),
                )
                .at(rel),
            );
        } else if lines > SIZE_WARN {
            report.warnings.push(format!(
                "{rel}: {lines} counted lines (aim for {SIZE_WARN})"
            ));
        }
    }
    Ok(report)
}

/// ARC-008: files git tracks under a [`SKIP_PATHS`] directory. The walkers never enter those
/// directories, so a tracked file there would escape every rule; each one is a finding.
pub fn tracked_in_skipped(root: &Path) -> Result<Vec<Finding>> {
    let listed = cmd::stdout(
        cmd::git(root)
            .args(["ls-files", "-z", "--"])
            .args(SKIP_PATHS),
    )?;
    Ok(listed
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(|p| {
            Finding::new(
                "ARC-008",
                "tracked file in a directory the CI rules skip; remove it from git",
            )
            .at(p)
        })
        .collect())
}
