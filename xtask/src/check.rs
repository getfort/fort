//! `cargo xtask check`: every CI rule, in order. All steps run even after a failure so one
//! run reports everything; any finding or error fails the command.

use std::path::Path;

use crate::report::{Finding, Result};
use crate::{console, deps, migrations, query_metadata, schema, size, sql, tools};

/// One step of `check`; the `check-*` subcommands run one each.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// `cargo fmt --check`.
    Fmt,
    /// clippy `-D warnings` with the generated `disallowed-*` rules.
    Clippy,
    /// ARC-008.
    Size,
    /// ARC-001…005, ARC-009, ARC-010, ARC-017, TLH-014, OPM-003.
    Deps,
    /// ARC-011, ARC-013.
    Migrations,
    /// ARC-012.
    Schema,
    /// ARC-015, ARC-016.
    SqlPortable,
    /// ARC-010: the offline query metadata, checked live against each query's own database.
    QueryMetadata,
    /// ARC-009 (`cargo public-api` denylist).
    PublicApi,
    /// `cargo deny`.
    Deny,
    /// rustdoc with warnings denied (missing docs).
    Docs,
    /// `cargo xtask console check` when the console, the protos or its checks changed (CON-005, M22c).
    Console,
}

/// Every step, in the order `check` runs them.
pub const ALL: &[Step] = &[
    Step::Fmt,
    Step::Clippy,
    Step::Size,
    Step::Deps,
    Step::Migrations,
    Step::Schema,
    Step::SqlPortable,
    Step::QueryMetadata,
    Step::PublicApi,
    Step::Deny,
    Step::Docs,
    Step::Console,
];

/// What a step found.
#[derive(Debug, Default)]
pub struct Outcome {
    /// Rule violations.
    pub findings: Vec<Finding>,
    /// A tool reported problems on its own output.
    pub tool_failed: bool,
    /// Warnings and notes (do not fail).
    pub notes: Vec<String>,
}

impl Outcome {
    fn findings(findings: Vec<Finding>) -> Self {
        Self {
            findings,
            ..Self::default()
        }
    }

    fn tool(ok: bool) -> Self {
        Self {
            tool_failed: !ok,
            ..Self::default()
        }
    }

    /// Whether the step passed.
    pub fn passed(&self) -> bool {
        self.findings.is_empty() && !self.tool_failed
    }
}

impl Step {
    /// Name used in output.
    pub fn name(self) -> &'static str {
        match self {
            Self::Fmt => "fmt",
            Self::Clippy => "clippy",
            Self::Size => "check-size",
            Self::Deps => "check-deps",
            Self::Migrations => "check-migrations",
            Self::Schema => "check-schema",
            Self::SqlPortable => "check-sql-portable",
            Self::QueryMetadata => "check-query-metadata",
            Self::PublicApi => "public-api",
            Self::Deny => "deny",
            Self::Docs => "docs",
            Self::Console => "console",
        }
    }

    /// Runs the step on the repository at `root`; `base` is the migrations baseline.
    pub fn run(self, root: &Path, base: &str) -> Result<Outcome> {
        Ok(match self {
            Self::Fmt => Outcome::tool(tools::fmt(root)?),
            Self::Clippy => Outcome::tool(tools::clippy(root)?),
            Self::Size => {
                let mut report = size::check_size(root)?;
                report.findings.extend(size::tracked_in_skipped(root)?);
                Outcome {
                    findings: report.findings,
                    tool_failed: false,
                    notes: report.warnings,
                }
            }
            Self::Deps => Outcome::findings(deps::check_deps(root, true)?),
            Self::Migrations => {
                let in_ci = std::env::var("CI").is_ok_and(|v| v == "true");
                let report = migrations::check_migrations(root, base, in_ci)?;
                Outcome {
                    findings: report.findings,
                    tool_failed: false,
                    notes: report.notes,
                }
            }
            Self::Schema => Outcome::findings(schema::check_schema(root)?),
            Self::SqlPortable => Outcome::findings(sql::check_sql_portable(root)?),
            Self::QueryMetadata => {
                Outcome::findings(query_metadata::check_query_metadata(root, false)?)
            }
            Self::PublicApi => Outcome::findings(tools::public_api(root)?),
            Self::Deny => Outcome::tool(tools::deny(root)?),
            Self::Docs => Outcome::tool(tools::docs(root)?),
            Self::Console => {
                if console::changed(root, base)? {
                    Outcome::tool(console::run(root, console::Action::Check)?)
                } else {
                    Outcome {
                        notes: vec![format!(
                            "console/, proto/ and the console checks unchanged against {base}: skipped"
                        )],
                        ..Outcome::default()
                    }
                }
            }
        })
    }
}

/// Runs `steps`, printing each result; returns whether all passed.
pub fn run_steps(root: &Path, base: &str, steps: &[Step]) -> bool {
    let mut failed = Vec::new();
    for &step in steps {
        let passed = match step.run(root, base) {
            Ok(outcome) => {
                for note in &outcome.notes {
                    eprintln!("xtask {}: note: {note}", step.name());
                }
                for finding in &outcome.findings {
                    eprintln!("{finding}");
                }
                outcome.passed()
            }
            Err(err) => {
                eprintln!("xtask {}: error: {err}", step.name());
                false
            }
        };
        eprintln!(
            "xtask {}: {}",
            step.name(),
            if passed { "ok" } else { "FAILED" }
        );
        if !passed {
            failed.push(step.name());
        }
    }
    if !failed.is_empty() {
        eprintln!("xtask: failed: {}", failed.join(", "));
    }
    failed.is_empty()
}
