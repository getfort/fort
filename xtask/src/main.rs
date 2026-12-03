//! `cargo xtask`: repository automation for Fort. Several subcommands may be given in one
//! call (`cargo xtask check-migrations check-schema`); they run in order.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::path::Path;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use xtask::check::{self, Step};
use xtask::report::Result;
use xtask::rules::sql::DEFAULT_BASE;
use xtask::{console, contracts, e2e, query_metadata, release, vectors};

/// Repository automation for Fort.
#[derive(Debug, Parser)]
#[command(name = "xtask", about, long_about = None)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

/// The `cargo xtask` subcommands (build-plan M01b).
#[derive(Debug, Clone, Subcommand)]
enum Command {
    /// Run every CI rule: fmt, clippy, size, deps, migrations, schema, SQL, public API, deny, docs.
    Check {
        /// Baseline for the migration checks.
        #[arg(long, default_value = DEFAULT_BASE)]
        base: String,
    },
    /// Fail on any Rust source file over 500 counted lines (ARC-008).
    CheckSize,
    /// Enforce the architecture §B dependency table and the symbol rules (ARC-001…005,
    /// ARC-009, ARC-010, ARC-017, TLH-014, OPM-003).
    CheckDeps,
    /// Keep applied migrations immutable and new ones additive (ARC-011, ARC-013).
    CheckMigrations {
        /// Baseline ref; a missing ref means "no baseline".
        #[arg(long, default_value = DEFAULT_BASE)]
        base: String,
    },
    /// Migrate empty databases and check org scoping (ARC-012).
    CheckSchema,
    /// Reject SQL outside the portable subset and core references to plugin tables
    /// (ARC-015, ARC-016).
    CheckSqlPortable,
    /// Check every query's offline metadata against a fresh copy of the database that owns it
    /// (ARC-010).
    CheckQueryMetadata {
        /// For a new or changed query: build fort-store against a scaffold database and write
        /// candidate metadata to `target/query-metadata/` for review. Never passes as a check.
        #[arg(long)]
        bootstrap: bool,
    },
    /// Regenerate and check the shared test vectors (task M03c).
    Vectors,
    /// Run an end-to-end suite on a disposable Ubuntu 24.04 machine with Docker and OpenShell
    /// (task M18a).
    E2e {
        /// The suite to run (`smoke`).
        #[arg(long)]
        suite: Option<String>,
        /// Keep the VM and the egress guard after the run, for debugging.
        #[arg(long)]
        keep: bool,
        /// Print the suites (the `[[test]]` targets of `fort-e2e`) and exit.
        #[arg(long)]
        list: bool,
    },
    /// Build, assemble, verify and sign a release (task M20a).
    Release {
        /// What to do.
        #[command(subcommand)]
        action: release::Action,
    },
    /// Fail on any contract ID that no test cites (build-plan §9; a release gate, task M20a).
    Contracts,
    /// The TypeScript console in `console/` (task M22c): `check`, `build` or `dev`.
    Console {
        /// What to do.
        #[command(subcommand)]
        action: ConsoleAction,
    },
}

/// `cargo xtask console <action>`.
#[derive(Debug, Clone, Copy, Subcommand)]
enum ConsoleAction {
    /// Every console check (versions, generated code, tsc, eslint, knip, vitest, licences,
    /// audit), then a build and the `dist` scan.
    Check,
    /// Build `console/dist` and scan it (CON-005).
    Build,
    /// Run the demo on `http://127.0.0.1:5173` with the seed data and no fortd.
    Dev,
}

const NAMES: &[&str] = &[
    "check",
    "check-size",
    "check-deps",
    "check-migrations",
    "check-schema",
    "check-sql-portable",
    "check-query-metadata",
    "vectors",
    "e2e",
    "release",
    "contracts",
    "console",
];

/// Options that take a value (`--base origin/main`); their value never starts a group.
const VALUE_OPTIONS: &[&str] = &[
    "--base",
    "--suite",
    "--tag",
    "--target",
    "--out",
    "--in",
    "--trusted-key",
    "--key",
    "--arch",
    "--pubkey",
    "--run",
    "--dist",
    "--exit-code",
];

/// Subcommands whose own subcommand follows them; it never starts a new group.
const NESTED: &[&str] = &["console", "release"];

/// Splits the arguments into one group per subcommand.
fn groups(args: Vec<String>) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    for arg in args {
        let after_option = out.last().and_then(|g| g.last()).is_some_and(|prev| {
            VALUE_OPTIONS.contains(&prev.as_str()) || NESTED.contains(&prev.as_str())
        });
        match out.last_mut() {
            Some(group) if after_option || !NAMES.contains(&arg.as_str()) => group.push(arg),
            _ => out.push(vec![arg]),
        }
    }
    out
}

fn run(command: Command, root: &Path) -> Result<bool> {
    let steps: (&[Step], String) = match command {
        Command::Check { base } => (check::ALL, base),
        Command::CheckSize => (&[Step::Size], String::new()),
        Command::CheckDeps => (&[Step::Deps], String::new()),
        Command::CheckMigrations { base } => (&[Step::Migrations], base),
        Command::CheckSchema => (&[Step::Schema], String::new()),
        Command::CheckSqlPortable => (&[Step::SqlPortable], String::new()),
        Command::CheckQueryMetadata { bootstrap: false } => (&[Step::QueryMetadata], String::new()),
        Command::CheckQueryMetadata { bootstrap: true } => {
            let findings = query_metadata::check_query_metadata(root, true)?;
            for finding in &findings {
                eprintln!("{finding}");
            }
            eprintln!(
                "xtask check-query-metadata --bootstrap: review target/query-metadata/, then run the check"
            );
            // Bootstrap writes candidates; it never stands in for the check.
            return Ok(false);
        }
        Command::Vectors => return vectors::run_at(root).map(|()| true),
        Command::E2e { list: true, .. } => return e2e::list(root).map(|()| true),
        Command::E2e { suite, keep, .. } => {
            return e2e::run(root, &e2e::Opts::parse(root, suite.as_deref(), keep)?).map(|()| true);
        }
        Command::Release { action } => return release::run(root, action),
        Command::Contracts => return contracts::run(root),
        Command::Console { action } => {
            let action = match action {
                ConsoleAction::Check => console::Action::Check,
                ConsoleAction::Build => console::Action::Build,
                ConsoleAction::Dev => console::Action::Dev,
            };
            return console::run(root, action);
        }
    };
    Ok(check::run_steps(root, &steps.1, steps.0))
}

fn main() -> ExitCode {
    let mut ok = true;
    let groups = groups(std::env::args().skip(1).collect());
    let commands: Vec<Cli> = if groups.is_empty() {
        vec![Cli::parse_from(["xtask"])]
    } else {
        groups
            .into_iter()
            .map(|g| Cli::parse_from(std::iter::once("xtask".to_owned()).chain(g)))
            .collect()
    };
    let root = match xtask::root::current() {
        Ok(root) => root,
        Err(err) => {
            eprintln!("xtask: {err}");
            return ExitCode::FAILURE;
        }
    };
    eprintln!("xtask: workspace {}", root.display());
    for cli in commands {
        match run(cli.command, &root) {
            Ok(passed) => ok &= passed,
            Err(err) => {
                eprintln!("xtask: {err}");
                ok = false;
            }
        }
    }
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::{Cli, NAMES, groups};

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn every_subcommand_is_chainable() {
        let declared: Vec<String> = Cli::command()
            .get_subcommands()
            .map(|c| c.get_name().to_owned())
            .collect();
        assert_eq!(declared, NAMES);
        let args = ["check-migrations", "--base", "x", "check-schema"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(groups(args).len(), 2);
        let args = ["check-migrations", "--base", "check"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(groups(args).len(), 1);
        // `console check` is one command; a following subcommand starts a new group.
        let args = ["console", "check", "check-size"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(
            groups(args),
            [
                vec!["console".to_owned(), "check".to_owned()],
                vec!["check-size".to_owned()]
            ]
        );
        // `release build --out e2e` is one command: an option's value never starts a group.
        let args = ["release", "build", "--out", "e2e", "check-size"]
            .map(str::to_owned)
            .to_vec();
        assert_eq!(groups(args).len(), 2);
    }
}
