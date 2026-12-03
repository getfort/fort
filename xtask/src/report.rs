//! Findings (rule violations) and errors (a check that could not run). Both fail the
//! command: a check that cannot run never passes (fail closed).

use std::fmt;
use std::path::{Path, PathBuf};

/// One rule violation, printed as `<contract>[ <code>]: [<location>: ]<message>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// The contract the rule enforces, e.g. `ARC-017`.
    pub contract: &'static str,
    /// The lint code within the contract, e.g. `P001`.
    pub code: Option<&'static str>,
    /// Repository-relative `path[:line]`, when the finding has one.
    pub location: Option<String>,
    /// What is wrong.
    pub message: String,
}

impl Finding {
    /// A finding without code or location.
    pub fn new(contract: &'static str, message: impl Into<String>) -> Self {
        Self {
            contract,
            code: None,
            location: None,
            message: message.into(),
        }
    }

    /// Adds a location.
    #[must_use]
    pub fn at(mut self, location: impl Into<String>) -> Self {
        self.location = Some(location.into());
        self
    }

    /// Adds a lint code.
    #[must_use]
    pub fn with_code(mut self, code: &'static str) -> Self {
        self.code = Some(code);
        self
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.contract)?;
        if let Some(code) = self.code {
            write!(f, " {code}")?;
        }
        f.write_str(": ")?;
        if let Some(location) = &self.location {
            write!(f, "{location}: ")?;
        }
        f.write_str(&self.message)
    }
}

/// Why a check could not run.
#[derive(Debug, thiserror::Error)]
pub enum XtaskError {
    /// The invocation does not select a provable Fort source workspace.
    #[error("repository root: {0}")]
    Root(String),
    /// A file or directory could not be read or written.
    #[error("{}: {source}", path.display())]
    Io {
        /// The path.
        path: PathBuf,
        /// The cause.
        source: std::io::Error,
    },
    /// A symbolic link in a scanned tree.
    #[error("{}: symbolic links are not allowed where the CI rules scan (they would not follow it)", .0.display())]
    Symlink(PathBuf),
    /// An external command failed to start or returned unusable output.
    #[error("`{command}` failed: {detail}")]
    Command {
        /// The command line.
        command: String,
        /// What went wrong.
        detail: String,
    },
    /// A manifest or config file is not valid TOML.
    #[error("{}: invalid TOML: {detail}", path.display())]
    Toml {
        /// The file.
        path: PathBuf,
        /// The parser message.
        detail: String,
    },
    /// `cargo metadata` output could not be understood.
    #[error("cargo metadata: {0}")]
    Metadata(String),
    /// A migration set could not be applied to an empty database.
    #[error("check-schema: {0}")]
    Schema(String),
    /// `cargo xtask e2e` refused to run or a step of it failed (task M18a).
    #[error("e2e: {0}")]
    E2e(String),
    /// The subcommand belongs to a later build-plan task.
    #[error("`{command}` is not yet implemented (task {task})")]
    NotImplemented {
        /// The subcommand.
        command: &'static str,
        /// The build-plan task that implements it.
        task: &'static str,
    },
}

impl XtaskError {
    /// Wraps an I/O error with its path.
    pub fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Self + '_ {
        move |source| Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }
}

/// Result of a check that may fail to run.
pub type Result<T> = std::result::Result<T, XtaskError>;
