//! Configuration errors (OPS-018: `fortd` maps every [`ConfigError`] to exit code 78).

use std::fmt;
use std::path::PathBuf;

/// The exit code for invalid configuration; systemd does not restart on it
/// (`RestartPreventExitStatus=78`, design/11 §3.7.1; OPS-018).
pub const EXIT_CONFIG: u8 = 78;

/// One invalid key: its dotted path and why.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    /// Dotted key path, e.g. `gate.deadline`.
    pub key: String,
    /// What is wrong, without the value of any secret (configuration holds paths, not secrets).
    pub reason: String,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.key, self.reason)
    }
}

/// Why a configuration could not be loaded. Every variant is fatal at start-up.
#[derive(thiserror::Error, Debug)]
pub enum ConfigError {
    /// The file could not be read.
    #[error("cannot read {}: {source}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// The I/O error.
        source: std::io::Error,
    },
    /// The file is not valid TOML, or a key is unknown or has the wrong type.
    #[error("{origin}: {message}")]
    Parse {
        /// The file path, followed by the names of any `FORT_*` overrides applied.
        origin: String,
        /// The parser's message: names the key and may quote the offending value or line
        /// (configuration holds paths and limits, never secrets).
        message: String,
    },
    /// A `FORT_*` override names no key, or its value does not parse.
    #[error("environment variable {var}: {reason}")]
    Env {
        /// The variable's name (its value is not echoed).
        var: String,
        /// Why.
        reason: String,
    },
    /// Keys parsed but break their documented validation. All violations, one per line.
    #[error("invalid configuration:\n{}", lines(.0))]
    Invalid(Vec<Violation>),
}

fn lines(v: &[Violation]) -> String {
    v.iter()
        .map(|x| format!("  {x}"))
        .collect::<Vec<_>>()
        .join("\n")
}

impl ConfigError {
    /// The process exit code for this error: always [`EXIT_CONFIG`] (OPS-018).
    pub const fn exit_code(&self) -> u8 {
        EXIT_CONFIG
    }

    /// The violations, if this is [`ConfigError::Invalid`].
    pub fn violations(&self) -> &[Violation] {
        match self {
            Self::Invalid(v) => v,
            _ => &[],
        }
    }
}
