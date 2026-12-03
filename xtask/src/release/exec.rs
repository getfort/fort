//! External tools for the release steps (`cargo`, `git`, `tar`, `minisign`, `docker`, `gh`,
//! `curl`, `rustup`, `sh`), called through [`Runner`] so the tests use fakes and never touch the
//! network, Docker or a real key. A tool that is missing or exits non-zero refuses the release.

use std::path::Path;
use std::process::{Command, Stdio};

use crate::cmd;
use crate::report::{Result, XtaskError};

/// One tool invocation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Call {
    /// The program (`cargo` resolves to the `cargo` that runs xtask).
    pub program: String,
    /// Its arguments.
    pub args: Vec<String>,
    /// The working directory, when not the current one.
    pub cwd: Option<String>,
    /// Environment variables to set.
    pub set: Vec<(String, String)>,
    /// Environment variables to remove.
    pub remove: Vec<String>,
    /// Inherit the terminal (minisign's passphrase prompt); stdout is not captured.
    pub interactive: bool,
}

impl Call {
    /// `program args…`.
    pub fn new<I, S>(program: &str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            program: program.to_owned(),
            args: args.into_iter().map(Into::into).collect(),
            ..Self::default()
        }
    }

    /// Appends arguments.
    #[must_use]
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    /// Runs in `dir`.
    #[must_use]
    pub fn cwd(mut self, dir: &str) -> Self {
        self.cwd = Some(dir.to_owned());
        self
    }

    /// Sets `key=value`.
    #[must_use]
    pub fn env(mut self, key: &str, value: &str) -> Self {
        self.set.push((key.to_owned(), value.to_owned()));
        self
    }

    /// Removes `key` from the environment.
    #[must_use]
    pub fn env_remove(mut self, key: &str) -> Self {
        self.remove.push(key.to_owned());
        self
    }

    /// Inherits the terminal.
    #[must_use]
    pub fn interactive(mut self) -> Self {
        self.interactive = true;
        self
    }

    /// The command line, for messages.
    pub fn line(&self) -> String {
        std::iter::once(self.program.as_str())
            .chain(self.args.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// What a tool returned.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ran {
    /// Whether it exited 0.
    pub ok: bool,
    /// Its stdout (empty for an interactive call).
    pub stdout: Vec<u8>,
    /// Its stderr, trimmed.
    pub stderr: String,
}

impl Ran {
    /// A successful run printing `stdout`.
    pub fn ok(stdout: impl Into<Vec<u8>>) -> Self {
        Self {
            ok: true,
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// A failed run printing `stderr`.
    pub fn failed(stderr: &str) -> Self {
        Self {
            ok: false,
            stdout: Vec::new(),
            stderr: stderr.to_owned(),
        }
    }
}

/// Runs tools.
pub trait Runner {
    /// Runs `call`; an error only when it cannot start.
    fn run(&self, call: &Call) -> Result<Ran>;
}

impl<F: Fn(&Call) -> Result<Ran>> Runner for F {
    fn run(&self, call: &Call) -> Result<Ran> {
        self(call)
    }
}

/// The real tools, from `PATH`.
#[derive(Debug, Clone, Copy, Default)]
pub struct System;

impl Runner for System {
    fn run(&self, call: &Call) -> Result<Ran> {
        let mut command = if call.program == "cargo" {
            cmd::cargo()
        } else {
            Command::new(&call.program)
        };
        command.args(&call.args);
        if let Some(dir) = &call.cwd {
            command.current_dir(dir);
        }
        for key in &call.remove {
            command.env_remove(key);
        }
        for (key, value) in &call.set {
            command.env(key, value);
        }
        if call.interactive {
            return cmd::status(&mut command).map(|ok| Ran {
                ok,
                ..Ran::default()
            });
        }
        let out = command
            .stdin(Stdio::null())
            .output()
            .map_err(|e| XtaskError::Command {
                command: call.line(),
                detail: e.to_string(),
            })?;
        Ok(Ran {
            ok: out.status.success(),
            stdout: out.stdout,
            stderr: String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        })
    }
}

/// Runs `call`; a non-zero exit is an error carrying its stderr.
pub fn checked(runner: &dyn Runner, call: &Call) -> Result<Vec<u8>> {
    let ran = runner.run(call)?;
    if ran.ok {
        Ok(ran.stdout)
    } else {
        Err(XtaskError::Command {
            command: call.line(),
            detail: ran.stderr,
        })
    }
}

/// Runs `call` and returns its stdout as UTF-8.
pub fn text(runner: &dyn Runner, call: &Call) -> Result<String> {
    let out = checked(runner, call)?;
    String::from_utf8(out).map_err(|e| XtaskError::Command {
        command: call.line(),
        detail: e.to_string(),
    })
}

/// A release step that cannot go on: the release is refused.
pub fn refuse(step: &str, detail: impl Into<String>) -> XtaskError {
    XtaskError::Command {
        command: format!("release {step}"),
        detail: detail.into(),
    }
}

/// `path` as a UTF-8 argument; a non-UTF-8 path refuses (it would be mangled otherwise).
pub fn arg(path: &Path) -> Result<String> {
    path.to_str()
        .map(str::to_owned)
        .ok_or_else(|| refuse("path", format!("{} is not UTF-8", path.display())))
}
