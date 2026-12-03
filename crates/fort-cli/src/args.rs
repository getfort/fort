//! The top of the clap tree: global flags and the command list (design/06 §2.11, R44).

use std::time::Duration;

use clap::{Args, Parser, ValueEnum};
use fort_config::ConfigDuration;
use fort_config::cli::{CliConfig, DEFAULT_CONTEXT, Output, context_name_ok};

use crate::CliError;
use crate::cmd::Command;

/// Fort: run autonomous agents under your controls.
#[derive(Parser, Debug)]
#[command(name = "fort", version, disable_help_subcommand = true)]
pub struct Cli {
    /// Flags every command takes.
    #[command(flatten)]
    pub global: GlobalArgs,
    /// The command.
    #[command(subcommand)]
    pub command: Command,
}

/// Flags every command takes (design/06 §2.11).
#[allow(clippy::struct_excessive_bools, reason = "clap flags")]
#[derive(Args, Debug, Clone, Default, PartialEq, Eq)]
pub struct GlobalArgs {
    /// CLI context to use (default `default`).
    #[arg(long, global = true, value_name = "NAME")]
    pub context: Option<String>,
    /// API address, overriding the context's (default 127.0.0.1:7443). A bare `--server`
    /// keeps the context's address; on `policy validate` it also runs the server-side checks.
    #[arg(
        long,
        global = true,
        value_name = "HOST:PORT",
        num_args = 0..=1,
        default_missing_value = "",
        value_parser = server_addr
    )]
    pub server: Option<String>,
    /// Output format (default: table on a terminal, json otherwise).
    #[arg(short = 'o', long, global = true, value_enum)]
    pub output: Option<OutputFormat>,
    /// Same as `-o json`.
    #[arg(long, global = true, conflicts_with = "output")]
    pub json: bool,
    /// Project id or name (default from the context).
    #[arg(long, global = true, value_name = "ID|NAME")]
    pub project: Option<String>,
    /// Per-call timeout (default 30s).
    #[arg(long, global = true, value_name = "DURATION")]
    pub timeout: Option<String>,
    /// No colours.
    #[arg(long, global = true)]
    pub no_color: bool,
    /// Print only errors.
    #[arg(short, long, global = true)]
    pub quiet: bool,
    /// Use the local admin socket /run/fort/admin.sock (break-glass).
    #[arg(long, global = true)]
    pub socket: bool,
}

/// `-o, --output`.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Aligned columns.
    Table,
    /// proto3 JSON; streams print NDJSON.
    Json,
    /// YAML.
    Yaml,
}

impl GlobalArgs {
    /// The `--server` address, if one was given (`--server` alone gives none).
    pub fn server_addr(&self) -> Option<&str> {
        self.server.as_deref().filter(|s| !s.is_empty())
    }

    /// Whether `--server` was given at all (`policy validate --server`, R68).
    pub fn server_flag(&self) -> bool {
        self.server.is_some()
    }
}

/// A `--server` value: `HOST:PORT` with a numeric port, or empty for a bare `--server`. Any
/// other word (`./policy`, `agent`) is a usage error, so a bare `--server` followed by a
/// directory or a command fails loudly instead of being taken as an address.
fn server_addr(s: &str) -> Result<String, String> {
    if s.is_empty() {
        return Ok(String::new());
    }
    match s.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => Ok(s.to_owned()),
        _ => Err("expected HOST:PORT".to_owned()),
    }
}

/// The default `--server`.
pub const DEFAULT_SERVER: &str = "127.0.0.1:7443";

/// The default `--timeout`.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The global flags resolved against the context in `config.toml` (design/06 §2.11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The context name.
    pub context: String,
    /// `<host>:<port>` of the API.
    pub server: String,
    /// The project, from `--project` or the context.
    pub project: Option<String>,
    /// The output format.
    pub format: OutputFormat,
    /// The per-call deadline.
    pub timeout: Duration,
    /// Print only errors.
    pub quiet: bool,
    /// Colour the table header.
    pub color: bool,
    /// Use the admin socket.
    pub socket: bool,
}

impl Settings {
    /// Flag, then context, then default; `is_tty` picks table or json and allows colour.
    pub fn resolve(g: &GlobalArgs, cfg: &CliConfig, is_tty: bool) -> Result<Self, CliError> {
        let context = g.context.as_deref().unwrap_or(DEFAULT_CONTEXT);
        if !context_name_ok(context) {
            return Err(CliError::Usage(format!(
                "invalid context name `{context}`: use [a-z0-9][a-z0-9_-]*, at most 64 characters"
            )));
        }
        let saved = cfg.contexts.get(context);
        let server = g
            .server_addr()
            .map(str::to_owned)
            .or_else(|| saved.map(|c| c.server.clone()))
            .unwrap_or_else(|| DEFAULT_SERVER.to_owned());
        let format = if g.json {
            OutputFormat::Json
        } else if let Some(f) = g.output {
            f
        } else {
            match saved.and_then(|c| c.output) {
                Some(Output::Table) => OutputFormat::Table,
                Some(Output::Yaml) => OutputFormat::Yaml,
                None if is_tty => OutputFormat::Table,
                Some(Output::Json) | None => OutputFormat::Json,
            }
        };
        let timeout = match g.timeout.as_deref() {
            None => DEFAULT_TIMEOUT,
            Some(t) => match t.parse::<ConfigDuration>().map(ConfigDuration::get) {
                Ok(d) if !d.is_zero() => d,
                _ => {
                    return Err(CliError::Usage(format!(
                        "invalid --timeout `{t}`: expected <integer>(ms|s|m|h|d), e.g. `30s`"
                    )));
                }
            },
        };
        Ok(Self {
            context: context.to_owned(),
            server,
            project: g
                .project
                .clone()
                .or_else(|| saved.and_then(|c| c.project.clone())),
            format,
            timeout,
            quiet: g.quiet,
            color: is_tty && !g.no_color,
            socket: g.socket,
        })
    }
}

#[cfg(test)]
#[path = "args_tests.rs"]
mod tests;
