//! The operator MCP server (`fort mcp`, design/09): an MCP stdio server that talks to the Fort
//! API with the user's own credential. It can observe, start a human step-up and stop agents;
//! it can never complete a decision, release a stop, apply policy or change providers,
//! identities, roles or tokens (OPM-001, OPM-003).
//!
//! M11a builds the core: credentials and refresh (`auth`), the pinned daemon client
//! ([`DaemonClient`]), quoting, limits, error mapping, logging and the bounded shutdown. The
//! tools land in M11b (`tools`, `elicit`, `confirm`).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod auth;
mod client;
mod confirm;
mod elicit;
mod errors;
mod json;
#[allow(dead_code)] // most caps and the path check serve the tools (M11b); tested here
mod limits;
#[allow(dead_code)] // the tools quote with it (M11b); tested here (OPM-004, OPM-009)
mod quote;
mod server;
mod tls;
mod tools;

use std::ffi::OsString;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fort_config::CliContext;
use fort_config::cli::{CliConfig, McpLimits, StepUpFallback};
use fort_core::policy_ir::ProjectName;
use fort_core::{Clock, SystemClock};
use rmcp::ServiceExt;
use rmcp::service::ServerInitializeError;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tracing_subscriber::filter::{LevelFilter, Targets};
use tracing_subscriber::layer::SubscriberExt as _;

pub use client::{
    Agent, Approval, AuthHint, ChallengeStatus, ClientError, DaemonClient, DiffBase, DiffResponse,
    RpcFailure, RuleInfo, Stats, StepUpChallenge, StopResult, VerifyReport, WhoAmI,
};

use crate::limits::Limits;
use crate::server::{EofWatch, OperatorMcp, Shutdown, WriteWatch};

/// How `fort mcp` runs (design/09 §2.1, §2.3), assembled by the CLI from its context, its
/// flags and the `[mcp]` section of its config file.
#[derive(Clone, Debug, PartialEq)]
pub struct McpConfig {
    /// The CLI context: daemon address, pinned CA fingerprint, issuer (design/05 §2.3, R40).
    pub context: CliContext,
    /// That context's credential file, `credentials/<context>.json` (AUTH-008).
    pub credentials: PathBuf,
    /// Default project for tools that take one (`--project`).
    pub default_project: Option<ProjectName>,
    /// `--read-only`: no `approve`, `deny`, `stop_agent` or `stop_all`.
    pub read_only: bool,
    /// Size caps (design/09 §5).
    pub limits: McpLimits,
    /// What `approve`/`deny` show when the client cannot open a URL.
    pub step_up_fallback: StepUpFallback,
    /// Directories bundles may be read from (default: the working directory at launch).
    pub policy_roots: Vec<PathBuf>,
    /// Directories exports may be read from (default: the working directory at launch).
    pub export_roots: Vec<PathBuf>,
    /// Per-RPC deadline (`mcp.rpc_timeout_secs`).
    pub rpc_timeout: Duration,
    /// Lifetime of a `stop_all` confirmation token.
    pub confirm_ttl: Duration,
}

/// Why the server could not run.
#[derive(thiserror::Error, Debug)]
pub enum McpError {
    /// stdin or stdout failed, or the client spoke no MCP.
    #[error("stdio: {0}")]
    Io(#[from] io::Error),
    /// The configuration cannot be used; nothing was started.
    #[error("invalid configuration `{key}`: {why}")]
    Config {
        /// The key.
        key: &'static str,
        /// What is wrong.
        why: &'static str,
    },
}

/// What the server runs with, checked once at start.
#[allow(dead_code)] // most fields are read by the tools (M11b)
pub(crate) struct Settings {
    pub(crate) read_only: bool,
    pub(crate) default_project: Option<ProjectName>,
    pub(crate) limits: Limits,
    pub(crate) step_up_fallback: StepUpFallback,
    pub(crate) policy_roots: Vec<PathBuf>,
    pub(crate) export_roots: Vec<PathBuf>,
    pub(crate) cwd: PathBuf,
    pub(crate) rpc_timeout: Duration,
    pub(crate) confirm_ttl: Duration,
    pub(crate) clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Settings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Settings")
            .field("read_only", &self.read_only)
            .field("limits", &self.limits)
            .field("rpc_timeout", &self.rpc_timeout)
            .finish_non_exhaustive()
    }
}

impl Settings {
    /// Refuses out-of-range values through fort-config's own validation (the one place the §5
    /// ranges live) and roots that don't exist; an empty root list means `[cwd]`.
    pub(crate) fn from_config(
        cfg: &McpConfig,
        cwd: &Path,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, McpError> {
        let secs = |d: Duration| u32::try_from(d.as_secs()).unwrap_or(u32::MAX);
        let check = CliConfig {
            mcp: fort_config::cli::McpConfig {
                rpc_timeout_secs: secs(cfg.rpc_timeout),
                step_up_fallback: cfg.step_up_fallback,
                policy_roots: Vec::new(),
                export_roots: Vec::new(),
                confirm_ttl_secs: secs(cfg.confirm_ttl),
                limits: cfg.limits.clone(),
            },
            ..CliConfig::default()
        };
        check.validate().map_err(|_| McpError::Config {
            key: "mcp",
            why: "a value is outside its design/09 §5 range",
        })?;
        let roots = |list: &[PathBuf], key| {
            let list = if list.is_empty() {
                vec![cwd.to_owned()]
            } else {
                list.to_vec()
            };
            list.iter()
                .map(|r| std::fs::canonicalize(cwd.join(r)))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| McpError::Config {
                    key,
                    why: "must exist",
                })
        };
        Ok(Self {
            read_only: cfg.read_only,
            default_project: cfg.default_project.clone(),
            limits: Limits::from(&cfg.limits),
            step_up_fallback: cfg.step_up_fallback,
            policy_roots: roots(&cfg.policy_roots, "mcp.policy_roots")?,
            export_roots: roots(&cfg.export_roots, "mcp.export_roots")?,
            cwd: cwd.to_owned(),
            rpc_timeout: cfg.rpc_timeout,
            confirm_ttl: cfg.confirm_ttl,
            clock,
        })
    }
}

/// Fort's crates, whose level `FORT_LOG` sets.
const FORT_TARGETS: [&str; 4] = [
    "fort_operator_mcp",
    "fort_authn",
    "fort_config",
    "fort_core",
];

/// The fixed log filter (SEC-002). rmcp 3.6 logs whole requests and results at debug and
/// trace, so it is capped at `error`; every other dependency at `warn`. `FORT_LOG` is a level
/// (`error`…`trace`, else `warn`) for Fort's crates only.
pub(crate) fn log_filter(fort_log: Option<&str>) -> Targets {
    let level = fort_log
        .and_then(|l| l.trim().parse::<LevelFilter>().ok())
        .filter(|l| *l != LevelFilter::OFF)
        .unwrap_or(LevelFilter::WARN);
    Targets::new()
        .with_default(LevelFilter::WARN)
        .with_target("rmcp", LevelFilter::ERROR)
        .with_targets(FORT_TARGETS.map(|t| (t, level)))
}

/// Serves MCP on stdin/stdout until the client disconnects. Installs the stderr log subscriber
/// itself; refuses when another is already installed, since its filter could not be enforced.
pub fn serve(cfg: McpConfig) -> Result<(), McpError> {
    let token_file: Option<OsString> = std::env::var_os("FORT_TOKEN_FILE");
    let fort_log = std::env::var("FORT_LOG").ok();
    let cwd = std::env::current_dir()?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let settings = Settings::from_config(&cfg, &cwd, clock.clone())?;
    let auth = Arc::new(auth::select_source(token_file, &cfg.credentials, clock)?);
    tls::parse_server(&cfg.context.server)?;
    let subscriber = tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_ansi(false)
        .with_max_level(LevelFilter::TRACE)
        .finish()
        .with(log_filter(fort_log.as_deref()));
    tracing::subscriber::set_global_default(subscriber).map_err(|_| McpError::Config {
        key: "logging",
        why: "a tracing subscriber is already installed",
    })?;
    let server = cfg.context.server;
    std::thread::scope(|s| {
        s.spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?;
            let result = rt.block_on(run_io(
                settings,
                auth,
                &server,
                tokio::io::stdin(),
                tokio::io::stdout(),
            ));
            rt.shutdown_timeout(Duration::from_millis(200));
            result
        })
        .join()
        .unwrap_or_else(|_| Err(io::Error::other("server thread failed").into()))
    })
}

/// Builds the production server and serves it on `reader`/`writer`.
pub(crate) async fn run_io<R, W>(
    settings: Settings,
    auth: Arc<auth::Auth>,
    server: &str,
    reader: R,
    writer: W,
) -> Result<(), McpError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let slot = Arc::new(client::ClientInfoSlot::default());
    let daemon = client::TonicDaemonClient::new(server, settings.rpc_timeout, auth, slot.clone())?;
    let mcp = OperatorMcp::new(Arc::new(daemon), Arc::new(settings), slot, tools::router());
    serve_transport(mcp, reader, writer).await
}

/// How long a cancelled service may take to wind down before the exit goes on without it.
const EXIT_GRACE: Duration = Duration::from_millis(300);

/// Serves `mcp` until the transport ends. rmcp's `waiting()` drains handlers for up to 5 s after
/// EOF and only logs write errors, so EOF and write failures are watched here instead.
pub(crate) async fn serve_transport<R, W>(
    mcp: OperatorMcp,
    reader: R,
    writer: W,
) -> Result<(), McpError>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (tx, mut rx) = watch::channel(None);
    let tx = Arc::new(tx);
    let transport = (
        EofWatch {
            inner: reader,
            tx: tx.clone(),
        },
        WriteWatch { inner: writer, tx },
    );
    let running = tokio::select! {
        biased;
        s = signalled(&mut rx) => return outcome(s),
        r = mcp.serve(transport) => match r {
            Ok(running) => running,
            // EOF before `initialize`: nothing to serve (cold EOF).
            Err(ServerInitializeError::ConnectionClosed(_)) => return Ok(()),
            // Never logged: the error's text embeds the client's message.
            Err(_) => return (*rx.borrow()).map_or_else(|| Err(io::Error::from(io::ErrorKind::InvalidData).into()), outcome),
        },
    };
    let ct = running.cancellation_token();
    let mut waiting = Box::pin(running.waiting());
    tokio::select! {
        biased;
        s = signalled(&mut rx) => {
            ct.cancel();
            let _ = tokio::time::timeout(EXIT_GRACE, &mut waiting).await;
            outcome(s)
        }
        quit = &mut waiting => match *rx.borrow() {
            Some(s) => outcome(s),
            None => quit.map(|_| ()).map_err(|_| io::Error::other("server task failed").into()),
        },
    }
}

async fn signalled(rx: &mut watch::Receiver<Option<Shutdown>>) -> Shutdown {
    loop {
        if let Some(s) = *rx.borrow_and_update() {
            return s;
        }
        if rx.changed().await.is_err() {
            return std::future::pending().await;
        }
    }
}

fn outcome(s: Shutdown) -> Result<(), McpError> {
    match s {
        Shutdown::Eof => Ok(()),
        Shutdown::Write(kind) => Err(io::Error::from(kind).into()),
    }
}

#[cfg(test)]
mod auth_tests;
#[cfg(test)]
mod errors_tests;
#[cfg(test)]
mod lib_tests;
#[cfg(test)]
mod limits_tests;
#[cfg(test)]
mod quote_tests;
#[cfg(test)]
mod server_tests;
#[cfg(test)]
mod test_support;
