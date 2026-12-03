//! The `fort` command line (design/06 §2.11, design/11 §2.1, R44), kept out of `bins/fort` so
//! the binary stays composition-only (ARC-004, design/06 D12).
//!
//! M13a: global settings, exit codes, output formats, the TLS client with CA pinning (AUTH-003),
//! and `login`, `logout`, `whoami`, `status`. M13b: `init`, `policy`, `apply`, `project`,
//! `agent` and `tool`. M13c: `approval`, `ledger`, `provider`, `identity`, `role` and `system`.
//! Every other command still returns [`CliError::NotImplemented`] (exit 1) without contacting a
//! server or touching a file; the M11b, M15 and M16b cards fill them in. `fort --help` lists
//! every command.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod args;
mod client;
pub mod cmd;
pub mod ops;
pub mod output;
mod trust;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use clap::{CommandFactory, FromArgMatches};
use fort_authn::client::ClientError;
use fort_core::{Clock, SystemClock};
use tonic::Code;

pub use args::{Cli, GlobalArgs, OutputFormat, Settings};
pub use cmd::Command;

/// Exit codes (design/06 §2.11). `policy validate`/`diff`, `ledger verify` and `doctor` have
/// their own (design/01 §2.12, design/04 §2.11, design/11 §3.6).
pub mod exit {
    /// Success.
    pub const OK: u8 = 0;
    /// Any other error.
    pub const ERROR: u8 = 1;
    /// Usage error.
    pub const USAGE: u8 = 2;
    /// Not signed in, or the credential expired.
    pub const UNAUTHENTICATED: u8 = 3;
    /// Permission denied.
    pub const PERMISSION_DENIED: u8 = 4;
    /// Not found.
    pub const NOT_FOUND: u8 = 5;
    /// Invalid request or conflict.
    pub const INVALID: u8 = 6;
    /// The server is unavailable.
    pub const UNAVAILABLE: u8 = 7;
    /// Verification failed.
    pub const VERIFICATION_FAILED: u8 = 10;
    /// Interrupted (Ctrl-C).
    pub const INTERRUPTED: u8 = 130;
    /// `policy validate` and `policy diff` could not run (I/O, server unreachable; design/01
    /// §2.12). For `diff`, 1 would read as "changes without widening".
    pub const POLICY_IO: u8 = 4;
}

/// A command failed. Messages are fixed text plus names; never a token or a raw server error.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// The command has no implementation yet.
    #[error("`fort {command}` is not implemented yet")]
    NotImplemented {
        /// The command as typed, e.g. `agent stop`.
        command: &'static str,
    },
    /// The credential cache, the CA pin or the device flow failed.
    #[error("{message}")]
    Client {
        /// What failed (from `fort-authn`, which never includes a token).
        message: String,
        /// The exit code: 3 when no usable credential remains, else 1.
        exit: u8,
    },
    /// The server answered an error.
    #[error("{message}")]
    Rpc {
        /// The gRPC code as the CLI classifies it: a `RESOURCE_EXHAUSTED` carrying
        /// `PAYLOAD_TOO_LARGE` is `OutOfRange` (exit 6, design/06 §2.11).
        code: Code,
        /// `ErrorDetail.message`, or a fixed text for the code.
        message: String,
    },
    /// The command line is wrong.
    #[error("{0}")]
    Usage(String),
    /// The server could not be reached.
    #[error("{0}")]
    Connect(String),
    /// Ctrl-C.
    #[error("interrupted")]
    Interrupted,
    /// A bug in the CLI itself.
    #[error("internal error: {0}")]
    Internal(&'static str),
    /// A command with its own exit codes failed (`fort up`: 1, 2, 3, 78, design/11 §2.1;
    /// `policy validate` and `diff`, design/01 §2.12; `apply --wait`, design/06 §4). An empty
    /// message prints nothing more: the command already reported why.
    #[error("{message}")]
    Exit {
        /// The exit code.
        code: u8,
        /// What failed; never a secret.
        message: String,
    },
}

impl From<ClientError> for CliError {
    fn from(e: ClientError) -> Self {
        let exit = match e {
            ClientError::NotLoggedIn { .. } | ClientError::ReloginRequired { .. } => {
                exit::UNAUTHENTICATED
            }
            _ => exit::ERROR,
        };
        Self::Client {
            message: e.to_string(),
            exit,
        }
    }
}

/// The exit code of a gRPC status (design/06 §2.11).
pub fn exit_for(code: Code) -> u8 {
    match code {
        Code::Unauthenticated => exit::UNAUTHENTICATED,
        Code::PermissionDenied => exit::PERMISSION_DENIED,
        Code::NotFound => exit::NOT_FOUND,
        Code::InvalidArgument
        | Code::AlreadyExists
        | Code::Aborted
        | Code::FailedPrecondition
        | Code::OutOfRange => exit::INVALID,
        Code::Unavailable | Code::DeadlineExceeded | Code::ResourceExhausted => exit::UNAVAILABLE,
        _ => exit::ERROR,
    }
}

impl CliError {
    /// The process exit code. A command that could not run never exits with a code its own
    /// doc gives a passing meaning: `policy diff` uses 1 for "changes without widening", so
    /// `policy validate` and `policy diff` exit [`exit::POLICY_IO`] (design/01 §2.12); every
    /// other command exits 1, a failure in every scheme (design/06 §2.11, R68).
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::NotImplemented {
                command: "policy validate" | "policy diff",
            } => exit::POLICY_IO,
            Self::NotImplemented { .. } | Self::Internal(_) => exit::ERROR,
            Self::Client { exit, .. } => *exit,
            Self::Rpc { code, .. } => exit_for(*code),
            Self::Usage(_) => exit::USAGE,
            Self::Connect(_) => exit::UNAVAILABLE,
            Self::Interrupted => exit::INTERRUPTED,
            Self::Exit { code, .. } => *code,
        }
    }
}

/// A shared output stream (stdout or stderr, or a buffer in tests).
pub type Sink = Arc<Mutex<dyn Write + Send>>;

/// What a command runs against. `main` builds it from the process; tests inject their own, so
/// no test changes the environment.
pub struct Ctx {
    /// The CLI config directory (`$XDG_CONFIG_HOME/fort`); `None` when neither
    /// `XDG_CONFIG_HOME` nor `HOME` is set (only commands that need it fail).
    pub config_dir: Option<PathBuf>,
    /// `FORT_TOKEN`, if set; never written to disk.
    pub fort_token: Option<String>,
    /// Standard input (`--token-stdin`).
    pub stdin: Mutex<Box<dyn BufRead + Send>>,
    /// Standard output.
    pub out: Sink,
    /// Standard error.
    pub err: Sink,
    /// Whether stdout is a terminal (default output format and colour).
    pub is_tty: bool,
    /// Whether stdin is a terminal (a prompt may ask, D20).
    pub stdin_tty: bool,
    /// Wall and monotonic time.
    pub clock: Arc<dyn Clock>,
    /// The admin socket (`--socket`).
    pub admin_socket: PathBuf,
    /// Whether `fort login` may open a browser.
    pub browser: bool,
}

impl std::fmt::Debug for Ctx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ctx")
            .field("config_dir", &self.config_dir)
            .field(
                "fort_token",
                &self.fort_token.as_ref().map(|_| "[redacted]"),
            )
            .field("is_tty", &self.is_tty)
            .finish_non_exhaustive()
    }
}

impl Ctx {
    /// The context of this process.
    pub fn from_process() -> Self {
        use std::io::IsTerminal as _;
        Self {
            config_dir: fort_authn::client::config_dir().ok(),
            fort_token: std::env::var("FORT_TOKEN").ok().filter(|t| !t.is_empty()),
            stdin: Mutex::new(Box::new(std::io::BufReader::new(std::io::stdin()))),
            out: Arc::new(Mutex::new(std::io::stdout())),
            err: Arc::new(Mutex::new(std::io::stderr())),
            is_tty: std::io::stdout().is_terminal(),
            stdin_tty: std::io::stdin().is_terminal(),
            clock: Arc::new(SystemClock),
            admin_socket: PathBuf::from("/run/fort/admin.sock"),
            browser: true,
        }
    }

    /// The CLI config directory, or the error that it cannot be found.
    pub(crate) fn dir(&self) -> Result<&std::path::Path, CliError> {
        self.config_dir
            .as_deref()
            .ok_or_else(|| CliError::from(ClientError::NoConfigDir))
    }

    /// Writes one line to stderr; a broken stream is ignored (there is nowhere else to say it).
    pub(crate) fn note(&self, line: &str) {
        if let Ok(mut e) = self.err.lock() {
            let _ = writeln!(e, "{line}");
        }
    }
}

/// The clap command, with the full command tree appended to its help.
pub fn command() -> clap::Command {
    let cmd = Cli::command();
    let tree = command_tree(&cmd);
    cmd.after_help(tree)
}

/// Flag forms listed as commands of their own (design/06 §2.11): `(command, line)`.
const FLAG_FORMS: [(&str, &str); 3] = [
    ("fort agent stop", "fort agent stop --all"),
    ("fort agent release", "fort agent release --all"),
    (
        "fort ledger verify",
        "fort ledger verify --online --stream <STREAM>",
    ),
];

/// Whether `line` (`fort agent stop [AGENT]`) is the command `command` (`fort agent stop`).
fn path_is(line: &str, command: &str) -> bool {
    line.strip_prefix(command)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
}

/// Every runnable command, one per line, as `fort <path> <ARGS>`.
pub fn command_tree(cmd: &clap::Command) -> String {
    let mut out = String::from("All commands:\n");
    walk(cmd, "fort", &mut out);
    out
}

fn walk(cmd: &clap::Command, prefix: &str, out: &mut String) {
    for sub in cmd.get_subcommands() {
        let path = format!("{prefix} {}", sub.get_name());
        if sub.has_subcommands() {
            walk(sub, &path, out);
            continue;
        }
        let mut line = path;
        for p in sub.get_positionals() {
            let name = p
                .get_value_names()
                .and_then(|v| v.first())
                .map_or_else(|| p.get_id().to_string(), ToString::to_string);
            let many = matches!(p.get_action(), clap::ArgAction::Append);
            let _ = match (p.is_required_set(), many) {
                (true, _) => write!(line, " <{name}>"),
                (false, true) => write!(line, " [{name}...]"),
                (false, false) => write!(line, " [{name}]"),
            };
        }
        let _ = writeln!(out, "  {line}");
        // The flag forms design/06 §2.11 lists as commands of their own.
        for (command, form) in FLAG_FORMS {
            if path_is(&line, command) {
                let _ = writeln!(out, "  {form}");
            }
        }
    }
}

/// Runs a parsed command line.
pub async fn run(cli: &Cli, ctx: &Ctx) -> Result<(), CliError> {
    match &cli.command {
        Command::Login(a) => cmd::login::login(a, &cli.global, ctx).await,
        Command::Logout => cmd::login::logout(&cli.global, ctx),
        Command::Whoami => cmd::login::whoami(&cli.global, ctx).await,
        Command::Status => cmd::status::status(&cli.global, ctx).await,
        Command::Mcp(a) => cmd::mcp::mcp(a, &cli.global, ctx).await,
        Command::Up(a) => cmd::ops::run_up(a, &cli.global, ctx).await,
        Command::Init(a) => cmd::bundle::init(a),
        Command::Policy(c) => cmd::policy::run(c, &cli.global, ctx).await,
        Command::Apply(a) => cmd::bundle::apply(a, &cli.global, ctx).await,
        Command::Project(c) => cmd::project::run(c, &cli.global, ctx).await,
        Command::Agent(c) => cmd::agent::run(c, &cli.global, ctx).await,
        Command::Tool(c) => cmd::tool::run(c, &cli.global, ctx).await,
        Command::Down => cmd::ops::run_down(ctx).await,
        Command::Admin(c) => cmd::ops::run_admin_cmd(c, ctx).await,
        other => run_admin(other, &cli.global, ctx).await,
    }
}

/// The M13c groups and `doctor`; every other command is not implemented yet.
async fn run_admin(c: &Command, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    match c {
        Command::Doctor(a) => cmd::ops::run_doctor(a, g, ctx).await,
        Command::Approval(c) => cmd::approval::run(c, g, ctx).await,
        Command::Ledger(c) => cmd::ledger::run(c, g, ctx).await,
        Command::Provider(c) => cmd::provider::run(c, g, ctx).await,
        Command::Identity(c) => cmd::identity::run(c, g, ctx).await,
        Command::Role(c) => cmd::role::run(c, g, ctx).await,
        Command::System(c) => cmd::system::run(c, g, ctx).await,
        Command::Backup(c) => cmd::ops::run_backup(c, ctx).await,
        Command::Explain(c) => cmd::explain::run(c, g, ctx).await,
        other => Err(CliError::NotImplemented {
            command: other.path(),
        }),
    }
}

/// Raised by a command that must undo something on Ctrl-C (`approval approve` cancels its
/// step-up): `run_args` then tells it through [`interrupted`] and gives it [`GRACE`] to finish.
pub(crate) static GRACEFUL_INTERRUPT: AtomicBool = AtomicBool::new(false);

/// How long a command under [`GRACEFUL_INTERRUPT`] has after Ctrl-C.
const GRACE: Duration = Duration::from_secs(5);

static INTERRUPT: LazyLock<tokio::sync::Notify> = LazyLock::new(tokio::sync::Notify::new);

/// Resolves once Ctrl-C was pressed while [`GRACEFUL_INTERRUPT`] was up.
pub(crate) async fn interrupted() {
    INTERRUPT.notified().await;
}

/// Runs `cli`; Ctrl-C ends it at once, or after [`GRACE`] under [`GRACEFUL_INTERRUPT`].
async fn run_interruptible(cli: &Cli, ctx: &Ctx) -> Result<(), CliError> {
    let command = run(cli, ctx);
    tokio::pin!(command);
    tokio::select! {
        r = &mut command => r,
        _ = tokio::signal::ctrl_c() => {
            // An upgrade or restore with services stopped finishes (or rolls back) first,
            // then exits 130 (design/11 §3.15; `ops::lifecycle::Critical`).
            while ops::lifecycle::in_critical() {
                ops::lifecycle::defer();
                tokio::select! {
                    r = &mut command => return r,
                    _ = tokio::signal::ctrl_c() => {}
                }
            }
            if !GRACEFUL_INTERRUPT.load(Ordering::SeqCst) {
                return Err(CliError::Interrupted);
            }
            // A stored permit, so a command between two waits still sees it.
            INTERRUPT.notify_one();
            tokio::time::timeout(GRACE, &mut command)
                .await
                .unwrap_or(Err(CliError::Interrupted))
        }
    }
}

/// Whether the command line is `fort … policy diff …`.
fn names_policy_diff(args: &[OsString]) -> bool {
    args.windows(2)
        .any(|w| matches!(w, [a, b] if a == "policy" && b == "diff"))
}

/// Parses `args` (with the program name first) and runs the command against `ctx`; returns
/// the exit code. Ctrl-C ends the command with [`exit::INTERRUPTED`].
pub async fn run_args<I, T>(args: I, ctx: &Ctx) -> u8
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    let parsed = command()
        .try_get_matches_from(&args)
        .and_then(|m| Cli::from_arg_matches(&m));
    let cli = match parsed {
        Ok(cli) => cli,
        Err(e) => {
            // `--help` and `--version` are clap "errors" that belong on stdout.
            let sink = if e.use_stderr() { &ctx.err } else { &ctx.out };
            if let Ok(mut w) = sink.lock() {
                let _ = write!(w, "{}", e.render());
            }
            // `policy diff` has no usage code: its 2 means "widenings" (design/01 §2.12).
            if e.use_stderr() && names_policy_diff(&args) {
                return exit::POLICY_IO;
            }
            return u8::try_from(e.exit_code()).unwrap_or(exit::USAGE);
        }
    };
    let result = run_interruptible(&cli, ctx).await;
    match result {
        Ok(()) => exit::OK,
        Err(e) => {
            if !e.to_string().is_empty() {
                ctx.note(&format!("error: {}", output::clean(&e.to_string())));
            }
            e.exit_code()
        }
    }
}

/// The stack of the thread `fort` runs its command on, and of its runtime's blocking pool, set
/// rather than left to a libc default: Cedar's compile and validation recurse, and refuse with
/// "recursion limit reached" under 100 KB of headroom (SPA-671). 8 MiB is glibc's main-thread
/// default, which Fort's policies are qualified under; it is address space, touched only as used.
const COMMAND_STACK: usize = 8 * 1024 * 1024;

/// Parses `args` (with the program name first) and runs the command; returns the exit code.
pub fn main_with<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args: Vec<OsString> = args.into_iter().map(Into::into).collect();
    on_own_thread(move || {
        let ctx = Ctx::from_process();
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .thread_stack_size(COMMAND_STACK)
            .enable_all()
            .build()
        else {
            eprintln!("error: cannot start the async runtime");
            return ExitCode::from(exit::ERROR);
        };
        ExitCode::from(runtime.block_on(run_args(args, &ctx)))
    })
    .unwrap_or_else(|| {
        eprintln!("error: the command thread failed");
        ExitCode::from(exit::ERROR)
    })
}

/// Runs `f` on a new thread with a [`COMMAND_STACK`] stack and waits for it, never on this (the
/// main) thread: musl reports the main thread's stack as only its mapped part, so Cedar's stack
/// guard refuses every policy compile there ("recursion limit reached", SPA-671). `None` when the
/// thread cannot start or panics.
fn on_own_thread<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> Option<R> {
    std::thread::Builder::new()
        .name("fort".to_owned())
        .stack_size(COMMAND_STACK)
        .spawn(f)
        .ok()?
        .join()
        .ok()
}

/// `fort`'s entry point.
pub fn main() -> ExitCode {
    main_with(std::env::args_os())
}

#[cfg(test)]
mod lib_tests;
