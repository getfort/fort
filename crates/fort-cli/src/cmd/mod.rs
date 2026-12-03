//! Every `fort` command (design/06 §2.11 and design/11 §2.1, spelled per R44). Each module owns
//! one group; the card that implements a group fills in its `run`.

// Doc comments here are the `--help` text, shown verbatim, so they name flags and tools as a
// user types them; flags are plain booleans; the tree is parsed once per process.
#![allow(
    clippy::doc_markdown,
    clippy::struct_excessive_bools,
    clippy::large_enum_variant,
    reason = "clap derive: help text, flags and one parse per process"
)]

use clap::Subcommand;

pub mod agent;
pub mod approval;
pub mod bundle;
pub mod explain;
pub mod identity;
pub mod ledger;
pub mod login;
pub mod mcp;
pub mod ops;
pub mod policy;
pub mod project;
mod prompt;
pub mod provider;
pub mod role;
mod secret;
pub mod status;
pub mod system;
pub mod tool;
mod tool_logs;
mod up_doctor;

/// The command list.
#[derive(Subcommand, Debug)]
pub enum Command {
    /// Sign in to a Fort server (OIDC device flow, or a token on stdin).
    Login(login::LoginArgs),
    /// Forget this context's credentials.
    Logout,
    /// Show who you are signed in as.
    Whoami,
    /// Show the daemon's health, runtime and counters.
    Status,
    /// Create a policy repository.
    Init(policy::InitArgs),
    /// Validate, diff, compile, hash or show policy.
    #[command(subcommand)]
    Policy(policy::PolicyCmd),
    /// Explain what an agent may do (its agent card).
    #[command(subcommand)]
    Explain(explain::ExplainCmd),
    /// Apply a policy repository.
    Apply(policy::ApplyArgs),
    /// Projects.
    #[command(subcommand)]
    Project(project::ProjectCmd),
    /// Agents: list, watch, restart, stop and release.
    #[command(subcommand)]
    Agent(agent::AgentCmd),
    /// Tool servers and their secrets.
    #[command(subcommand)]
    Tool(tool::ToolCmd),
    /// Approvals: list, watch, approve and deny.
    #[command(subcommand)]
    Approval(approval::ApprovalCmd),
    /// The evidence ledger: query, verify and export.
    #[command(subcommand)]
    Ledger(ledger::LedgerCmd),
    /// Model providers.
    #[command(subcommand)]
    Provider(provider::ProviderCmd),
    /// Principals, service accounts, tokens and Slack links.
    #[command(subcommand)]
    Identity(identity::IdentityCmd),
    /// Roles and role bindings.
    #[command(subcommand)]
    Role(role::RoleCmd),
    /// Daemon information and counters.
    #[command(subcommand)]
    System(system::SystemCmd),
    /// Run the operator MCP server on stdio.
    Mcp(mcp::McpArgs),
    /// Check the installation (and with --probe, run the escape test).
    Doctor(ops::DoctorArgs),
    /// Install Fort on this host, or converge an installation.
    Up(ops::UpArgs),
    /// Upgrade Fort and OpenShell, or roll back.
    Upgrade(ops::UpgradeArgs),
    /// Create, verify or restore a backup.
    #[command(subcommand)]
    Backup(ops::BackupCmd),
    /// Administrator bootstrap and break-glass recovery.
    #[command(subcommand)]
    Admin(ops::AdminCmd),
    /// Show the daemon's (or the gateway's) logs.
    Logs(ops::LogsArgs),
    /// Stop and disable both services; keeps everything.
    Down,
    /// Remove Fort from this host.
    Uninstall(ops::UninstallArgs),
}

impl Command {
    /// The command's name as typed, e.g. `agent stop`.
    pub fn path(&self) -> &'static str {
        match self {
            Self::Login(_) => "login",
            Self::Logout => "logout",
            Self::Whoami => "whoami",
            Self::Status => "status",
            Self::Init(_) => "init",
            Self::Policy(c) => c.path(),
            Self::Explain(c) => c.path(),
            Self::Apply(_) => "apply",
            Self::Project(c) => c.path(),
            Self::Agent(c) => c.path(),
            Self::Tool(c) => c.path(),
            Self::Approval(c) => c.path(),
            Self::Ledger(c) => c.path(),
            Self::Provider(c) => c.path(),
            Self::Identity(c) => c.path(),
            Self::Role(c) => c.path(),
            Self::System(c) => c.path(),
            Self::Mcp(_) => "mcp",
            Self::Doctor(_) => "doctor",
            Self::Up(_) => "up",
            Self::Upgrade(_) => "upgrade",
            Self::Backup(c) => c.path(),
            Self::Admin(c) => c.path(),
            Self::Logs(_) => "logs",
            Self::Down => "down",
            Self::Uninstall(_) => "uninstall",
        }
    }
}
