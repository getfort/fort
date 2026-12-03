//! `fort up`'s flags (design/11 §2.1), in their own file to keep `ops.rs` under the size limit
//! (SPA-435). Re-exported from [`super`], so callers name `cmd::ops::UpArgs` as before.

use std::path::PathBuf;

use clap::Args;

use super::{Firewall, RotateKey};

/// `--local-delivery`.
#[derive(clap::ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalDeliveryArg {
    /// A private file for the invoking user, activated at once.
    File,
    /// A root-only handoff file; activated later by `fort admin local finalize`.
    Handoff,
}

/// `fort up`.
#[derive(Args, Debug)]
pub struct UpArgs {
    /// Bind address of the API (default: the default-route interface's primary IPv4).
    #[arg(long, value_name = "IPV4")]
    pub api_addr: Option<String>,
    /// Extra DNS names for the API certificate.
    #[arg(long, value_name = "DNS")]
    pub api_name: Vec<String>,
    /// Offline install: a local openshell-gateway tarball (its hash is still verified).
    #[arg(long, value_name = "PATH")]
    pub openshell_tarball: Option<PathBuf>,
    /// Offline install: docker-save archives of the pinned images.
    #[arg(long, value_name = "PATH")]
    pub images_dir: Option<PathBuf>,
    /// OIDC issuer URL.
    #[arg(long, value_name = "URL", requires = "oidc_client_id")]
    pub oidc_issuer: Option<String>,
    /// OIDC client id.
    #[arg(long, value_name = "ID", requires = "oidc_issuer")]
    pub oidc_client_id: Option<String>,
    /// OIDC audience.
    #[arg(long, value_name = "AUD", requires = "oidc_issuer")]
    pub oidc_audience: Option<String>,
    /// OIDC groups claim.
    #[arg(long, value_name = "CLAIM", requires = "oidc_issuer")]
    pub oidc_groups_claim: Option<String>,
    /// Enable the console (fresh installs default on; re-enable an opted-out install).
    #[arg(long, conflicts_with = "no_console")]
    pub console: bool,
    /// Turn the console off until --console, and forget its settings.
    #[arg(long)]
    pub no_console: bool,
    /// Console listen address (default 127.0.0.1:7451).
    #[arg(long, value_name = "ADDR:PORT")]
    pub console_listen: Option<std::net::SocketAddr>,
    /// The URL browsers use for the console.
    #[arg(long, value_name = "URL")]
    pub console_public_url: Option<String>,
    /// Console TLS certificate file (under /etc/fort, readable by fort).
    #[arg(long, value_name = "FILE")]
    pub console_tls_cert: Option<PathBuf>,
    /// Console TLS key file (fort-owned, mode 0600).
    #[arg(long, value_name = "FILE")]
    pub console_tls_key: Option<PathBuf>,
    /// Name shown in the console header.
    #[arg(long, value_name = "TEXT")]
    pub console_environment_name: Option<String>,
    /// The console's own OIDC client id.
    #[arg(long, value_name = "ID")]
    pub console_oidc_client_id: Option<String>,
    /// The console's OIDC client secret file (fort-owned, mode 0600, one line).
    #[arg(long, value_name = "FILE")]
    pub console_oidc_client_secret_file: Option<PathBuf>,
    /// Slack app-level token file.
    #[arg(long, value_name = "FILE", requires = "slack_bot_token_file")]
    pub slack_app_token_file: Option<PathBuf>,
    /// Slack bot token file.
    #[arg(long, value_name = "FILE", requires = "slack_app_token_file")]
    pub slack_bot_token_file: Option<PathBuf>,
    /// Slack app id (with the team id, the default channel and both token files).
    #[arg(long, value_name = "ID", requires_all = ["slack_team_id", "slack_default_channel"])]
    pub slack_app_id: Option<String>,
    /// Slack workspace (team) id.
    #[arg(long, value_name = "ID", requires_all = ["slack_app_id", "slack_default_channel"])]
    pub slack_team_id: Option<String>,
    /// Slack channel id approvals go to by default.
    #[arg(long, value_name = "ID", requires_all = ["slack_app_id", "slack_team_id"])]
    pub slack_default_channel: Option<String>,
    /// Step-up client secret file, installed fort:fort 0600 (Google needs one).
    #[arg(long, value_name = "FILE", conflicts_with = "no_step_up_client_secret")]
    pub step_up_client_secret_file: Option<PathBuf>,
    /// Remove the installed step-up client secret.
    #[arg(long)]
    pub no_step_up_client_secret: bool,
    /// Step-up (device-grant) client id, when it differs from the OIDC client.
    #[arg(long, value_name = "ID")]
    pub step_up_client_id: Option<String>,
    /// Turn on local accounts: the first administrator gets a one-time password file instead of an
    /// identity-provider sign-in (needs the console).
    #[arg(long, conflicts_with = "no_local_auth")]
    pub local_auth: bool,
    /// Turn local accounts off until --local-auth (the accounts stay).
    #[arg(long)]
    pub no_local_auth: bool,
    /// The first administrator's username (default admin).
    #[arg(long, value_name = "NAME")]
    pub local_admin_username: Option<String>,
    /// Where the first administrator's temporary password goes (default file: the invoking
    /// user's private file, activated at once). `handoff` writes a root-only file and leaves the
    /// account pending until `fort admin local finalize` (cloud installs, M25e).
    #[arg(long, value_enum, value_name = "MODE", requires = "local_auth")]
    pub local_delivery: Option<LocalDeliveryArg>,
    /// With --local-delivery handoff: the root-owned 0700 directory the handoff file goes in.
    #[arg(long, value_name = "DIR", requires = "local_delivery")]
    pub local_handoff_dir: Option<PathBuf>,
    /// Ledger retention in days: 0 keeps everything, else 30 to 36500.
    #[arg(long, value_name = "DAYS")]
    pub ledger_retention_days: Option<u32>,
    /// Host firewall (default nftables).
    #[arg(long, value_enum)]
    pub firewall: Option<Firewall>,
    /// Proceed despite a failing prerequisite (recorded; OPS-005).
    #[arg(long, value_name = "CHECK-ID")]
    pub override_check: Vec<String>,
    /// Rotate keys.
    #[arg(long, value_enum, value_name = "KEY")]
    pub rotate: Vec<RotateKey>,
    /// Print the plan and exit.
    #[arg(long)]
    pub dry_run: bool,
    /// Revoke the bootstrap account's tokens and issue a new one (D13).
    #[arg(long)]
    pub reissue_bootstrap_token: bool,
    /// Non-interactive.
    #[arg(long)]
    pub yes: bool,
}
