//! `fort up` (design/11 §3.2): S01 prerequisite checks, S02 parameters, S03 users and groups,
//! S04 directories and the preliminary `install.json` (M15b1), then S05–S24 (M15b2, `run`).
//!
//! Everything S01 tests is read and resolved before any change, so a blocked check (exit 3)
//! leaves the host untouched (OPS-005).

pub mod admin;
mod bins;
mod config;
mod console;
pub mod down;
mod finish;
mod host;
mod hostname;
mod images;
mod local;
pub mod local_cmd;
pub(crate) mod local_delivery;
pub mod local_finalize;
mod local_handoff;
pub mod local_rpc;
pub mod ops_account;
pub mod ops_rpc;
pub(crate) mod params;
mod pending;
mod record;
mod report;
mod restore;
mod rotate;
mod run;
pub(crate) mod services;
mod slack;
pub(crate) mod step_up;
mod units;

// The helpers `fort doctor` reuses (M15d); no behaviour change.
pub(crate) use bins::sha256_file;
pub(crate) use params::{effective, load_record};
pub(crate) use units::active;

use std::io::Write;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use fort_authn::bootstrap::InvokingUser;
use fort_config::install_record::{InstallRecord, InstallRecordError};
use fort_config::manifest::Manifest;
use fort_toolhost::container::Docker;

use self::admin::AdminApi;
pub use self::console::ConsoleFlags;
pub use self::local::LocalFlags;
use super::doctor::Report;
use super::fsops::Planned;
use super::keyguard;
use super::keys::{Layout, OpsError};
use super::prereq::bad_bind_addr;
use super::prereq::{self, CheckId, PrereqError};
use super::render_files::{OidcInputs, SlackInputs};
use super::sys::{Sys, SysError};
use crate::cmd::ops::{Firewall, RotateKey, UpArgs};

/// The design/11 §3.2 steps, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[allow(missing_docs, reason = "each step's title says what it does")]
pub enum Step {
    S01,
    S02,
    S03,
    S04,
    S05,
    S06,
    S07,
    S08,
    S09,
    S10,
    S11,
    S12,
    S13,
    S14,
    S15,
    S16,
    S17,
    S18,
    S19,
    S20,
    S21,
    S22,
    S23,
    S24,
}

impl Step {
    /// The design/11 §3.2 number.
    pub fn number(self) -> u8 {
        self as u8 + 1
    }

    /// What it does.
    pub fn title(self) -> &'static str {
        match self {
            Self::S01 => "prerequisite checks",
            Self::S02 => "resolve parameters",
            Self::S03 => "users and groups",
            Self::S04 => "directories and permissions",
            Self::S05 => "Fort binaries",
            Self::S06 => "OpenShell gateway",
            Self::S07 => "images",
            Self::S08 => "tools network",
            Self::S09 => "keys",
            Self::S10 => "Fort CA",
            Self::S11 => "TLS leaves",
            Self::S12 => "OpenShell PKI and gateway JWT",
            Self::S13 => "fortd.toml",
            Self::S14 => "gateway.toml",
            Self::S15 => "gateway environment",
            Self::S16 => "firewall",
            Self::S17 => "systemd units",
            Self::S18 => "start fortd",
            Self::S19 => "start the gateway",
            Self::S20 => "runtime governed",
            Self::S21 => "bootstrap admin",
            Self::S22 => "OIDC and Slack",
            Self::S23 => "doctor",
            Self::S24 => "install record",
        }
    }
}

/// Docker, connected only when a step first needs it: after S01, so a daemon that is down is
/// reported as a failed prerequisite (exit 3), and `fort admin bootstrap` never needs it.
pub trait DockerSource: Send + Sync {
    /// The client; the first call connects.
    fn get(&self) -> Result<&dyn Docker, UpError>;
}

/// A client that is already connected.
pub struct Connected<'a>(pub &'a dyn Docker);

impl DockerSource for Connected<'_> {
    fn get(&self) -> Result<&dyn Docker, UpError> {
        Ok(self.0)
    }
}

/// How `up` waits between polls: the real clock, or a fake one in tests.
pub trait Wait: Send + Sync {
    /// Time since an arbitrary fixed start (monotonic).
    fn elapsed(&self) -> Duration;
    /// Sleeps `d`.
    fn sleep(&self, d: Duration);
}

/// The real monotonic clock.
#[derive(Debug)]
pub struct RealWait(Instant);

impl Default for RealWait {
    fn default() -> Self {
        Self(Instant::now())
    }
}

impl Wait for RealWait {
    fn elapsed(&self) -> Duration {
        self.0.elapsed()
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// The parsed `fort up` flags.
#[allow(
    clippy::struct_excessive_bools,
    reason = "one field per command-line switch"
)]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UpOptions {
    /// The `--console-*` flags.
    pub console: ConsoleFlags,
    /// `--api-addr`.
    pub api_addr: Option<Ipv4Addr>,
    /// `--api-name`s.
    pub api_names: Vec<String>,
    /// `--override-check` ids.
    pub overrides: Vec<String>,
    /// `--firewall`.
    pub firewall: Option<Firewall>,
    /// `--oidc-*`.
    pub oidc: Option<OidcInputs>,
    /// `--dry-run`.
    pub dry_run: bool,
    /// `--openshell-tarball`.
    pub openshell_tarball: Option<PathBuf>,
    /// `--images-dir`.
    pub images_dir: Option<PathBuf>,
    /// `--rotate`.
    pub rotate: Vec<RotateKey>,
    /// `--yes`, or a confirmed prompt (D20).
    pub yes: bool,
    /// `--reissue-bootstrap-token` (D13).
    pub reissue_bootstrap_token: bool,
    /// `--slack-app-id`, `--slack-team-id`, `--slack-default-channel`.
    pub slack_ids: Option<SlackInputs>,
    /// `--slack-app-token-file`, `--slack-bot-token-file`: the files to install.
    pub slack_tokens: Option<(PathBuf, PathBuf)>,
    /// `--step-up-client-secret-file` or `--no-step-up-client-secret` (SPA-435).
    pub step_up_secret: StepUpSecretFlag,
    /// `--step-up-client-id` (SPA-435).
    pub step_up_client_id: Option<String>,
    /// `--ledger-retention-days`: 0, or 30..=36500 (SPA-435).
    pub ledger_retention_days: Option<u32>,
    /// `--local-auth`, `--no-local-auth`, `--local-admin-username` (M25d).
    pub local: local::LocalFlags,
}

/// What the step-up secret flags ask for.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum StepUpSecretFlag {
    /// Neither flag: keep what is installed (or recorded as removed).
    #[default]
    Keep,
    /// `--step-up-client-secret-file`: install this file.
    Install(PathBuf),
    /// `--no-step-up-client-secret`.
    Remove,
}

impl UpOptions {
    /// From the command line. A malformed `--api-addr`, or a wildcard, broadcast or multicast
    /// one (ARC-007), is a usage error.
    #[allow(clippy::too_many_lines, reason = "every flag, in one place")]
    pub fn from_args(a: &UpArgs) -> Result<Self, UpError> {
        let api_addr = a
            .api_addr
            .as_deref()
            .map(|s| match s.parse::<Ipv4Addr>() {
                Ok(ip) if !bad_bind_addr(ip) => Ok(ip),
                _ => Err(UpError::Usage(format!(
                    "--api-addr {s}: not a unicast IPv4 address"
                ))),
            })
            .transpose()?;
        let oidc = match (&a.oidc_issuer, &a.oidc_client_id) {
            (Some(issuer), Some(client_id)) => Some(OidcInputs {
                issuer: issuer.clone(),
                client_id: client_id.clone(),
                audience: a.oidc_audience.clone(),
                groups_claim: a.oidc_groups_claim.clone(),
            }),
            _ => None,
        };
        Ok(Self {
            console: ConsoleFlags::from_args(a),
            api_addr,
            api_names: a.api_name.clone(),
            overrides: a.override_check.clone(),
            firewall: a.firewall,
            oidc,
            dry_run: a.dry_run,
            openshell_tarball: a.openshell_tarball.clone(),
            images_dir: a.images_dir.clone(),
            rotate: {
                // Each key once, in the order given.
                let mut keys: Vec<RotateKey> = Vec::new();
                for k in &a.rotate {
                    if !keys.contains(k) {
                        keys.push(*k);
                    }
                }
                keys
            },
            yes: a.yes,
            reissue_bootstrap_token: a.reissue_bootstrap_token,
            slack_ids: match (&a.slack_app_id, &a.slack_team_id, &a.slack_default_channel) {
                (Some(app_id), Some(team_id), Some(default_channel)) => Some(SlackInputs {
                    app_id: app_id.clone(),
                    team_id: team_id.clone(),
                    default_channel: default_channel.clone(),
                }),
                _ => None,
            },
            slack_tokens: match (&a.slack_app_token_file, &a.slack_bot_token_file) {
                (Some(app), Some(bot)) => Some((app.clone(), bot.clone())),
                _ => None,
            },
            step_up_secret: match (&a.step_up_client_secret_file, a.no_step_up_client_secret) {
                (Some(path), _) => StepUpSecretFlag::Install(path.clone()),
                (None, true) => StepUpSecretFlag::Remove,
                (None, false) => StepUpSecretFlag::Keep,
            },
            step_up_client_id: a.step_up_client_id.clone(),
            ledger_retention_days: a.ledger_retention_days,
            local: local::LocalFlags::from_args(a),
        })
    }
}

/// What `up` runs against.
pub struct UpCtx<'a> {
    /// The host.
    pub sys: &'a dyn Sys,
    /// The install root (`/` in production).
    pub layout: Layout,
    /// The embedded release manifest.
    pub manifest: Manifest,
    /// Docker, for the images and the tools network; connected only when S07 first needs it.
    pub docker: &'a dyn DockerSource,
    /// `fortd`'s admin socket.
    pub admin: &'a dyn AdminApi,
    /// The poll clock.
    pub wait: &'a dyn Wait,
    /// Runs the asynchronous calls; `up` itself runs on a blocking thread.
    pub rt: tokio::runtime::Handle,
    /// The directory of the running `fort`, which holds `fortd` too (S05).
    pub bin_dir: PathBuf,
    /// Who ran `sudo fort up` (S21); `None` when it cannot be determined.
    pub user: Option<InvokingUser>,
    /// Runs the doctor checks for S23.
    pub doctor: &'a dyn DoctorHook,
}

/// S23: the doctor checks, run against the record S24 is about to save (not the one on disk).
pub trait DoctorHook {
    /// Runs every check except D19 over `record`. `fort up` stops before S24 when a row fails.
    ///
    /// # Errors
    ///
    /// When the checks cannot be run at all.
    fn check(
        &self,
        ctx: &UpCtx<'_>,
        record: &InstallRecord,
        flags: crate::ops::doctor::RunFlags,
    ) -> Result<Report, UpError>;
}

/// One step's items.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepReport {
    /// The step.
    pub step: Step,
    /// What it did, or would do.
    pub items: Vec<Planned>,
}

impl StepReport {
    /// Whether every item was already right.
    pub fn all_skip(&self) -> bool {
        self.items
            .iter()
            .all(|i| i.change == super::fsops::Change::Skip)
    }
}

/// Why `up` stopped.
#[derive(thiserror::Error, Debug, PartialEq, Eq)]
pub enum UpError {
    /// Not run as root.
    #[error("`fort up` must run as root")]
    NotRoot,
    /// `fort down` not run as root.
    #[error("`fort down` must run as root")]
    DownNotRoot,
    /// A bad flag (exit 2).
    #[error("{0}")]
    Usage(String),
    /// A host input a flag names is unusable (exit 3): a token file that cannot be read or has
    /// the wrong content, or a recorded setup whose files are gone. Raised before any change.
    #[error("{0}")]
    Refused(String),
    /// Failing prerequisite checks, not overridden (exit 3).
    #[error("prerequisite checks failed: {} (fix them, or pass --override-check <id>)", ids(.0))]
    Prereq(Vec<CheckId>),
    /// A file operation failed.
    #[error(transparent)]
    Ops(#[from] OpsError),
    /// A host operation failed.
    #[error(transparent)]
    Sys(#[from] SysError),
    /// `install.json` is unreadable.
    #[error(transparent)]
    Record(#[from] InstallRecordError),
    /// An overridden check left no value to install with.
    #[error("no {0} to install with")]
    Unresolved(String),
    /// A step failed; the text names the step and the cause, never a secret.
    #[error("{0}")]
    Failed(String),
}

fn ids(v: &[CheckId]) -> String {
    v.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", ")
}

impl UpError {
    /// The process exit code (design/11 §2.1).
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => 2,
            Self::Prereq(_) | Self::Refused(_) => 3,
            _ => 1,
        }
    }
}

impl From<PrereqError> for UpError {
    fn from(e: PrereqError) -> Self {
        match e {
            PrereqError::UnknownOverride(id) => {
                Self::Usage(format!("--override-check {id}: unknown check id"))
            }
            PrereqError::Blocked(v) => Self::Prereq(v),
        }
    }
}

/// `--dry-run` S03–S24: every step's plan. Only reads run.
fn plan_steps(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    p: &params::Params,
    overrides: &[prereq::CheckId],
) -> Result<Vec<StepReport>, UpError> {
    let mut reports = vec![StepReport {
        step: Step::S03,
        items: host::users(ctx.sys, false)?,
    }];
    // The record S04 would leave: S04's own line, and what S24 compares against.
    let prelim = record::preliminary(p, &ctx.manifest, overrides, ctx.sys.now());
    let mut s04 = host::plan_dirs(&ctx.layout, p.ids.as_ref())?;
    s04.push(record::item(record::preliminary_change(
        &ctx.layout,
        p.ids.as_ref(),
        &prelim,
        p.record.as_ref(),
    )));
    reports.push(StepReport {
        step: Step::S04,
        items: s04,
    });
    reports.extend(run::plan(ctx, opts, p, &prelim)?);
    Ok(reports)
}

/// Runs S01–S04 (or plans them with `--dry-run`). Nothing changes before S01 has passed.
#[allow(clippy::too_many_lines, reason = "the steps, read top to bottom")]
pub fn up(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    out: &mut dyn Write,
) -> Result<Vec<StepReport>, UpError> {
    if ctx.sys.euid() != 0 {
        return Err(UpError::NotRoot);
    }
    // Before anything changes, dry run included: `fort up` manages the default keys directory.
    keyguard::check_default_keys_dir(&ctx.layout)?;
    let record = params::load_record(&ctx.layout)?;
    // The console's state needs only the flags and the record, and its port is one `ss` must
    // collect, so it is resolved before the host facts.
    let console = console::resolve(&opts.console, record.as_ref())?;
    let facts = prereq::gather_with(ctx.sys, console.as_ref().map(|c| c.listen.port()));
    let mut eff = params::effective(opts, record.as_ref(), &facts);
    eff.console_listen = console.as_ref().map(|c| c.listen);
    let checks = prereq::check_all(&facts, &eff);
    let gated = prereq::gate(&checks, &opts.overrides);
    let overridden = gated.as_ref().map(Vec::as_slice).unwrap_or_default();
    report::write_checks(out, &checks, overridden);
    if let Some(note) = console
        .as_ref()
        .and_then(|c| console::unverified_note(c.listen))
    {
        let _ = writeln!(out, "{note}");
    }
    let overrides = gated?;
    let mut p = params::resolve(ctx.sys, opts, record, &facts, &eff)?;
    let slack = slack::resolve(opts, p.record.as_ref(), &ctx.layout)?;
    p.slack = slack.ids;
    p.slack_sources = slack.sources;
    p.step_up = step_up::resolve(opts, p.record.as_ref(), &ctx.layout, p.oidc.as_ref())?;
    p.console = console;
    let local = local::resolve(opts, p.console.is_some(), p.record.as_ref())?;
    p.local_deferred = local == local::Local::Deferred;
    p.local = local.mode();
    if let Some(note) = local::off_warning(opts, p.record.as_ref()) {
        let _ = writeln!(out, "{note}");
    }
    console::validate(&p)?;
    console::check_files(ctx, &p, !opts.dry_run)?;
    report::write_params(out, &p);
    let mut reports = Vec::new();
    if opts.dry_run {
        let reports = plan_steps(ctx, opts, &p, &overrides)?;
        report::write_steps(out, &reports);
        return Ok(reports);
    }
    let backup_run = ctx.sys.now();
    reports.push(StepReport {
        step: Step::S03,
        items: host::users(ctx.sys, true)?,
    });
    let ids = params::resolve_ids(ctx.sys)?
        .ok_or_else(|| UpError::Unresolved("fort or openshell user".into()))?;
    p.ids = Some(ids);
    reports.push(StepReport {
        step: Step::S04,
        items: host::apply_dirs(&ctx.layout, &ids)?,
    });
    let backup = super::keys::Backup {
        layout: &ctx.layout,
        owner: ids.root,
        run: backup_run,
    };
    let prelim = record::write_preliminary(ctx, &backup, &p, &overrides)?;
    // S04's `install.json` line, with the change its write made.
    if let Some(s04) = reports.iter_mut().find(|r| r.step == Step::S04) {
        s04.items.push(record::item(prelim.change.clone()));
    }
    report::write_steps(out, &reports);
    let rest = run::apply(ctx, opts, &p, &backup, &prelim, out)?;
    reports.extend(rest);
    Ok(reports)
}

/// `fort admin bootstrap` (D21): S21 alone, against the installed `fortd`.
pub fn admin_bootstrap(ctx: &UpCtx<'_>, out: &mut dyn Write) -> Result<(), UpError> {
    if ctx.sys.euid() != 0 {
        return Err(UpError::NotRoot);
    }
    let record = params::load_record(&ctx.layout)?
        .ok_or_else(|| UpError::Failed("Fort is not installed; run `fort up`".into()))?;
    if record
        .inputs
        .as_ref()
        .is_some_and(|i| i.local_auth.is_some())
    {
        return Err(UpError::Usage(
            "local accounts are on: use `sudo fort admin local create` or \
             `sudo fort admin local reset <principal-id>` instead of a bootstrap token"
                .into(),
        ));
    }
    let server = format!("{}:7443", record.api_addr);
    let r = finish::bootstrap_admin(ctx, server, false)?;
    report::write_steps(out, &[r]);
    Ok(())
}
