//! Install and operations: `doctor`, `up`, `upgrade`, `backup`, `admin`, `logs`, `down`,
//! `uninstall` (design/11 §2.1; `doctor --probe` design/16 §2.3). M15a–M15d, M16b. All need
//! root except `doctor`.

use std::io::BufRead as _;
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

mod admin_args;
mod up_args;
pub use admin_args::{AdminCmd, LocalCmd, OpsAccountCmd, PresetArg};
pub use up_args::{LocalDeliveryArg, UpArgs};

/// `fort doctor`.
#[derive(Args, Debug)]
pub struct DoctorArgs {
    /// Also start a canary sandbox.
    #[arg(long)]
    pub deep: bool,
    /// Run the escape test (`SystemService.RunProbe`; needs system:admin).
    #[arg(long)]
    pub probe: bool,
    /// Keep the probe's sandboxes when it fails.
    #[arg(long, requires = "probe")]
    pub keep_on_failure: bool,
}

/// `fort up --firewall`.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Firewall {
    /// nftables rules (fort-firewall.service).
    Nftables,
    /// No host firewall.
    None,
}

/// `fort up --rotate`.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotateKey {
    /// The API and service leaf certificates.
    CaLeaves,
    /// OpenShell's PKI.
    OpenshellPki,
    /// The relay attestation key.
    Attest,
    /// The OTLP bearer.
    Otlp,
    /// The tool-secret KEK.
    ToolsecretsKek,
    /// The ledger checkpoint key.
    Ledger,
    /// The token pepper.
    Pepper,
    /// The Slack action key.
    SlackAction,
}

impl RotateKey {
    /// The name a user types after `--rotate` (`toolsecrets-kek`).
    pub fn name(self) -> String {
        self.to_possible_value()
            .map_or_else(|| format!("{self:?}"), |v| v.get_name().to_owned())
    }
}

/// `fort upgrade`.
#[derive(Args, Debug)]
pub struct UpgradeArgs {
    /// The version to upgrade to.
    #[arg(long, value_name = "VERSION", required_unless_present = "rollback")]
    pub to: Option<String>,
    /// Read the release from this directory (offline).
    #[arg(long, value_name = "PATH", requires = "to")]
    pub release_dir: Option<PathBuf>,
    /// Non-interactive.
    #[arg(long)]
    pub yes: bool,
    /// Go back to the pair recorded before the last upgrade.
    #[arg(long, conflicts_with = "to")]
    pub rollback: bool,
}

/// `fort backup …`.
#[derive(Subcommand, Debug)]
pub enum BackupCmd {
    /// Write a backup archive.
    Create {
        /// The archive (default /var/backups/fort/fort-HOST-TIMESTAMP.tar.zst).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
    /// Check a backup archive.
    Verify {
        /// The archive.
        #[arg(value_name = "FILE")]
        file: PathBuf,
    },
    /// Restore a backup archive.
    Restore {
        /// The archive.
        #[arg(value_name = "FILE", required_unless_present = "revert_unfinished")]
        file: Option<PathBuf>,
        /// Non-interactive.
        #[arg(long)]
        yes: bool,
        /// Put back what an interrupted restore had moved (its journal), instead of restoring.
        #[arg(long, conflicts_with = "file")]
        revert_unfinished: bool,
    },
}

/// `fort logs`.
#[derive(Args, Debug)]
pub struct LogsArgs {
    /// The OpenShell gateway's logs instead of fortd's.
    #[arg(long, conflicts_with = "all")]
    pub gateway: bool,
    /// Both services' logs.
    #[arg(long)]
    pub all: bool,
    /// Only lines newer than this (default 1h).
    #[arg(long, value_name = "DURATION")]
    pub since: Option<String>,
    /// Keep following.
    #[arg(long)]
    pub follow: bool,
}

/// `fort uninstall`.
#[derive(Args, Debug)]
pub struct UninstallArgs {
    /// Also delete data, keys and backups.
    #[arg(long, requires = "confirm_purge")]
    pub purge: bool,
    /// This host's name, to confirm --purge.
    #[arg(
        long,
        value_name = "HOSTNAME",
        requires = "purge",
        require_equals = true
    )]
    pub confirm_purge: Option<String>,
}

impl BackupCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::Create { .. } => "backup create",
            Self::Verify { .. } => "backup verify",
            Self::Restore { .. } => "backup restore",
        }
    }
}

/// `fort up` (design/11 §3.2), on a blocking thread: the async calls (Docker, the admin socket)
/// run through this runtime's handle.
pub async fn run_up(
    args: &UpArgs,
    g: &crate::GlobalArgs,
    ctx: &crate::Ctx,
) -> Result<(), crate::CliError> {
    use crate::ops::{lifecycle::up_locked, up::UpOptions};
    let mut opts = UpOptions::from_args(args).map_err(exit)?;
    if !opts.rotate.is_empty() && !opts.yes && !opts.dry_run {
        opts.yes = confirm_rotate(ctx, &opts.rotate)?;
    }
    with_up_ctx(ctx, Some(g), move |c, out| {
        up_locked(c, &opts, out).map(|_| ())
    })
    .await
}

/// `fort down`: stops and disables the gateway and `fortd`; the firewall stays.
pub async fn run_down(ctx: &crate::Ctx) -> Result<(), crate::CliError> {
    let task =
        tokio::task::spawn_blocking(|| crate::ops::up::down::down(&crate::ops::sys::HostSys));
    task.await
        .map_err(|_| crate::CliError::Internal("the fort down task failed"))?
        .map_err(|e| crate::CliError::Exit {
            code: crate::exit::ERROR,
            message: e.to_string(),
        })?;
    if let Ok(mut w) = ctx.out.lock() {
        let _ = writeln!(
            w,
            "stopped openshell-gateway and fortd; fort-firewall keeps running"
        );
    }
    Ok(())
}

/// `fort backup create|verify|restore` (design/11 §3.15.4). `create` and `restore` hold the
/// lifecycle lock; `restore` runs as one critical section, so Ctrl-C or SIGTERM never stops it
/// half way (it finishes or reverts first, then exits 130).
pub async fn run_backup(cmd: &BackupCmd, ctx: &crate::Ctx) -> Result<(), crate::CliError> {
    let what = match cmd {
        BackupCmd::Create { out } => Backup::Create(out.clone()),
        BackupCmd::Verify { file } => Backup::Verify(file.clone()),
        BackupCmd::Restore {
            file,
            yes,
            revert_unfinished,
        } => {
            if !*yes && !confirm(ctx, "Restore stops Fort and replaces its files. Go on?")? {
                return Err(crate::CliError::Exit {
                    code: crate::exit::ERROR,
                    message: "restore not confirmed; nothing changed".into(),
                });
            }
            Backup::Restore(file.clone(), *revert_unfinished)
        }
    };
    let run = with_up_ctx(ctx, None, move |c, out| backup_blocking(c, what, out)).await;
    if crate::ops::lifecycle::deferred() {
        return Err(crate::CliError::Interrupted);
    }
    run
}

/// `fort backup …` on the blocking thread.
fn backup_blocking(
    c: &crate::ops::up::UpCtx<'_>,
    what: Backup,
    out: &mut dyn std::io::Write,
) -> Result<(), crate::ops::up::UpError> {
    use crate::ops::{backup, lifecycle};
    let fail = |e: backup::BackupError| crate::ops::up::UpError::Failed(e.to_string());
    match what {
        Backup::Create(dest) => {
            let _lock = lifecycle::Lock::take(&c.layout, false)?;
            let path = backup::create(c, dest.as_deref(), out).map_err(fail)?;
            let _ = writeln!(out, "backup written to {} (0600 root)", path.display());
        }
        Backup::Verify(file) => {
            // Takes the lifecycle lock itself.
            let v = backup::verify::verify(c, &file).map_err(fail)?;
            let _ = writeln!(
                out,
                "{} verifies: {} files, sha256 {}",
                file.display(),
                v.manifest.files.len(),
                v.archive_sha256
            );
        }
        Backup::Restore(file, revert) => restore_blocking(c, file, revert, out)?,
    }
    Ok(())
}

/// `fort backup restore` (or `--revert-unfinished`): the lock, the real pending file and
/// filesystems, and one critical section around the whole run.
fn restore_blocking(
    c: &crate::ops::up::UpCtx<'_>,
    file: Option<PathBuf>,
    revert: bool,
    out: &mut dyn std::io::Write,
) -> Result<(), crate::ops::up::UpError> {
    use crate::ops::{backup, lifecycle, pending};
    let fail = |e: backup::BackupError| crate::ops::up::UpError::Failed(e.to_string());
    let _lock = lifecycle::Lock::take(&c.layout, false)?;
    let ids = crate::ops::up::params::resolve_ids(c.sys)?
        .ok_or_else(|| crate::ops::up::UpError::Failed("the fort user does not exist".into()))?;
    let sink = pending::PendingSink {
        dir: pending::dir(&c.layout),
        owner: ids.fort,
        sys: c.sys,
    };
    let disk = backup::disk::HostDisk { sys: c.sys };
    let deps = backup::restore::RestoreDeps {
        sink: &sink,
        disk: &disk,
        confirm: &|_| true,
    };
    let _critical = lifecycle::Critical::enter(&c.rt)?;
    if revert {
        let journals = backup::journal::unfinished(&c.layout).map_err(fail)?;
        let Some(journal) = journals.last() else {
            let _ = writeln!(out, "no unfinished restore");
            return Ok(());
        };
        backup::revert_unfinished(c, &deps, journal, out).map_err(fail)?;
    } else if let Some(file) = file {
        backup::restore::restore(c, &deps, &file, out).map_err(fail)?;
    }
    Ok(())
}

/// What `run_backup` does, owned for the blocking thread.
enum Backup {
    Create(Option<PathBuf>),
    Verify(PathBuf),
    Restore(Option<PathBuf>, bool),
}

/// Asks `question` on the terminal; without one, refuses (`--yes` is needed).
fn confirm(ctx: &crate::Ctx, question: &str) -> Result<bool, crate::CliError> {
    if !ctx.stdin_tty {
        return Err(crate::CliError::Exit {
            code: crate::exit::USAGE,
            message: "without a terminal this needs --yes".into(),
        });
    }
    if let Ok(mut w) = ctx.err.lock() {
        let _ = write!(w, "{question} [y/N] ");
        let _ = w.flush();
    }
    let mut line = String::new();
    if let Ok(mut r) = ctx.stdin.lock() {
        let _ = r.read_line(&mut line);
    }
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

/// `fort admin …`.
pub async fn run_admin_cmd(cmd: &AdminCmd, ctx: &crate::Ctx) -> Result<(), crate::CliError> {
    match cmd {
        AdminCmd::Bootstrap => run_admin_bootstrap(ctx).await,
        AdminCmd::Local(c) => run_admin_local(c, ctx).await,
        AdminCmd::OpsAccount(c) => run_admin_ops_account(c, ctx).await,
        AdminCmd::Recover => Err(crate::CliError::NotImplemented {
            command: cmd.path(),
        }),
    }
}

/// `fort admin local create|reset` (M25d), `finalize` (M25e) and `attest` (SPA-636).
pub async fn run_admin_local(cmd: &LocalCmd, ctx: &crate::Ctx) -> Result<(), crate::CliError> {
    let cmd = cmd.clone();
    with_up_ctx(ctx, None, move |c, out| match &cmd {
        LocalCmd::Create {
            username,
            person,
            roles,
        } => crate::ops::up::local_cmd::create(c, username, person, roles, out),
        LocalCmd::Attest {
            principal_id,
            person,
        } => crate::ops::up::local_cmd::attest(c, principal_id, person, out),
        LocalCmd::Reset { principal_id } => crate::ops::up::local_cmd::reset(c, principal_id, out),
        LocalCmd::Finalize {
            principal_id,
            epoch,
        } => crate::ops::up::local_finalize::finalize(c, principal_id, *epoch, out),
    })
    .await
}

/// `fort admin ops-account create` (M25d).
pub async fn run_admin_ops_account(
    cmd: &OpsAccountCmd,
    ctx: &crate::Ctx,
) -> Result<(), crate::CliError> {
    let OpsAccountCmd::Create {
        name,
        roles,
        preset,
        ttl,
        context,
    } = cmd.clone();
    let req = crate::ops::up::ops_account::Request {
        name,
        roles,
        preset: preset.map(|_| crate::ops::up::ops_account::Preset::Provisioner),
        ttl,
        context,
    };
    with_up_ctx(ctx, None, move |c, out| {
        crate::ops::up::ops_account::create(c, &req, out)
    })
    .await
}

/// `fort admin bootstrap`: `up`'s S21 alone (D21).
pub async fn run_admin_bootstrap(ctx: &crate::Ctx) -> Result<(), crate::CliError> {
    with_up_ctx(ctx, None, |c, out| crate::ops::up::admin_bootstrap(c, out)).await
}

#[allow(clippy::needless_pass_by_value, reason = "the `map_err` shape")]
fn exit(e: crate::ops::up::UpError) -> crate::CliError {
    crate::CliError::Exit {
        code: e.exit_code(),
        message: e.to_string(),
    }
}

/// The question `--rotate` asks (D20).
pub fn rotate_prompt(keys: &[RotateKey]) -> String {
    let names: Vec<String> = keys.iter().map(|k| k.name()).collect();
    format!("Rotate {}? Services restart. [y/N] ", names.join(", "))
}

/// D20: `--rotate` asks first; without a terminal it needs `--yes`.
fn confirm_rotate(ctx: &crate::Ctx, keys: &[RotateKey]) -> Result<bool, crate::CliError> {
    // The answer is read from stdin, so stdin decides, not stdout.
    if !ctx.stdin_tty {
        return Err(crate::CliError::Exit {
            code: crate::exit::USAGE,
            message: "--rotate without a terminal needs --yes".into(),
        });
    }
    if let Ok(mut w) = ctx.err.lock() {
        let _ = write!(w, "{}", rotate_prompt(keys));
        let _ = w.flush();
    }
    let mut line = String::new();
    if let Ok(mut r) = ctx.stdin.lock() {
        let _ = r.read_line(&mut line);
    }
    if matches!(line.trim(), "y" | "Y" | "yes") {
        Ok(true)
    } else {
        Err(crate::CliError::Exit {
            code: crate::exit::ERROR,
            message: "rotation not confirmed; nothing changed".into(),
        })
    }
}

/// `fort doctor` (design/11 §3.6): exit 0 with no `fail`, else 1 (OPS-011). With `--probe` the
/// checks run first and then the escape test (M16b, design/16 §2.3).
pub async fn run_doctor(
    a: &DoctorArgs,
    g: &crate::GlobalArgs,
    ctx: &crate::Ctx,
) -> Result<(), crate::CliError> {
    use crate::ops::doctor::{self, Ctx as DoctorCtx};
    use crate::ops::sys::{HostSys, Sys as _};
    let layout = crate::ops::keys::Layout::new("/");
    let root = HostSys.euid() == 0;
    let api = doctor::fortd::connect(g, ctx, root).await;
    let doctor::Opened { store, versions } = doctor::store::open(&layout).await;
    let (deep, rt) = (a.deep, tokio::runtime::Handle::current());
    let report = tokio::task::spawn_blocking(move || {
        doctor::run(&DoctorCtx {
            sys: &HostSys,
            layout: &layout,
            rt,
            api: api.as_deref().map_err(Clone::clone),
            store: store.as_ref().map_err(Clone::clone),
            versions: &versions,
            deep,
        })
    })
    .await
    .map_err(|_| crate::CliError::Internal("the fort doctor task failed"))?;
    let json = g.json || g.output == Some(crate::OutputFormat::Json);
    if a.probe {
        let (text, as_json) = (report.text(ctx.is_tty && !g.no_color), report.json());
        return crate::ops::probe::run(
            g,
            ctx,
            &text,
            &as_json,
            report.exit_code(),
            a.keep_on_failure,
        )
        .await;
    }
    let text = if json {
        report.json() + "\n"
    } else {
        report.text(ctx.is_tty && !g.no_color)
    };
    if let Ok(mut w) = ctx.out.lock() {
        let _ = std::io::Write::write_all(&mut *w, text.as_bytes());
    }
    match report.exit_code() {
        crate::exit::OK => Ok(()),
        code => Err(crate::CliError::Exit {
            code,
            message: String::new(),
        }),
    }
}

/// Builds the production `UpCtx` on a blocking thread and runs `f`, then prints what it wrote.
/// While it runs, S23's doctor requests are served here, where the CLI's `Ctx` lives; `g` is
/// `None` for commands that run no checks.
async fn with_up_ctx(
    ctx: &crate::Ctx,
    g: Option<&crate::GlobalArgs>,
    f: impl FnOnce(
        &crate::ops::up::UpCtx<'_>,
        &mut dyn std::io::Write,
    ) -> Result<(), crate::ops::up::UpError>
    + Send
    + 'static,
) -> Result<(), crate::CliError> {
    use crate::ops::up::{RealWait, UpCtx};
    let fail = |message: String| crate::CliError::Exit {
        code: crate::exit::ERROR,
        message,
    };
    let manifest = fort_config::manifest::Manifest::embedded().map_err(|e| fail(e.to_string()))?;
    let admin = crate::ops::up::admin::SocketAdmin::new(
        ctx.admin_socket.clone(),
        std::time::Duration::from_secs(5),
    );
    let bin_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(std::path::Path::to_path_buf))
        .ok_or_else(|| fail("cannot find the running fort".into()))?;
    let user = fort_authn::bootstrap::invoking_user().ok();
    let rt = tokio::runtime::Handle::current();
    let docker = LazyDocker {
        rt: rt.clone(),
        cell: std::sync::OnceLock::new(),
    };
    let out = std::sync::Arc::clone(&ctx.out);
    let (requests, mut asked) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::task::spawn_blocking(move || {
        let doctor = crate::cmd::up_doctor::HostDoctor(requests);
        let up_ctx = UpCtx {
            sys: &crate::ops::sys::HostSys,
            layout: crate::ops::keys::Layout::new("/"),
            manifest,
            docker: &docker,
            admin: &admin,
            wait: &RealWait::default(),
            rt,
            bin_dir,
            user,
            doctor: &doctor,
        };
        f(&up_ctx, &mut Live(out)).map_err(exit)
    });
    tokio::pin!(task);
    loop {
        tokio::select! {
            done = &mut task => {
                return done.map_err(|_| crate::CliError::Internal("the fort up task failed"))?;
            }
            Some((record, reply)) = asked.recv() => {
                let _ = reply.send(crate::cmd::up_doctor::serve(g, ctx, record).await);
            }
        }
    }
}

/// Docker over its socket, connected on first use (after `up`'s prerequisite checks).
struct LazyDocker {
    rt: tokio::runtime::Handle,
    cell: std::sync::OnceLock<fort_toolhost::container::bollard::BollardDocker>,
}

impl crate::ops::up::DockerSource for LazyDocker {
    fn get(&self) -> Result<&dyn fort_toolhost::container::Docker, crate::ops::up::UpError> {
        if let Some(d) = self.cell.get() {
            return Ok(d);
        }
        let cfg = fort_config::toolhost::ToolhostConfig::default();
        let connect = fort_toolhost::container::bollard::BollardDocker::connect(&cfg);
        let d = self.rt.block_on(connect).map_err(|e| {
            crate::ops::up::UpError::Failed(format!("Docker is not reachable: {e}"))
        })?;
        Ok(self.cell.get_or_init(|| d))
    }
}

/// `up`'s progress, written through as each step finishes (a run can take many minutes).
struct Live(crate::Sink);

impl std::io::Write for Live {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().map_or(Ok(b.len()), |mut w| w.write(b))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.lock().map_or(Ok(()), |mut w| w.flush())
    }
}
