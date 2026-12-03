//! `fort policy …` (design/01 §2.12, R68), and the arguments of `fort init` and `fort apply`
//! (`bundle`). The compiler is the server's, run locally; `validate` and `diff` exit with their
//! own codes, and 4 when they could not run.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use fort_proto::v1::{
    BundleFormat, BundleSource, Diagnostic as ProtoDiagnostic, DiffBundleRequest,
    DiffBundleResponse, ErrorCode, GetActiveBundleRequest,
};
use fort_warden_policy::{BundleSource as Src, Compiled, DiagOrigin, canonical_bundle, compile};
use serde_json::json;
use tonic::Code;

use crate::client::{Conn, error_detail};
use crate::cmd::bundle::{connect, dir_or_here, failed, local_env, policy_client, source};
use crate::cmd::login::{printer, settings};
use crate::output::Table;
use crate::{CliError, Ctx, GlobalArgs, exit};

mod diff_view;
mod emit;
mod read_scope;
mod report;

use diff_view::{Baseline, DiffView, LoadedSide};
pub(crate) use read_scope::read_scopes;
use report::{Finding, plural, write};
pub(crate) use report::{print_diagnostics, print_refusal, print_server_diagnostics};

/// `fort policy …`.
#[derive(Subcommand, Debug)]
pub enum PolicyCmd {
    /// Run every local check on a policy repository; with --server also the server-only checks
    /// (`PolicyService.ValidateBundle`).
    Validate {
        /// The repository (default `.`).
        #[arg(value_name = "DIR")]
        dir: Option<PathBuf>,
        /// Treat warnings as errors.
        #[arg(long)]
        strict: bool,
        /// Report format.
        #[arg(long, value_enum, default_value_t = ReportFormat::Human)]
        format: ReportFormat,
    },
    /// Show what applying a repository would change.
    Diff {
        /// `active`, a directory or a bundle tar (default `active`).
        #[arg(long, value_name = "active|DIR|BUNDLE.tar")]
        from: Option<String>,
        /// The repository (default `.`).
        #[arg(long, value_name = "DIR")]
        to: Option<PathBuf>,
        /// Compile both sides locally.
        #[arg(long)]
        offline: bool,
        /// Report format.
        #[arg(long, value_enum, default_value_t = ReportFormat::Human)]
        format: ReportFormat,
        /// Exit 2 when the change widens what any agent may do.
        #[arg(long)]
        fail_on_widening: bool,
    },
    /// Compile a repository and write the chosen artefacts.
    Compile {
        /// The repository (default `.`).
        #[arg(value_name = "DIR")]
        dir: Option<PathBuf>,
        /// What to write: any of ir, cedar, runtime, bundle.
        #[arg(long, value_delimiter = ',', required = true)]
        emit: Vec<String>,
        /// Output directory.
        #[arg(long, value_name = "OUTDIR", required = true)]
        out: PathBuf,
    },
    /// Print the canonical bundle hash, `sha256:<hex>`.
    Hash {
        /// The repository (default `.`).
        #[arg(value_name = "DIR")]
        dir: Option<PathBuf>,
    },
    /// Show the active bundle.
    Show {
        /// Write the active bundle's source tar here.
        #[arg(long, value_name = "OUT.tar")]
        source: Option<PathBuf>,
    },
}

/// `--format` of `policy validate` and `policy diff`.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    /// Annotated text.
    Human,
    /// JSON.
    Json,
}

impl PolicyCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::Validate { .. } => "policy validate",
            Self::Diff { .. } => "policy diff",
            Self::Compile { .. } => "policy compile",
            Self::Hash { .. } => "policy hash",
            Self::Show { .. } => "policy show",
        }
    }
}

/// `fort init`.
#[derive(Args, Debug)]
pub struct InitArgs {
    /// Where to create it (default `.`).
    #[arg(value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Start from a shipped example.
    #[arg(long, value_enum)]
    pub example: Option<Example>,
    /// Overwrite existing files.
    #[arg(long)]
    pub force: bool,
}

/// `fort init --example`.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Example {
    /// The SRE reference agent.
    Sre,
}

/// `fort apply`.
#[derive(Args, Debug)]
pub struct ApplyArgs {
    /// The repository (default `.`).
    #[arg(value_name = "DIR")]
    pub dir: Option<PathBuf>,
    /// Apply without asking.
    #[arg(long)]
    pub yes: bool,
    /// Allow this apply to remove projects, with all their agents and tool servers.
    ///
    /// Without it, an apply that removes a project is refused (exit 6). `--yes` does not imply
    /// it.
    #[arg(long)]
    pub allow_removals: bool,
    /// Check and authorise, change nothing.
    #[arg(long)]
    pub dry_run: bool,
    /// Have a human pre-approve this bundle, so a service account (CI) can apply it once.
    ///
    /// For a bundle that widens what agents may do: you sign in again, and the bundle is
    /// approved on top of the active bundle for 24 hours (a setting). Nothing is applied.
    #[arg(
        long,
        conflicts_with_all = ["dry_run", "wait", "wait_timeout", "allow_removals", "yes"]
    )]
    pub pre_approve: bool,
    /// With `--pre-approve`, ask this local person to confirm with their password, in the
    /// console.
    ///
    /// For a service account (CI) or the root admin socket: name the person's login, and they
    /// are given a link to open while signed in to the console. Without it, an OIDC human
    /// signs in again at the command line.
    #[arg(long, value_name = "LOGIN", requires = "pre_approve")]
    pub approver: Option<String>,
    /// Refuse unless the active bundle has this hash.
    #[arg(long, value_name = "HASH")]
    pub expected_hash: Option<String>,
    /// Wait until every affected agent settles.
    ///
    /// Done means the agent shows this apply's change and a newer sandbox. One rare case is
    /// not caught: a sandbox the server started building from the previous policy just as
    /// the apply landed can count as done while the server is about to rebuild it.
    #[arg(long)]
    pub wait: bool,
    /// How long `--wait` waits (default 10m).
    #[arg(long, value_name = "DURATION")]
    pub wait_timeout: Option<String>,
}

/// Runs `fort policy …`.
pub async fn run(c: &PolicyCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    match c {
        PolicyCmd::Validate {
            dir,
            strict,
            format,
        } => own(
            validate(&dir_or_here(dir.as_ref()), *strict, *format, g, ctx).await,
            false,
        ),
        PolicyCmd::Diff {
            from,
            to,
            offline,
            format,
            fail_on_widening,
        } => {
            let sides = (
                from.as_deref().unwrap_or("active"),
                dir_or_here(to.as_ref()),
            );
            own(
                diff(sides, *offline, *format, *fail_on_widening, g, ctx).await,
                true,
            )
        }
        PolicyCmd::Compile { dir, emit, out } => {
            emit::emit_files(&dir_or_here(dir.as_ref()), emit, out, ctx)
        }
        PolicyCmd::Hash { dir } => hash(&dir_or_here(dir.as_ref()), g, ctx),
        PolicyCmd::Show { source } => show(source.as_deref(), g, ctx).await,
    }
}

/// A report on stdout; `-q` prints nothing (diagnostics still go to stderr).
fn say(g: &GlobalArgs, ctx: &Ctx, text: &str) -> Result<(), CliError> {
    if g.quiet {
        Ok(())
    } else {
        write(&ctx.out, text)
    }
}

/// `validate` and `diff`: their result is the exit code; whatever stopped them is 4.
/// `usage_is_io`: `diff` has no usage code (2 means widenings), so a usage error is 4 there.
fn own(r: Result<u8, CliError>, usage_is_io: bool) -> Result<(), CliError> {
    match r {
        Ok(exit::OK) => Ok(()),
        Ok(code) => Err(failed(code, "")),
        Err(e @ CliError::Usage(_)) if !usage_is_io => Err(e),
        Err(e) => Err(failed(exit::POLICY_IO, e.to_string())),
    }
}

async fn validate(
    dir: &Path,
    strict: bool,
    format: ReportFormat,
    g: &GlobalArgs,
    ctx: &Ctx,
) -> Result<u8, CliError> {
    let src = source(dir)?;
    let canonical = canonical_bundle(&src).ok();
    let (mut findings, ir_hash) = local_findings(&src, strict, g.server_flag())?;
    if g.server_flag()
        && let Some(b) = &canonical
    {
        let server = read_scope::server_check(b.tar.clone(), g, ctx).await?;
        findings.extend(server.iter().map(|d| Finding::remote(d, strict)));
    }
    let errors = findings.iter().filter(|f| f.error).count();
    let bundle_hash = canonical.as_ref().map(|b| format!("sha256:{}", b.hash));
    let text = match format {
        ReportFormat::Json => {
            let v = json!({
                "ok": errors == 0,
                "bundle_hash": bundle_hash,
                "ir_hash": ir_hash.filter(|_| errors == 0).map(|h| format!("sha256:{h}")),
                "diagnostics": findings.iter().map(Finding::json).collect::<Vec<_>>(),
            });
            format!("{v:#}\n")
        }
        ReportFormat::Human => {
            let files = canonical
                .map(|b| {
                    b.files
                        .into_iter()
                        .map(|f| (f.path.to_string(), f.content))
                        .collect()
                })
                .unwrap_or_default();
            let mut out: String = findings.iter().map(|f| f.human(&files)).collect();
            let verdict = if errors == 0 { "valid" } else { "not valid" };
            let _ = writeln!(
                out,
                "{}, {} — bundle {} ({verdict})",
                plural(errors, "error"),
                plural(findings.len() - errors, "warning"),
                bundle_hash.as_deref().unwrap_or("not readable"),
            );
            out
        }
    };
    if g.quiet {
        // -q prints only errors: the error diagnostics, on stderr.
        let files = report::files_of(&src);
        for f in findings.iter().filter(|f| f.error) {
            write(&ctx.err, &f.human(&files))?;
        }
    } else {
        write(&ctx.out, &text)?;
    }
    Ok(if errors == 0 { exit::OK } else { exit::ERROR })
}

fn tar_source(archive: Vec<u8>) -> BundleSource {
    BundleSource {
        format: BundleFormat::Tar.into(),
        archive,
    }
}

/// The local compiler's findings and, when it compiles, the IR hash. The server-only checks
/// are reported only with `--server`.
fn local_findings(
    src: &Src,
    strict: bool,
    server: bool,
) -> Result<(Vec<Finding>, Option<fort_core::policy_ir::IrHash>), CliError> {
    let (mut found, ir_hash) = match compile(src, &local_env()) {
        Ok(c) => (c.warnings, Some(c.ir.ir_hash)),
        Err(d) => {
            unreadable(&d)?;
            (d, None)
        }
    };
    found.retain(|d| d.origin == DiagOrigin::Local || server);
    Ok((
        found.iter().map(|d| Finding::local(d, strict)).collect(),
        ir_hash,
    ))
}

/// Compiles one side of a diff; `None` after printing why it is invalid (exit 3).
fn side(src: &Src, ctx: &Ctx) -> Result<Option<Compiled>, CliError> {
    match compile(src, &local_env()) {
        Ok(c) => Ok(Some(c)),
        Err(d) => {
            unreadable(&d)?;
            print_diagnostics(&ctx.err, &d, src)?;
            Ok(None)
        }
    }
}

/// A file or directory of the repository that could not be read is an I/O failure (exit 4 for
/// `validate` and `diff`, design/01 §2.12), not an invalid policy. The compiler reports it as
/// E0303, the code of a missing file too; only its message tells them apart.
pub(crate) fn unreadable(diags: &[fort_warden_policy::Diagnostic]) -> Result<(), CliError> {
    let read_failure = diags.iter().find(|d| {
        d.code == fort_warden_policy::DiagCode::E0303
            && (d.message.starts_with("cannot read") || d.message.contains("not a readable"))
    });
    match read_failure {
        Some(d) => {
            let file = d.file.as_ref().map(ToString::to_string).unwrap_or_default();
            Err(failed(
                exit::ERROR,
                format!("{} {file}", d.message).trim_end().to_owned(),
            ))
        }
        None => Ok(()),
    }
}

/// `diff` (decision 5): classified locally; for `--from active` the server's runtime effects
/// are shown too, unless `--offline`.
async fn diff(
    (from, to): (&str, PathBuf),
    offline: bool,
    format: ReportFormat,
    fail_on_widening: bool,
    g: &GlobalArgs,
    ctx: &Ctx,
) -> Result<u8, CliError> {
    const INVALID_SIDE: u8 = 3;
    if offline && from == "active" {
        return Err(CliError::Usage(
            "--offline compiles both sides here: give --from a directory or bundle".to_owned(),
        ));
    }
    let to_src = source(&to)?;
    let Some(to) = side(&to_src, ctx)? else {
        return Ok(INVALID_SIDE);
    };
    let local_from = if from == "active" {
        None
    } else {
        let Some(c) = side(&source(Path::new(from))?, ctx)? else {
            return Ok(INVALID_SIDE);
        };
        Some(LoadedSide {
            ir: c.ir,
            baseline: Baseline::Local,
        })
    };
    let (from_ir, server) = if offline {
        (
            local_from.ok_or(CliError::Internal("--offline without a local side"))?,
            None,
        )
    } else {
        let mut conn = connect(&settings(g, ctx)?, ctx).await?;
        let from_ir = match local_from {
            Some(side) => side,
            None => match active_ir(&mut conn, &to, ctx).await? {
                Some(side) => side,
                None => return Ok(INVALID_SIDE),
            },
        };
        match server_effects(&mut conn, &to).await? {
            Ok(effects) => (from_ir, Some(effects)),
            Err(diags) => {
                // The server's checks refused `to` (BUNDLE_INVALID): an invalid side.
                let files = report::files_of(&to_src);
                for d in &diags {
                    write(&ctx.err, &Finding::remote(d, false).human(&files))?;
                }
                return Ok(INVALID_SIDE);
            }
        }
    };
    let report = fort_warden_policy::diff(&from_ir.ir, &to.ir);
    let view = DiffView {
        report: &report,
        baseline: &from_ir.baseline,
        server: server.as_ref(),
    };
    say(g, ctx, &diff_view::text(&view, format)?)?;
    Ok(match (report.semantic_change, report.widenings > 0) {
        (false, _) => exit::OK,
        (true, true) if fail_on_widening => 2,
        (true, _) => 1,
    })
}

/// The active bundle, compiled here, with the hash `GetActiveBundle` reported; on `NOT_FOUND`,
/// the absent baseline of a first apply (`to` with no projects, compared as scratch only).
/// `None` when the active source does not compile here.
async fn active_ir(
    conn: &mut Conn,
    to: &Compiled,
    ctx: &Ctx,
) -> Result<Option<LoadedSide>, CliError> {
    let active = conn
        .unary(
            GetActiveBundleRequest {
                project: String::new(),
                include_source: true,
            },
            |ch, req| async move { policy_client(ch).get_active_bundle(req).await },
        )
        .await;
    match active {
        Ok(a) => {
            // No source is the server's failure, not an invalid side (exit 4, as `show`).
            let tar = a.source.map(|s| s.archive).ok_or_else(|| {
                failed(
                    exit::ERROR,
                    "the server sent no source for the active bundle",
                )
            })?;
            Ok(side(&Src::Tar(tar), ctx)?.map(|c| LoadedSide {
                ir: c.ir,
                baseline: Baseline::ActivePresent {
                    reported_bundle_hash: a.bundle_hash.clone(),
                },
            }))
        }
        Err(CliError::Rpc {
            code: Code::NotFound,
            ..
        }) => {
            let mut empty = to.ir.clone();
            empty.projects.clear();
            Ok(Some(LoadedSide {
                ir: empty,
                baseline: Baseline::ActiveAbsent,
            }))
        }
        Err(e) => Err(e),
    }
}

/// `DiffBundle(to)`: the server's runtime effects and warnings, or the diagnostics of its
/// server-only checks when it refuses `to` (`BUNDLE_INVALID`).
async fn server_effects(
    conn: &mut Conn,
    to: &Compiled,
) -> Result<Result<DiffBundleResponse, Vec<ProtoDiagnostic>>, CliError> {
    let msg = DiffBundleRequest {
        project: String::new(),
        bundle: Some(tar_source(to.tar.clone())),
    };
    conn.unary(msg, |ch, req| async move {
        match policy_client(ch).diff_bundle(req).await {
            Ok(r) => Ok(r.map(Ok)),
            Err(s) => match error_detail(&s) {
                Some(d) if d.code == i32::from(ErrorCode::BundleInvalid) => {
                    Ok(tonic::Response::new(Err(d.diagnostics)))
                }
                _ => Err(s),
            },
        }
    })
    .await
}

/// `hash`: `sha256:<hex>` of the canonical bundle.
fn hash(dir: &Path, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let src = source(dir)?;
    match fort_warden_policy::bundle_hash(&src) {
        Ok(h) => say(g, ctx, &format!("sha256:{h}\n")),
        Err(d) => {
            unreadable(&d)?;
            print_diagnostics(&ctx.err, &d, &src)?;
            Err(failed(exit::INVALID, ""))
        }
    }
}

/// A new file, mode 0600, never over an existing one.
fn open_new(path: &Path) -> Result<(std::fs::File, &Path), CliError> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map(|f| (f, path))
        .map_err(|_| failed(exit::ERROR, format!("cannot create `{}`", path.display())))
}

/// The active bundle, its source written to `file` when given.
async fn fetch_active(
    include_source: bool,
    file: Option<(std::fs::File, &Path)>,
    g: &GlobalArgs,
    ctx: &Ctx,
) -> Result<(crate::Settings, fort_proto::v1::GetActiveBundleResponse), CliError> {
    let s = settings(g, ctx)?;
    let mut conn = connect(&s, ctx).await?;
    let msg = GetActiveBundleRequest {
        include_source,
        project: String::new(),
    };
    let mut active = conn
        .unary(msg, |ch, req| async move {
            policy_client(ch).get_active_bundle(req).await
        })
        .await?;
    if let Some((mut f, path)) = file {
        let src = active.source.take().ok_or_else(|| {
            failed(
                exit::ERROR,
                "the server sent no source for the active bundle",
            )
        })?;
        std::io::Write::write_all(&mut f, &src.archive)
            .and_then(|()| f.sync_all())
            .map_err(|_| failed(exit::ERROR, format!("cannot write `{}`", path.display())))?;
    }
    Ok((s, active))
}

/// `show`: the active bundle; `--source` also writes its tar (0600, never over a file).
async fn show(out: Option<&Path>, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    // The file is created first, so an existing one fails before any download.
    let file = out.map(open_new).transpose()?;
    let fetched = fetch_active(out.is_some(), file, g, ctx).await;
    if let (Err(_), Some(path)) = (&fetched, out) {
        let _ = std::fs::remove_file(path);
    }
    let (s, active) = fetched?;
    printer(&s, ctx).message(&active, |a| {
        let who = a
            .applied_by
            .as_ref()
            .map(|p| p.display.clone())
            .unwrap_or_default();
        Table::new(&["FIELD", "VALUE"])
            .row(["bundle".to_owned(), a.bundle_hash.clone()])
            .row(["engine".to_owned(), a.engine_id.clone()])
            .row(["apply id".to_owned(), a.apply_id.clone()])
            .row(["applied by".to_owned(), who])
            .row(["projects".to_owned(), a.project_count.to_string()])
            .row(["agents".to_owned(), a.agent_count.to_string()])
            .row(["tool servers".to_owned(), a.tool_server_count.to_string()])
    })
}
