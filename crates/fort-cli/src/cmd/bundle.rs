//! `fort init` and `fort apply` (design/06 §2.11, §3.13), and what `fort policy` shares with
//! them: the local compile inputs, bundle sources, request ids (API-007) and the prompt.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use fort_config::ConfigDuration;
use fort_core::provider::ProviderProfiles as _;
use fort_openshell::profiles::Templates;
use fort_proto::v1::policy_service_client::PolicyServiceClient;
use fort_proto::v1::{
    ApplyBundleRequest, ApplyBundleResponse, BundleFormat, BundleSource, ChangeKind,
    GetActiveBundleRequest, RuntimeEffect, WatchAgentsRequest,
};
use fort_warden_cedar::CedarEngine;
use fort_warden_policy::{BundleSource as Src, CompileEnv, compile};
use tonic::transport::Channel;
use tonic::{Code, Status};

use crate::client::Conn;
use crate::cmd::agent::open_watch;
use crate::cmd::login::{printer, settings};
use crate::cmd::policy::{
    ApplyArgs, Example, InitArgs, print_diagnostics, print_server_diagnostics, read_scopes,
    unreadable,
};
use crate::output::Table;
use crate::trust::Mode;
use crate::{CliError, Ctx, GlobalArgs, exit};

mod example;
mod refusal;
mod settle;
mod step_up;

/// What plain `fort init` writes: a bundle with project `main` (design/08 §2.2; not `default`,
/// which is OpenShell's built-in workspace and refused, E0210).
const INIT: &[(&str, &str)] = &[
    ("fort.yaml", "kind: Bundle\nschema_version: 1\n"),
    ("projects/main/project.yaml", "kind: Project\nname: main\n"),
];

/// The largest bundle the API accepts (API-009).
const MAX_BUNDLE: u64 = 16 * 1024 * 1024;

/// The largest `PolicyService` answer: a bundle plus 1 MiB, as fort-api allows (tonic's
/// default of 4 MiB would refuse a valid bundle's source).
const MAX_POLICY_RESPONSE: usize = 17 * 1024 * 1024;

/// A `PolicyService` client that accepts any answer the server may send.
pub(crate) fn policy_client(ch: Channel) -> PolicyServiceClient<Channel> {
    PolicyServiceClient::new(ch).max_decoding_message_size(MAX_POLICY_RESPONSE)
}

/// Added to `--timeout` for `ApplyBundle`: the server's apply lock wait (design/06 §3.13).
const APPLY_EXTRA: Duration = Duration::from_mins(1);

/// `--wait-timeout`'s default.
const WAIT_TIMEOUT: Duration = Duration::from_mins(10);

/// The compiler's inputs on this machine: the Cedar engine and the shipped provider profiles;
/// the server-only checks need `--server` (design/01 §2.12).
pub(crate) fn local_env() -> CompileEnv {
    let profiles = Templates::new();
    CompileEnv {
        engine: Arc::new(CedarEngine),
        provider_hosts: profiles.shipped_hosts(),
        provider_env_names: profiles.shipped_env_names(),
        server: None,
        allow_reserved_projects: false,
    }
}

/// A command that could not do its work (exit 1 unless the caller maps it).
pub(crate) fn failed(code: u8, message: impl Into<String>) -> CliError {
    CliError::Exit {
        code,
        message: message.into(),
    }
}

/// A repository directory, or a bundle tar of at most 16 MiB.
pub(crate) fn source(path: &Path) -> Result<Src, CliError> {
    let cannot = || failed(exit::ERROR, format!("cannot read `{}`", path.display()));
    let meta = std::fs::metadata(path).map_err(|_| cannot())?;
    if meta.is_dir() {
        return Ok(Src::Dir(path.to_path_buf()));
    }
    // A FIFO or a device has no length and may never end: only a regular file is read.
    if !meta.is_file() {
        let what = format!(
            "`{}` is neither a directory nor a bundle file",
            path.display()
        );
        return Err(failed(exit::ERROR, what));
    }
    let mut tar = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_BUNDLE + 1).read_to_end(&mut tar))
        .map_err(|_| cannot())?;
    if tar.len() > usize::try_from(MAX_BUNDLE).unwrap_or(usize::MAX) {
        return Err(failed(exit::INVALID, "the bundle is larger than 16 MiB"));
    }
    Ok(Src::Tar(tar))
}

/// A signed-in connection as `s` says.
pub(crate) async fn connect(s: &crate::Settings, ctx: &Ctx) -> Result<Conn, CliError> {
    let (conn, _) = Conn::open(ctx, s, &Mode::Verify).await?;
    conn.with_cached(ctx, s).await
}

/// The directory argument, `.` by default.
pub(crate) fn dir_or_here(dir: Option<&PathBuf>) -> PathBuf {
    dir.cloned().unwrap_or_else(|| PathBuf::from("."))
}

/// A fresh UUIDv4 for one mutation (API-007).
pub(crate) fn request_id() -> Result<String, CliError> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).map_err(|_| CliError::Internal("no randomness for a request id"))?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let mut id = String::with_capacity(36);
    for (i, x) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            id.push('-');
        }
        let _ = write!(id, "{x:02x}");
    }
    Ok(id)
}

/// Runs `read` on stdin on its own thread, as `fort login` does, so Ctrl-C (`run_args`'s
/// `select!`) still ends the command while stdin is silent; the thread ends with the process.
pub(crate) async fn from_stdin<T: Send + 'static>(
    ctx: &Ctx,
    read: impl FnOnce(&mut dyn std::io::BufRead) -> T + Send + 'static,
) -> Result<T, CliError> {
    let mut stdin = std::mem::replace(
        &mut *ctx
            .stdin
            .lock()
            .map_err(|_| CliError::Internal("stdin lock poisoned"))?,
        Box::new(std::io::empty()),
    );
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read(&mut *stdin));
    });
    rx.await
        .map_err(|_| CliError::Internal("stdin reader ended"))
}

/// Whether a person can answer a prompt: it goes to stderr and the answer comes on stdin,
/// so both must be terminals (`fort agent stop --all | cat` still asks).
pub(crate) fn interactive() -> bool {
    use std::io::IsTerminal as _;
    std::io::stdin().is_terminal() && std::io::stderr().is_terminal()
}

/// Asks `question` on a terminal; without one the answer is yes (decision 1).
pub(crate) async fn confirm(ctx: &Ctx, question: &str) -> Result<bool, CliError> {
    if !interactive() {
        return Ok(true);
    }
    if let Ok(mut e) = ctx.err.lock() {
        let _ = write!(e, "{question} [y/N] ");
        let _ = e.flush();
    }
    let line = from_stdin(ctx, |input| {
        let mut line = String::new();
        input.read_line(&mut line).map(|_| line)
    })
    .await?
    .map_err(|_| CliError::Internal("cannot read stdin"))?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

/// `fort init`: a policy repository with project `main`, or the SRE example
/// (`examples/sre/policy`, embedded at build time).
pub fn init(a: &InitArgs) -> Result<(), CliError> {
    let dir = dir_or_here(a.dir.as_ref());
    let files = match a.example {
        None => INIT,
        Some(Example::Sre) => example::SRE,
    };
    // Only a missing directory counts as empty; one we cannot read is an error, never empty.
    let occupied = match std::fs::read_dir(&dir) {
        Ok(mut d) => d.next().is_some(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => {
            let message = format!("cannot read `{}`", dir.display());
            return Err(failed(exit::ERROR, message));
        }
    };
    if occupied && !a.force {
        let message = format!("`{}` is not empty; --force writes into it", dir.display());
        return Err(failed(exit::ERROR, message));
    }
    for (rel, text) in files {
        let path = dir.join(rel);
        let written = path
            .parent()
            .map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|()| std::fs::write(&path, text));
        written.map_err(|_| failed(exit::ERROR, format!("cannot write `{}`", path.display())))?;
    }
    Ok(())
}

/// The active bundle's hash, `""` when nothing is applied yet. It is read at the first scope
/// [`read_scopes`] names (SPA-621): any project the caller reads gives the same hash.
async fn active_hash(conn: &mut Conn) -> Result<String, CliError> {
    let project = read_scopes(conn)
        .await
        .into_iter()
        .next()
        .unwrap_or_default();
    let got = conn
        .unary(
            GetActiveBundleRequest {
                include_source: false,
                project,
            },
            |ch, req| async move { policy_client(ch).get_active_bundle(req).await },
        )
        .await;
    match got {
        Ok(a) => Ok(a.bundle_hash),
        Err(CliError::Rpc {
            code: Code::NotFound,
            ..
        }) => Ok(String::new()),
        Err(e) => Err(e),
    }
}

fn bare(hash: &str) -> &str {
    hash.strip_prefix("sha256:").unwrap_or(hash)
}

/// `--wait-timeout`, 10 minutes by default.
fn wait_timeout(a: &ApplyArgs) -> Result<Duration, CliError> {
    match a.wait_timeout.as_deref() {
        None => Ok(WAIT_TIMEOUT),
        Some(t) => t
            .parse::<ConfigDuration>()
            .map(ConfigDuration::get)
            .map_err(|_| CliError::Usage(format!("invalid --wait-timeout `{t}`"))),
    }
}

/// The bundle of `dir`, compiled here first (what the server re-compiles and compares).
fn packed(dir: &Path, g: &GlobalArgs, ctx: &Ctx) -> Result<(BundleSource, Src), CliError> {
    let src = source(dir)?;
    let compiled = match compile(&src, &local_env()) {
        Ok(c) => c,
        Err(diags) => {
            // A file that could not be read is I/O (exit 1), not an invalid bundle.
            unreadable(&diags)?;
            print_diagnostics(&ctx.err, &diags, &src)?;
            return Err(failed(exit::INVALID, ""));
        }
    };
    if !g.quiet {
        print_diagnostics(&ctx.err, &compiled.warnings, &src)?;
    }
    let bundle = BundleSource {
        format: BundleFormat::Tar.into(),
        archive: compiled.tar,
    };
    Ok((bundle, src))
}

/// `fort apply`. The bundle is compiled here first; every request names the active bundle
/// it applies over (design/06 §3.13 step 6).
pub async fn apply(a: &ApplyArgs, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let timeout = wait_timeout(a)?;
    let dir = dir_or_here(a.dir.as_ref());
    let (bundle, src) = packed(&dir, g, ctx)?;
    let s = settings(g, ctx)?;
    let p = printer(&s, ctx);
    let shown = refusal::Shown {
        ctx,
        src: &src,
        json: !p.is_table(),
        quiet: g.quiet,
    };
    let mut conn = connect(&s, ctx).await?;
    let active = active_hash(&mut conn).await?;
    if let Some(want) = &a.expected_hash
        && bare(want) != bare(&active)
    {
        let now = if active.is_empty() { "none" } else { &active };
        return Err(failed(
            exit::INVALID,
            format!("the active bundle is {now}, not {want}"),
        ));
    }
    // The server may hold the apply lock 30 s before it compiles (design/06 §3.13 step 9).
    conn.set_timeout(s.timeout + APPLY_EXTRA);
    let ask = step_up::Ask {
        bundle: &bundle,
        active: &active,
        dir: &dir,
        dry_run: a.dry_run,
        approver: a.approver.as_deref().unwrap_or_default(),
        shown: &shown,
    };
    if a.pre_approve {
        return step_up::pre_approve(&mut conn, &s, ctx, &p, &ask).await;
    }
    if interactive() && !a.yes && !a.dry_run {
        preview(&mut conn, (&bundle, &active), (&s, &shown), ctx).await?;
    }
    let watch = if a.wait && !a.dry_run {
        Some(open_watch(&mut conn, WatchAgentsRequest::default()).await?)
    } else {
        None
    };
    let kind = match (a.dry_run, a.allow_removals) {
        (true, _) => Kind::DryRun,
        (false, allow) => Kind::Apply {
            allow_removals: allow,
        },
    };
    let done = send_with_step_up(&mut conn, &s, ctx, &ask, kind).await?;
    if !g.quiet {
        report(&p, &done, ctx)?;
    }
    match watch {
        Some((stream, before)) => {
            settle::wait_settled(&mut conn, stream, &before, &done, timeout).await
        }
        None => Ok(()),
    }
}

/// The interactive preview: a dry run, shown even with -q (nobody confirms what they cannot
/// see), then the question. On stderr, so stdout carries one result (one JSON document with
/// -o json).
async fn preview(
    conn: &mut Conn,
    (bundle, active): (&BundleSource, &str),
    (s, refusal): (&crate::Settings, &refusal::Shown<'_>),
    ctx: &Ctx,
) -> Result<(), CliError> {
    let shown = send(conn, bundle, active, Kind::DryRun, refusal).await?;
    let out = crate::output::Printer::new(s.format, false, s.color, ctx.err.clone());
    report(&out, &shown, ctx)?;
    if confirm(ctx, "apply this bundle?").await? {
        Ok(())
    } else {
        Err(failed(exit::ERROR, "cancelled"))
    }
}

/// An apply's result: its table (or JSON/YAML), and in table form the server's warnings on
/// stderr (JSON and YAML carry them).
fn report(p: &crate::output::Printer, r: &ApplyBundleResponse, ctx: &Ctx) -> Result<(), CliError> {
    p.message(r, apply_table)?;
    if p.is_table() {
        print_server_diagnostics(&ctx.err, &r.diagnostics)?;
    }
    Ok(())
}

/// What one `ApplyBundle` request asks for.
#[derive(Clone, Copy)]
enum Kind {
    /// Check and diff only; never refused for a removal.
    DryRun,
    /// Apply; `allow_removals` is `--allow-removals` (a preview never sets it).
    Apply { allow_removals: bool },
}

async fn send(
    conn: &mut Conn,
    bundle: &BundleSource,
    active: &str,
    kind: Kind,
    shown: &refusal::Shown<'_>,
) -> Result<ApplyBundleResponse, CliError> {
    let id = request_id()?;
    send_status(conn, (bundle, active), kind, (&id, ""))
        .await?
        .map_err(|s| shown.error(&s))
}

/// The apply, with the step-up flow when the server wants one: one idempotency key for every
/// attempt, so the retry after a step-up is the same request (API-007).
async fn send_with_step_up(
    conn: &mut Conn,
    s: &crate::Settings,
    ctx: &Ctx,
    ask: &step_up::Ask<'_>,
    kind: Kind,
) -> Result<ApplyBundleResponse, CliError> {
    let target = (ask.bundle, ask.active);
    let rid = request_id()?;
    match send_status(conn, target, kind, (&rid, "")).await? {
        Ok(done) => Ok(done),
        Err(refused) => {
            let resend = async |conn: &mut Conn, proof: &str| {
                conn.set_timeout(s.timeout + APPLY_EXTRA);
                send_status(conn, target, kind, (&rid, proof))
                    .await?
                    .map_err(|st| ask.shown.error(&st))
            };
            step_up::after_refusal(conn, s, ctx, ask, refused, resend).await
        }
    }
}

/// One `ApplyBundle`; the server's refusal comes back as its `Status`, so a step-up refusal can
/// be told from any other (`step_up::after_refusal`). `ids` is the idempotency key and the
/// step-up challenge's id (`""` for none).
async fn send_status(
    conn: &mut Conn,
    (bundle, active): (&BundleSource, &str),
    kind: Kind,
    (request_id, proof): (&str, &str),
) -> Result<Result<ApplyBundleResponse, Status>, CliError> {
    let (dry_run, allow_removals) = match kind {
        Kind::DryRun => (true, false),
        Kind::Apply { allow_removals } => (false, allow_removals),
    };
    let msg = ApplyBundleRequest {
        bundle: Some(bundle.clone()),
        expected_active_bundle_hash: active.to_owned(),
        dry_run,
        request_id: request_id.to_owned(),
        allow_removals,
        step_up_challenge_id: proof.to_owned(),
    };
    conn.unary_status(msg, |ch, req| async move {
        policy_client(ch).apply_bundle(req).await
    })
    .await
}

fn apply_table(r: &ApplyBundleResponse) -> Table {
    let status = match (r.noop, r.apply_id.is_empty()) {
        (true, _) => "unchanged",
        (false, true) => "would apply",
        (false, false) => "applied",
    };
    let mut t = Table::new(&["OBJECT", "CHANGE", "EFFECT"]).row([
        format!("bundle {}", r.bundle_hash),
        status.to_owned(),
        String::new(),
    ]);
    let diff = r.diff.clone().unwrap_or_default();
    for (kind, changes) in [
        ("project", &diff.projects),
        ("agent", &diff.agents),
        ("tool server", &diff.tool_servers),
    ] {
        for c in changes {
            let what = ChangeKind::try_from(c.kind).map_or("?", |k| k.as_str_name());
            let effect = RuntimeEffect::try_from(c.effect).map_or("?", |e| e.as_str_name());
            let name = if c.name.is_empty() {
                c.project.clone()
            } else {
                format!("{}/{}", c.project, c.name)
            };
            t = t.row([format!("{kind} {name}"), short(what), short(effect)]);
        }
    }
    t
}

/// `CHANGE_KIND_ADDED` → `added`.
pub(crate) fn short(name: &str) -> String {
    let tail = [
        "CHANGE_KIND_",
        "RUNTIME_EFFECT_",
        "AGENT_STATE_",
        "TOOL_SERVER_STATE_",
    ]
    .iter()
    .find_map(|p| name.strip_prefix(p))
    .unwrap_or(name);
    tail.to_ascii_lowercase().replace('_', " ")
}
