//! `query_ledger` and `verify_ledger` (design/09 §2.5). Export mode reads only regular files
//! under `export_roots`, checked again on the opened handle by identity (OPM-008); the export
//! is verified from memory, so the verifier itself reads nothing from disk.
//!
//! Scope (owner decision (a) on gate 2 round 3): OPM-008 confines what a tool's input can
//! reach. A second program running as the operator, swapping path components between these
//! checks, already has the operator's file access and is out of scope (design/09 §4).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use fort_ledger::keys::parse_public_key;
use fort_ledger::verify::{Severity, VerifyError, verify_tar_bytes};
use fort_proto::v1::{ListStreamsRequest, Order, QueryLedgerRequest, VerifyRangeRequest};
use rmcp::handler::server::router::tool::ToolRoute;
use serde::Deserialize;
use serde_json::{Value, json};

use super::agents::agent_id_of;
use super::approvals::approval_id;
use super::{Cx, Page, Reply, fit_list, fit_page, page, schema, set, token, views};
use crate::confirm;
use crate::errors::ToolError;
use crate::limits::{FINDINGS_MAX, VERIFY_STREAMS_MAX, resolve_under_roots};
use crate::server::OperatorMcp;

pub(super) fn routes() -> Vec<ToolRoute<OperatorMcp>> {
    vec![
        route!(schema::query_ledger(), query_ledger),
        route!(schema::verify_ledger(), verify_ledger),
    ]
}

/// The largest export or baseline file read.
const FILE_MAX: u64 = 256 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct QueryIn {
    stream_id: Option<String>,
    agent: Option<String>,
    kinds: Option<Vec<String>>,
    since: Option<String>,
    until: Option<String>,
    reason_code: Option<String>,
    approval_id: Option<String>,
    order: Option<String>,
    limit: Option<u32>,
    page_token: Option<String>,
    include_raw: Option<bool>,
}

fn crockford(s: &str) -> bool {
    s.len() == 26
        && s.bytes().all(|b| {
            b.is_ascii_digit()
                || (b.is_ascii_uppercase() && !matches!(b, b'I' | b'L' | b'O' | b'U'))
        })
}

/// `^(system|gateway|agent:<ULID>|tools:<ULID>)$`.
fn stream_shape(s: &str) -> bool {
    matches!(s, "system" | "gateway")
        || s.strip_prefix("agent:")
            .or_else(|| s.strip_prefix("tools:"))
            .is_some_and(crockford)
}

fn kind_shape(k: &str) -> bool {
    (2..=40).contains(&k.len()) && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

async fn query_ledger(cx: Cx<'_>, p: QueryIn) -> Reply {
    let bad = ToolError::invalid_argument;
    let stream_ids: Vec<String> = p.stream_id.into_iter().collect();
    let kinds = p.kinds.unwrap_or_default();
    if !stream_ids.iter().all(|s| stream_shape(s))
        || kinds.len() > 10
        || !kinds.iter().all(|k| kind_shape(k))
        || p.reason_code.as_ref().is_some_and(|c| c.len() > 128)
    {
        return Err(bad());
    }
    let order = match p.order.as_deref() {
        None | Some("desc") => Order::Desc,
        Some("asc") => Order::Asc,
        Some(_) => return Err(bad()),
    };
    let from_ts = p.since.as_deref().map(views::parse_time).transpose()?;
    let to_ts = p.until.as_deref().map(views::parse_time).transpose()?;
    let approval = p.approval_id.as_deref().map(approval_id).transpose()?;
    let agent_id = match p.agent {
        Some(r) => agent_id_of(&cx, &r).await?,
        None => String::new(),
    };
    let size = page(p.limit, 20, 100)?;
    let raw = p.include_raw.unwrap_or(false);
    let base = QueryLedgerRequest {
        stream_ids,
        kinds,
        from_ts,
        to_ts,
        agent_id,
        approval_id: approval.unwrap_or_default(),
        reason_code: p.reason_code.unwrap_or_default(),
        order: order.into(),
        include_body: false,
        ..QueryLedgerRequest::default()
    };
    let (daemon, lim) = (cx.mcp.daemon.clone(), cx.mcp.settings.limits);
    let fetch = |page_token: String, n: u32| {
        let req = QueryLedgerRequest {
            page_size: n,
            page_token,
            ..base.clone()
        };
        let daemon = daemon.clone();
        async move {
            let resp = daemon.query_ledger(req).await?;
            let rows = resp
                .entries
                .iter()
                .map(|e| views::entry_summary(e, &lim, raw))
                .collect::<Result<_, _>>()?;
            Ok(Page {
                rows,
                next: resp.next_page_token,
            })
        }
    };
    fit_page(&cx, "entries", token(p.page_token)?, size, fetch).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyIn {
    mode: String,
    stream_id: Option<String>,
    from_seq: Option<u64>,
    to_seq: Option<u64>,
    export_path: Option<String>,
    trusted_key: Option<String>,
    baseline_path: Option<String>,
}

async fn verify_ledger(cx: Cx<'_>, p: VerifyIn) -> Reply {
    let mut out = match p.mode.as_str() {
        "server" => server(&cx, p).await?,
        "export" => export(&cx, p).await?,
        _ => return Err(ToolError::invalid_argument()),
    };
    fit_list(&mut out, "findings", cx.mcp.settings.limits.result);
    Ok(out)
}

fn finding(code: &str, severity: &str, stream: &str, seq: u64, detail: &str) -> Value {
    let severity = ["error", "warn", "info"]
        .into_iter()
        .find(|s| *s == severity)
        .unwrap_or("error");
    let mut f = json!({"code": code, "severity": severity, "detail": detail});
    if !stream.is_empty() {
        set(&mut f, "stream_id", stream.into());
    }
    if seq > 0 {
        set(&mut f, "seq", seq.into());
    }
    f
}

fn report(mode: &str, valid: bool, entries: u64, cps: u64, mut findings: Vec<Value>) -> Value {
    let cut = findings.len() > FINDINGS_MAX;
    findings.truncate(FINDINGS_MAX);
    json!({
        "valid": valid,
        "mode": mode,
        "entries_checked": entries,
        "checkpoints_checked": cps,
        "findings": findings,
        "findings_truncated": cut,
    })
}

async fn server(cx: &Cx<'_>, p: VerifyIn) -> Reply {
    let export_args = p.export_path.is_some() || p.trusted_key.is_some();
    if export_args || p.baseline_path.is_some() || p.from_seq == Some(0) || p.to_seq == Some(0) {
        return Err(ToolError::invalid_argument());
    }
    let daemon = &cx.mcp.daemon;
    let mut findings = Vec::new();
    let streams = if let Some(s) = p.stream_id {
        vec![s]
    } else {
        if p.from_seq.is_some() || p.to_seq.is_some() {
            return Err(ToolError::invalid_argument());
        }
        let req = ListStreamsRequest {
            page_size: u32::try_from(VERIFY_STREAMS_MAX).unwrap_or(50),
            ..ListStreamsRequest::default()
        };
        let resp = daemon.list_streams(req).await?;
        if !resp.next_page_token.is_empty() {
            let more = "more streams exist than one call checks; pass stream_id for the rest";
            findings.push(finding("streams_not_checked", "warn", "", 0, more));
        }
        resp.streams.into_iter().map(|s| s.stream_id).collect()
    };
    let (mut valid, mut entries, mut cps) = (!streams.is_empty(), 0u64, 0u64);
    for stream_id in streams {
        let req = VerifyRangeRequest {
            stream_id,
            from_seq: p.from_seq.unwrap_or(0),
            to_seq: p.to_seq.unwrap_or(0),
        };
        let r = daemon.verify_range(req).await?;
        valid &= r.valid;
        entries = entries.saturating_add(r.entries_checked);
        cps = cps.saturating_add(r.checkpoints_checked);
        // The daemon runs the export verifier (design/04 §3.12), whose details can quote entry
        // content, so they are replaced by fixed text as in export mode (OPM-004).
        findings.extend(r.findings.iter().map(|f| {
            let code = if code_shape(&f.code) {
                f.code.as_str()
            } else {
                "unknown"
            };
            finding(code, &f.severity, &f.stream_id, f.seq, SERVER_DETAIL)
        }));
    }
    Ok(report("server", valid, entries, cps, findings))
}

async fn export(cx: &Cx<'_>, args: VerifyIn) -> Reply {
    if args.stream_id.is_some() || args.from_seq.is_some() || args.to_seq.is_some() {
        return Err(ToolError {
            hint: Some(
                "export mode checks the whole export; stream_id and seq are server mode only",
            ),
            ..ToolError::invalid_argument()
        });
    }
    let tar_path = args.export_path.ok_or_else(ToolError::invalid_argument)?;
    let keys = match args.trusted_key.as_deref() {
        Some(k) if k.len() == 64 => {
            vec![parse_public_key(k).map_err(|_| ToolError::invalid_argument())?]
        }
        Some(_) => return Err(ToolError::invalid_argument()),
        None => Vec::new(),
    };
    let anchored = !keys.is_empty();
    let settings = &cx.mcp.settings;
    let (roots, base) = (settings.export_roots.clone(), settings.cwd.clone());
    let baseline = args.baseline_path;
    let job = move || -> Reply {
        let tar = read_all(open_confined(&tar_path, &roots, &base)?)?;
        let copy = match baseline {
            Some(b) => Some(PrivateCopy::of(&read_all(open_confined(
                &b, &roots, &base,
            )?)?)?),
            None => None,
        };
        let verdict = verify_tar_bytes(&tar, &keys, copy.as_ref().map(PrivateCopy::path));
        let mut out = match verdict {
            Ok(r) => {
                let findings = r.findings().iter().map(export_finding).collect();
                let (e, c) = (r.entries_checked(), r.checkpoints_checked());
                report("export", r.is_valid(), e, c, findings)
            }
            Err(VerifyError::Read { .. }) => {
                let why = "the export or baseline is not a readable format-1 ledger export";
                report(
                    "export",
                    false,
                    0,
                    0,
                    vec![finding("export_unreadable", "error", "", 0, why)],
                )
            }
            Err(VerifyError::NotImplemented) => return Err(ToolError::internal("verifier")),
        };
        set(&mut out, "anchored", anchored.into());
        Ok(out)
    };
    tokio::task::spawn_blocking(job)
        .await
        .map_err(|_| ToolError::internal("verifier"))?
}

/// `^[a-z][a-z0-9_]{0,63}$`: a verifier finding code.
fn code_shape(c: &str) -> bool {
    c.len() <= 64
        && c.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && c.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// What a server finding says instead of the daemon's detail, which can quote entries.
const SERVER_DETAIL: &str = "run `fort ledger verify` for the details";

/// What an export finding says instead of the verifier's detail, which can quote the export.
const EXPORT_DETAIL: &str = "run `fort ledger verify` on the export for the details";

/// A finding of a local export. Its code comes from the verifier's fixed list and its stream id
/// is parsed; the verifier's `detail` text can quote the export's own fields (an agent could
/// have written them), so it is replaced by fixed text (OPM-004).
pub(super) fn export_finding(f: &fort_ledger::verify::Finding) -> Value {
    let sev = match f.severity() {
        Severity::Error => "error",
        Severity::Warn => "warn",
        Severity::Info => "info",
    };
    let stream = f
        .stream
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    finding(&f.code, sev, &stream, f.seq.unwrap_or(0), EXPORT_DETAIL)
}

fn not_a_file() -> ToolError {
    ToolError {
        hint: Some("pass the export tar (a regular file)"),
        ..ToolError::invalid_argument()
    }
}

/// Opens `input` (relative to `base`) only if it is a regular file under `roots`, and checks
/// the opened handle again by identity, so a swap between the check and the open is refused.
pub(super) fn open_confined(
    input: &str,
    roots: &[PathBuf],
    base: &Path,
) -> Result<File, ToolError> {
    let canonical = resolve_under_roots(input, roots, base)?;
    let pre = fs::metadata(&canonical).map_err(|_| ToolError::path_not_allowed())?;
    if !pre.is_file() {
        return Err(not_a_file());
    }
    let f = File::open(&canonical).map_err(|_| ToolError::path_not_allowed())?;
    confirm_opened(f, input, roots, base)
}

/// `f` is still, by `(dev, ino)`, the regular file `input` resolves to under a root.
pub(super) fn confirm_opened(
    f: File,
    input: &str,
    roots: &[PathBuf],
    base: &Path,
) -> Result<File, ToolError> {
    let h = f.metadata().map_err(|_| ToolError::path_not_allowed())?;
    if !h.is_file() {
        return Err(not_a_file());
    }
    if h.len() > FILE_MAX {
        return Err(ToolError::invalid_argument());
    }
    let canonical = resolve_under_roots(input, roots, base)?;
    let now = fs::symlink_metadata(&canonical).map_err(|_| ToolError::path_not_allowed())?;
    if !now.is_file() || (now.dev(), now.ino()) != (h.dev(), h.ino()) {
        return Err(ToolError::path_not_allowed());
    }
    Ok(f)
}

fn read_all(f: File) -> Result<Vec<u8>, ToolError> {
    let mut buf = Vec::new();
    f.take(FILE_MAX + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ToolError::path_not_allowed())?;
    if u64::try_from(buf.len()).map_or(true, |n| n > FILE_MAX) {
        return Err(ToolError::invalid_argument());
    }
    Ok(buf)
}

/// A 0600 file in a fresh 0700 directory, removed with it on drop: the only baseline the
/// verifier opens.
struct PrivateCopy {
    dir: PathBuf,
    file: PathBuf,
}

impl PrivateCopy {
    fn of(bytes: &[u8]) -> Result<Self, ToolError> {
        let failed = |_| ToolError::internal("temporary copy");
        let dir = std::env::temp_dir().join(format!("fort-mcp-{}", confirm::random()?));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .map_err(failed)?;
        let copy = Self {
            file: dir.join("baseline"),
            dir,
        };
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&copy.file)
            .map_err(failed)?;
        f.write_all(bytes).map_err(failed)?;
        Ok(copy)
    }

    fn path(&self) -> &Path {
        &self.file
    }
}

impl Drop for PrivateCopy {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
