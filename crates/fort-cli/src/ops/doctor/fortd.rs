//! Checks through fortd's API: D06, D15, D20.

use fort_config::keys::{GATEWAY_JWT_KID, GATEWAY_JWT_PUBLIC, GATEWAY_JWT_SIGNING};
use fort_core::ledger::ts;
use fort_proto::v1::{
    GetAuthConfigResponse, GetRuntimeInfoResponse, HealthResponse, QueryLedgerRequest,
    QueryLedgerResponse, StreamSummary, TokenInfo, ToolServer, VerifyReport,
};
use tonic::{Code, async_trait};

use super::ids::{D06, D15, D20};
use super::{Check, Level, Run};
use crate::CliError;
use crate::ops::keys::read_existing;
use crate::ops::pki::jwt_public_of;
use crate::ops::sys::{Cmd, bin};

mod conn;
pub(crate) use conn::open as open_conn;
pub use conn::use_socket;
mod jwks;

/// The fortd calls doctor makes, all read-only; production uses the CLI's connection, tests a
/// fake. Lists return every page.
#[async_trait]
pub trait DoctorApi: Send + Sync {
    /// `SystemService.Health` (D02's fortd version).
    async fn health(&self) -> Result<HealthResponse, CliError>;
    /// `SystemService.GetRuntimeInfo` (D02's gateway version, D06's extensions).
    async fn runtime_info(&self) -> Result<GetRuntimeInfoResponse, CliError>;
    /// `SystemService.GetAuthConfig` (D17's OIDC issuers).
    async fn auth_config(&self) -> Result<GetAuthConfigResponse, CliError>;
    /// `ToolService.ListToolServers` (D12's fallback).
    async fn tool_servers(&self) -> Result<Vec<ToolServer>, CliError>;
    /// `IdentityService.ListTokens` (D17's bootstrap token age).
    async fn tokens(&self) -> Result<Vec<TokenInfo>, CliError>;
    /// `LedgerService.ListStreams` (D15).
    async fn streams(&self) -> Result<Vec<StreamSummary>, CliError>;
    /// `LedgerService.VerifyRange` (D15, owner decision Q6).
    async fn verify_range(
        &self,
        stream_id: &str,
        from_seq: u64,
        to_seq: u64,
    ) -> Result<VerifyReport, CliError>;
    /// `LedgerService.QueryLedger`, one page (D15's recent `loss`).
    async fn query_ledger(&self, req: QueryLedgerRequest) -> Result<QueryLedgerResponse, CliError>;
}

/// Connects the way the CLI does: the admin socket as root, the configured context's token
/// otherwise. The error says why there is no connection and how to get one.
pub async fn connect(
    g: &crate::GlobalArgs,
    ctx: &crate::Ctx,
    root: bool,
) -> Result<Box<dyn DoctorApi>, String> {
    let api = conn::connect(g, ctx, root).await?;
    Ok(Box::new(api))
}

/// The gateway journal line when the extension bearer has expired (design/11 §3.6 D20). Kept
/// here until a second user needs it in `fort-openshell::render::gateway_messages`.
pub const TOKEN_EXPIRED: &str = "extension bearer token has expired";
/// The gateway journal line when the extension bearer cannot be read.
pub const TOKEN_UNAVAILABLE: &str = "extension bearer token is unavailable";

/// `curl` for the gateway's `/readyz`, printing only the HTTP status (as `fort up` S20 does).
pub const READYZ_ARGS: [&str; 8] = [
    "--silent",
    "--output",
    "/dev/null",
    "--max-time",
    "5",
    "--write-out",
    "%{http_code}",
    "http://127.0.0.1:17671/readyz",
];

/// `curl` for fortd's metrics (design/06 §3.16).
pub const METRICS_ARGS: [&str; 5] = [
    "--silent",
    "--fail",
    "--max-time",
    "5",
    "http://127.0.0.1:7449/metrics",
];

/// The last hour's gateway journal lines carrying either extension-token message. journalctl
/// filters before `--lines` keeps the newest 2,000 (well under `STDOUT_LIMIT`), so no match
/// in the hour is cut off by ordinary output.
pub const JOURNAL_ARGS: [&str; 12] = [
    "-u",
    "openshell-gateway.service",
    "--since",
    "-1h",
    "--no-pager",
    "--output",
    "cat",
    "--grep",
    JOURNAL_GREP,
    "--lines",
    "2000",
    "--quiet",
];

/// [`TOKEN_EXPIRED`] or [`TOKEN_UNAVAILABLE`] as a journalctl pattern (neither has a regex
/// metacharacter).
pub const JOURNAL_GREP: &str =
    "extension bearer token has expired|extension bearer token is unavailable";

/// The extensions the gateway must have negotiated (design/11 §3.6 D06).
const EXTENSIONS: [&str; 3] = ["fort-mcp", "fort", "fort-audit"];

/// How old the oldest entry not yet under a checkpoint may be (D15).
const CHECKPOINT_MAX_AGE_MS: i64 = 120_000;

/// The `system` entries D15 asks fortd to verify (owner decision Q6).
const VERIFY_LAST: u64 = 1000;

/// D06: `/readyz` answers 200 and fortd sees the gateway with its three extensions. There is
/// no `GetGatewayInfo` RPC; `GetRuntimeInfo` carries the connection and the extensions.
pub fn d06(r: &Run<'_>) -> Result<Check, String> {
    let out = r
        .ctx
        .sys
        .run(&Cmd::read(bin::CURL, &READYZ_ARGS))
        .map_err(|e| format!("cannot ask the gateway's /readyz: {e}"))?;
    let code = out.stdout.trim();
    if !out.ok() || code != "200" {
        let code = if code.bytes().all(|b| b.is_ascii_digit()) && !code.is_empty() {
            code
        } else {
            "no status"
        };
        return Ok(D06.fail(
            format!("gateway /readyz answered {code}"),
            "run: journalctl -u openshell-gateway.service, then fort up",
        ));
    }
    let info = r
        .block_on(r.api()?.runtime_info())
        .map_err(|e| format!("fortd's GetRuntimeInfo failed: {e}"))?;
    if !info.connected {
        return Ok(D06.fail(
            "fortd is not connected to the gateway",
            "run: journalctl -u fortd.service",
        ));
    }
    // RTM-007: an ungoverned runtime enforces nothing; an active global policy (critical
    // drift, design/06 §3.9) stops every agent. Neither is a stop record D16 could show.
    if !info.governed {
        return Ok(D06.fail(
            "the runtime is not governed by Warden (RTM-007)",
            "run: fort status, then journalctl -u fortd.service",
        ));
    }
    if info.global_policy_active {
        return Ok(D06.fail(
            "a global policy is active (critical drift): every agent is stopped",
            "run: fort status, then fort policy show",
        ));
    }
    let mut missing: Vec<&str> = EXTENSIONS
        .iter()
        .copied()
        .filter(|n| !info.extensions.iter().any(|e| e.configured_name == *n))
        .collect();
    for m in &info.missing_extensions {
        if !missing.contains(&m.as_str()) && EXTENSIONS.contains(&m.as_str()) {
            missing.push(m);
        }
    }
    if !missing.is_empty() || !info.missing_extensions.is_empty() {
        let n = missing.len().max(info.missing_extensions.len());
        return Ok(D06.fail(
            format!("{n} extension(s) not negotiated: {}", missing.join(", ")),
            "run: fort up (it renders gateway.toml's extensions), then restart the gateway",
        ));
    }
    Ok(D06.ok("readyz 200; extensions fort-mcp, fort, fort-audit negotiated"))
}

/// The codes of `report`'s findings whose severity matches, comma-separated and cleaned.
fn finding_codes(report: &VerifyReport, severity: impl Fn(&str) -> bool) -> String {
    let codes: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| severity(&f.severity))
        .map(|f| f.code.as_str())
        .collect();
    crate::output::clean(&codes.join(", ")).into_owned()
}

/// D15 (owner decision Q6): fortd verifies the last 1,000 `system` entries (`VerifyRange`,
/// read-only); entries older than 120 s without a checkpoint and `loss` in the last 24 h warn.
pub fn d15(r: &Run<'_>) -> Result<Check, String> {
    const ALSO: &str = "independent check: fort ledger export, then fort ledger verify";
    // SEC-007: a suspected rollback fails first, whatever the chain verifies to.
    if let Some(fail) = super::rollback::rollback(r) {
        return Ok(fail);
    }
    let api = r.api()?;
    let streams = r
        .block_on(api.streams())
        .map_err(|e| format!("fortd's ListStreams failed: {e}"))?;
    let (first, last) = streams
        .iter()
        .find(|s| s.stream_id == "system")
        .map_or((1, 0), |s| (s.first_seq, s.last_seq));
    // The last 1,000 entries, never before the first one retention kept (VerifyRange refuses a
    // purged sequence).
    let from = last.saturating_sub(VERIFY_LAST - 1).max(first).max(1);
    let report = match r.block_on(api.verify_range("system", from, 0)) {
        Ok(rep) => rep,
        Err(CliError::Rpc {
            code: Code::Unimplemented,
            ..
        }) => {
            return Ok(D15.fail(
                "fortd does not verify ledger ranges yet (UNIMPLEMENTED)",
                format!("upgrade fortd; {ALSO}"),
            ));
        }
        Err(e) => return Err(format!("fortd's VerifyRange failed: {e}")),
    };
    // design/04 §3.10: only `error` findings invalidate; `warn` ones warn here and `info` ones
    // (`loss_recorded`) are counted below. An unknown severity counts as an error.
    let errors = finding_codes(&report, |s| !matches!(s, "warn" | "info"));
    if !report.valid || !errors.is_empty() {
        return Ok(D15.fail(
            format!("system entries {from}.. failed verification: {errors}"),
            format!("do not trust this ledger until resolved; {ALSO}"),
        ));
    }
    let warned = finding_codes(&report, |s| s == "warn");
    let stale = stale_streams(r, api, &streams)?;
    let loss = recent_loss(r, api)?;
    let verified = format!("system verified ({} entries)", report.entries_checked);
    let mut warn = vec![];
    if !warned.is_empty() {
        warn.push(format!("verification warnings: {warned}"));
    }
    if !stale.is_empty() {
        warn.push(format!(
            "{} stream(s) with entries > 120 s unsealed",
            stale.len()
        ));
    }
    if loss {
        warn.push("loss recorded in the last 24 h".to_owned());
    }
    if warn.is_empty() {
        return Ok(D15.ok(format!(
            "{verified}; checkpoints current; no loss in 24 h; {ALSO}"
        )));
    }
    Ok(D15.warn(
        format!("{verified}; {}", warn.join("; ")),
        format!("run: fort ledger query --kind loss; {ALSO}"),
    ))
}

/// Streams whose oldest entry after the latest checkpoint is more than 120 s old.
fn stale_streams<'s>(
    r: &Run<'_>,
    api: &dyn DoctorApi,
    streams: &'s [StreamSummary],
) -> Result<Vec<&'s str>, String> {
    let age = |t: &str| {
        ts::parse(t)
            .map(|t| r.now.as_millis().saturating_sub(t.as_millis()))
            .map_err(|_| "fortd returned an unreadable entry time".to_owned())
    };
    let mut stale = vec![];
    for s in streams
        .iter()
        .filter(|s| s.last_seq > s.last_checkpoint_seq)
    {
        let old = if age(&s.last_ts)? > CHECKPOINT_MAX_AGE_MS {
            true
        } else {
            // The newest entry is recent; the first one after the checkpoint may not be.
            let req = QueryLedgerRequest {
                stream_ids: vec![s.stream_id.clone()],
                from_seq: s.last_checkpoint_seq.saturating_add(1),
                page_size: 1,
                ..QueryLedgerRequest::default()
            };
            let page = r
                .block_on(api.query_ledger(req))
                .map_err(|e| format!("fortd's QueryLedger failed: {e}"))?;
            match page.entries.first() {
                Some(e) => age(&e.ts)? > CHECKPOINT_MAX_AGE_MS,
                None => false,
            }
        };
        if old {
            stale.push(s.stream_id.as_str());
        }
    }
    Ok(stale)
}

/// Whether any `loss` entry was recorded in the last 24 h.
fn recent_loss(r: &Run<'_>, api: &dyn DoctorApi) -> Result<bool, String> {
    let since_ms = r.now.as_millis().saturating_sub(86_400_000);
    let req = QueryLedgerRequest {
        kinds: vec!["loss".to_owned()],
        from_ts: Some(prost_types::Timestamp {
            seconds: since_ms.div_euclid(1000),
            nanos: 0,
        }),
        page_size: 1,
        ..QueryLedgerRequest::default()
    };
    let page = r
        .block_on(api.query_ledger(req))
        .map_err(|e| format!("fortd's QueryLedger failed: {e}"))?;
    Ok(!page.entries.is_empty())
}

/// D20: fortd's `fort_degraded{reason="gateway_extension_auth"}`, and as root the gateway
/// journal of the last hour and `public.pem`/`kid` against `signing.pem`.
pub fn d20(r: &Run<'_>) -> Result<Check, String> {
    let out = crate::ops::sys::must(r.ctx.sys, &Cmd::read(bin::CURL, &METRICS_ARGS))
        .map_err(|e| format!("cannot read fortd's metrics: {e}"))?;
    let mut parts: Vec<(Level, String, &str)> =
        vec![degraded_metric(&out.stdout)?, jwks::part(r, &out.stdout)?];
    if r.root {
        parts.push(journal(r)?);
        parts.push(jwt_keys(r)?);
    } else {
        parts.push((
            Level::Skip,
            "partial: the journal and key parts need root".to_owned(),
            "",
        ));
    }
    let worst = [Level::Fail, Level::Warn]
        .into_iter()
        .find(|l| parts.iter().any(|(p, _, _)| p == l));
    let detail = parts
        .iter()
        .map(|(_, d, _)| d.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    let fix = |l: Level| {
        parts
            .iter()
            .find(|(p, _, _)| *p == l)
            .map_or("", |(_, _, f)| *f)
    };
    Ok(match worst {
        Some(Level::Fail) => D20.fail(detail, fix(Level::Fail)),
        Some(_) => D20.warn(detail, fix(Level::Warn)),
        None => D20.ok(detail),
    })
}

fn degraded_metric(metrics: &str) -> Result<(Level, String, &'static str), String> {
    let value = metrics
        .lines()
        .filter(|l| l.starts_with("fort_degraded{"))
        .filter(|l| l.contains("reason=\"gateway_extension_auth\""))
        .find_map(|l| l.split_whitespace().last());
    Ok(match value.map(str::parse::<f64>) {
        // A 0/1 gauge (design/06 §3.16) that is absent is an unknown state, not a healthy one.
        None => (
            Level::Warn,
            "fortd does not report extension-auth state (no fort_degraded metric)".to_owned(),
            "upgrade fortd; meanwhile check: journalctl -u openshell-gateway.service",
        ),
        Some(Ok(v)) if v > 0.0 || v.is_nan() => (
            Level::Fail,
            "fortd reports the gateway's extension auth degraded".to_owned(),
            "run: journalctl -u openshell-gateway.service, then fort up",
        ),
        Some(Ok(_)) => (Level::Ok, "not degraded".to_owned(), ""),
        Some(Err(_)) => return Err("fortd's fort_degraded metric is unreadable".to_owned()),
    })
}

fn journal(r: &Run<'_>) -> Result<(Level, String, &'static str), String> {
    let needles = [TOKEN_EXPIRED, TOKEN_UNAVAILABLE];
    let text = super::journal::lines(r.ctx.sys, &JOURNAL_ARGS, &needles, "the gateway journal")?;
    let n = text
        .lines()
        .filter(|l| l.contains(TOKEN_EXPIRED) || l.contains(TOKEN_UNAVAILABLE))
        .count();
    Ok(if n == 0 {
        (Level::Ok, "journal clean".to_owned(), "")
    } else {
        (
            Level::Warn,
            format!("{n} extension-token error(s) in the gateway journal in the last hour"),
            "run: journalctl -u openshell-gateway.service --since -1h",
        )
    })
}

fn jwt_keys(r: &Run<'_>) -> Result<(Level, String, &'static str), String> {
    const FIX: &str = "run: fort up (it re-derives public.pem and kid), then restart fortd";
    let read = |abs: &str| {
        read_existing(&r.ctx.layout.path(abs)).map_err(|_| format!("cannot read {abs}"))
    };
    let Some(signing) = read(GATEWAY_JWT_SIGNING)? else {
        return Ok((
            Level::Fail,
            format!("{GATEWAY_JWT_SIGNING} is missing"),
            FIX,
        ));
    };
    let Some((public, kid)) = jwt_public_of(&signing) else {
        return Ok((
            Level::Fail,
            format!("{GATEWAY_JWT_SIGNING} is not an Ed25519 key"),
            FIX,
        ));
    };
    let same = |abs: &str, want: &str| -> Result<bool, String> {
        Ok(read(abs)?.is_some_and(|b| b.as_slice() == want.as_bytes()))
    };
    Ok(
        if same(GATEWAY_JWT_PUBLIC, &public)? && same(GATEWAY_JWT_KID, &kid)? {
            (
                Level::Ok,
                "public.pem and kid match signing.pem".to_owned(),
                "",
            )
        } else {
            (
                Level::Fail,
                "public.pem or kid does not match signing.pem".to_owned(),
                FIX,
            )
        },
    )
}
