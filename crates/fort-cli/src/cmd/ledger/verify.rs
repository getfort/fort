//! `fort ledger verify` (design/04 §2.11, §3.10). Offline it runs `fort_ledger::verify` on an
//! export with the keys given and never opens a connection or reads the CLI config (LED-003);
//! `--online` asks the server (`VerifyRange`). Exit codes: 0 valid, 1 invalid, 2 usage or I/O,
//! 3 valid with `--strict` and a warning.

use std::io::Read as _;
use std::path::Path;

use ed25519_dalek::VerifyingKey;
use fort_config::cli::CliConfig;
use fort_ledger::verify::{Finding, Severity, VerifyReport};
use fort_proto::v1::{VerifyRangeRequest, VerifyRangeResponse};

use super::{LedgerCmd, client};
use crate::client::Conn;
use crate::cmd::bundle::failed;
use crate::output::{Printer, Table};
use crate::{CliError, Ctx, GlobalArgs, Settings};

/// `verify`'s own codes (design/04 §2.11).
const INVALID: u8 = 1;
const USAGE_OR_IO: u8 = 2;
const STRICT_WARN: u8 = 3;

/// Every failure to run is 2: 1 would read as "invalid", 7 is not in this scheme.
pub(super) fn own(r: Result<(), CliError>) -> Result<(), CliError> {
    r.map_err(|e| match e {
        CliError::Exit { .. } | CliError::Interrupted => e,
        other => failed(USAGE_OR_IO, other.to_string()),
    })
}

/// `verify PATH`.
pub(super) fn offline(c: &LedgerCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let LedgerCmd::Verify {
        path: Some(path),
        key,
        baseline,
        stream,
        strict,
        ..
    } = c
    else {
        return Err(CliError::Internal("not an offline verify"));
    };
    // Output flags only: no context, no file.
    let s = Settings::resolve(g, &CliConfig::default(), ctx.is_tty)?;
    let p = Printer::new(s.format, s.quiet, s.color, ctx.out.clone());
    let keys = key
        .iter()
        .map(|k| parse_key(k))
        .collect::<Result<Vec<_>, _>>()?;
    // With no key the export is checked against its own keys only (design/04 §3.10).
    if keys.is_empty() && !s.quiet {
        ctx.note(
            "warning: no --key given; signatures are checked only against the export's own keys",
        );
    }
    let report = fort_ledger::verify::verify(path, &keys, baseline.as_deref())
        .map_err(|e| failed(USAGE_OR_IO, e.to_string()))?;
    let judged = judge(&report, stream)?;
    print(&p, &judged.response)?;
    let valid = judged.response.report.as_ref().is_some_and(|r| r.valid);
    if !valid {
        return Err(failed(INVALID, ""));
    }
    if *strict && judged.warned {
        return Err(failed(STRICT_WARN, ""));
    }
    Ok(())
}

/// A trusted key: 64 hex characters, or `@FILE` holding them.
fn parse_key(k: &str) -> Result<VerifyingKey, CliError> {
    let bad = || CliError::Usage("--key takes 64 hex characters or @FILE holding them".to_owned());
    let text = match k.strip_prefix('@') {
        Some(file) => read_small(Path::new(file))?,
        None => k.to_owned(),
    };
    let hex = text.trim();
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    let mut bytes = [0u8; 32];
    for (b, pair) in bytes.iter_mut().zip(hex.as_bytes().chunks(2)) {
        let pair = std::str::from_utf8(pair).map_err(|_| bad())?;
        *b = u8::from_str_radix(pair, 16).map_err(|_| bad())?;
    }
    VerifyingKey::from_bytes(&bytes).map_err(|_| bad())
}

/// A key file: a regular file, at most 4 KiB.
fn read_small(path: &Path) -> Result<String, CliError> {
    let cannot = || failed(USAGE_OR_IO, format!("cannot read `{}`", path.display()));
    if !std::fs::metadata(path).map_err(|_| cannot())?.is_file() {
        return Err(failed(
            USAGE_OR_IO,
            format!("`{}` is not a regular file", path.display()),
        ));
    }
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(4096).read_to_string(&mut text))
        .map_err(|_| cannot())?;
    Ok(text)
}

/// The report narrowed to `streams` (decision 4a): their findings and those about no stream.
struct Judged {
    response: VerifyRangeResponse,
    warned: bool,
}

fn judge(report: &VerifyReport, streams: &[String]) -> Result<Judged, CliError> {
    let kept = |f: &&Finding| {
        streams.is_empty()
            || f.stream
                .as_ref()
                .is_none_or(|id| streams.iter().any(|s| s == id.as_str()))
    };
    let findings: Vec<&Finding> = report.findings().iter().filter(kept).collect();
    let errors = findings.iter().any(|f| f.severity() == Severity::Error);
    // An export-wide error (a bad manifest lists no streams) is the verdict; only a sound
    // export can lack a stream asked for.
    if !errors
        && let Some(s) = streams.iter().find(|s| {
            !report
                .streams()
                .iter()
                .any(|r| r.stream_id.as_str() == s.as_str())
        })
    {
        return Err(failed(
            USAGE_OR_IO,
            format!("stream `{s}` is not in the export"),
        ));
    }
    let (entries, checkpoints) = if streams.is_empty() {
        (report.entries_checked(), report.checkpoints_checked())
    } else {
        let chosen = report
            .streams()
            .iter()
            .filter(|r| streams.iter().any(|s| s == r.stream_id.as_str()));
        chosen.fold((0, 0), |(e, c), r| (e + r.entries, c + r.checkpoints))
    };
    let warned = findings.iter().any(|f| f.severity() == Severity::Warn);
    let report = fort_proto::v1::VerifyReport {
        valid: entries > 0 && !errors,
        findings: findings.iter().map(|f| finding(f)).collect(),
        entries_checked: entries,
        checkpoints_checked: checkpoints,
    };
    Ok(Judged {
        response: VerifyRangeResponse {
            report: Some(report),
        },
        warned,
    })
}

fn finding(f: &Finding) -> fort_proto::v1::Finding {
    let severity = match f.severity() {
        Severity::Error => "error",
        Severity::Warn => "warn",
        Severity::Info => "info",
    };
    fort_proto::v1::Finding {
        code: f.code.clone(),
        severity: severity.to_owned(),
        stream_id: f
            .stream
            .as_ref()
            .map(|s| s.as_str().to_owned())
            .unwrap_or_default(),
        seq: f.seq.unwrap_or(0),
        detail: f.detail.clone(),
    }
}

/// Findings, then the verdict line; JSON and YAML print the report.
fn print(p: &Printer, r: &VerifyRangeResponse) -> Result<(), CliError> {
    let report = r.report.clone().unwrap_or_default();
    let mut t = Table::new(&["SEVERITY", "CODE", "STREAM", "SEQ", "DETAIL"]);
    for f in &report.findings {
        let seq = if f.seq == 0 {
            String::new()
        } else {
            f.seq.to_string()
        };
        t = t.row([
            f.severity.clone(),
            f.code.clone(),
            f.stream_id.clone(),
            seq,
            f.detail.clone(),
        ]);
    }
    let verdict = if report.valid { "valid" } else { "invalid" };
    let line = format!(
        "{}{} entries, {} checkpoints: {verdict}",
        if report.findings.is_empty() {
            String::new()
        } else {
            t.render(false)
        },
        report.entries_checked,
        report.checkpoints_checked
    );
    p.line_or(&line, r)
}

/// `verify --online --stream S`: exactly one stream, judged by the server.
pub(super) async fn online(c: &LedgerCmd, conn: &mut Conn, p: &Printer) -> Result<(), CliError> {
    let LedgerCmd::Verify {
        stream, from, to, ..
    } = c
    else {
        return Err(CliError::Internal("not an online verify"));
    };
    let [stream] = stream.as_slice() else {
        return Err(CliError::Usage(
            "--online checks exactly one --stream".to_owned(),
        ));
    };
    let msg = VerifyRangeRequest {
        stream_id: stream.clone(),
        from_seq: from.unwrap_or(0),
        to_seq: to.unwrap_or(0),
    };
    let got = conn
        .unary(msg, |ch, r| async move { client(ch).verify_range(r).await })
        .await?;
    print(p, &got)?;
    if got.report.as_ref().is_some_and(|r| r.valid) {
        Ok(())
    } else {
        Err(failed(INVALID, ""))
    }
}
