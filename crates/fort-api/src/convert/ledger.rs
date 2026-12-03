//! Ledger types as `LedgerService` sends them (design/04 §2.1, §2.9): entries, stream
//! summaries, signed checkpoints and verify reports. Times are RFC 3339 UTC with milliseconds;
//! hashes and signatures are lowercase hex.

use std::fmt::Write as _;

use fort_core::ledger::{SealedEntry, Seq, TimestampMs, ts};
use fort_ledger::query::{QueryError, StreamRow, elide_body};
use fort_ledger::verify::{Finding as Found, Severity, VerifyReport as Report};
use fort_proto::v1::{Finding, LedgerEntry, SignedCheckpoint, StreamSummary, VerifyReport};
use fort_store::types::Checkpoint;

use crate::error::ApiError;

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        // Writing to a `String` cannot fail.
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// `t` as `YYYY-MM-DDTHH:MM:SS.mmmZ`; a stored time outside years 0–9999 is `Internal`.
pub fn ts_text(t: TimestampMs) -> Result<String, ApiError> {
    ts::format(t).map_err(|_| ApiError::Internal)
}

/// A request's `Timestamp` field in milliseconds (sub-millisecond nanos are dropped); a value
/// out of range is `INVALID_ARGUMENT` on `field`.
pub fn ms(
    field: &str,
    t: Option<&prost_types::Timestamp>,
) -> Result<Option<TimestampMs>, ApiError> {
    let Some(t) = t else { return Ok(None) };
    let bad = || ApiError::invalid(field, "must be a valid timestamp");
    if !(0..1_000_000_000).contains(&t.nanos) {
        return Err(bad());
    }
    let ms = t.seconds.checked_mul(1000).ok_or_else(bad)?;
    let ms = ms
        .checked_add(i64::from(t.nanos / 1_000_000))
        .ok_or_else(bad)?;
    ts::format(TimestampMs::from_millis(ms)).map_err(|_| bad())?;
    Ok(Some(TimestampMs::from_millis(ms)))
}

/// `e` as sent: its body elided unless `body` (design/04 §2.9); stored bytes that are not
/// UTF-8 JSON are `Corrupt`.
pub fn entry(e: &SealedEntry, body: bool) -> Result<LedgerEntry, QueryError> {
    let (entry_json, body_elided) = if body {
        let text = String::from_utf8(e.jcs.clone()).map_err(|_| QueryError::Corrupt)?;
        (text, false)
    } else {
        elide_body(e)?
    };
    Ok(LedgerEntry {
        stream_id: e.core.stream_id.as_str().to_owned(),
        seq: e.core.seq.get(),
        ts: ts::format(e.core.ts).map_err(|_| QueryError::Corrupt)?,
        kind: e.core.body.kind().as_str().to_owned(),
        entry_json,
        hash: e.hash.to_string(),
        body_elided,
    })
}

/// One stream with its loss count; 0 stands for "none" in the seq fields.
pub fn stream(r: &StreamRow) -> Result<StreamSummary, ApiError> {
    let s = &r.summary;
    Ok(StreamSummary {
        stream_id: s.stream_id.as_str().to_owned(),
        first_seq: s.first_seq.get(),
        last_seq: s.head.seq.map_or(0, Seq::get),
        head_hash: s.head.hash.to_string(),
        last_ts: ts_text(s.head.ts)?,
        last_checkpoint_seq: s.last_checkpoint_seq.map_or(0, Seq::get),
        loss_records: r.loss_records,
    })
}

/// A stored checkpoint: its signed JCS body, hex signature and key id.
pub fn checkpoint(c: &Checkpoint) -> Result<SignedCheckpoint, ApiError> {
    let checkpoint_json =
        String::from_utf8(c.checkpoint_jcs.clone()).map_err(|_| ApiError::Internal)?;
    Ok(SignedCheckpoint {
        checkpoint_json,
        signature: hex(&c.signature),
        key_id: c.key_id.as_str().to_owned(),
    })
}

fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::Warn => "warn",
        Severity::Info => "info",
    }
}

fn finding(f: &Found) -> Finding {
    Finding {
        code: f.code.clone(),
        severity: severity(f.severity()).to_owned(),
        stream_id: f
            .stream
            .as_ref()
            .map(|s| s.as_str().to_owned())
            .unwrap_or_default(),
        seq: f.seq.unwrap_or(0),
        detail: f.detail.clone(),
    }
}

/// The verifier's report as sent.
pub fn report(r: &Report) -> VerifyReport {
    VerifyReport {
        valid: r.is_valid(),
        findings: r.findings().iter().map(finding).collect(),
        entries_checked: r.entries_checked(),
        checkpoints_checked: r.checkpoints_checked(),
    }
}
