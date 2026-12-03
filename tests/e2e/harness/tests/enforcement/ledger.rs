//! The ledger as the suite reads it: `fort ledger export` (every stream the admin may export)
//! unpacked into a fresh directory, then `streams/*.jsonl` parsed. OCSF records are read from
//! the body Fort kept (`firewall_rule.type = "middleware"` for gate decisions, L-C9).

use std::collections::BTreeMap;
use std::time::Duration;

use serde_json::Value;

use crate::ctx::Ctx;
use crate::util::{Context as _, Res, find_str, random_hex, wait_until};

/// One ledger entry.
#[derive(Debug, Clone)]
pub struct Entry {
    pub stream: String,
    pub seq: u64,
    pub kind: String,
    /// The entry's `ts` as Unix milliseconds (`None` if absent or not RFC 3339 UTC).
    pub ts_ms: Option<u64>,
    pub payload: Value,
    /// The entry's `decision` (`verdict`, `reason_code`, …) when it records one, else `Null`. A
    /// decision the gate made before it recorded any item (a stop, step 0) is only here.
    pub decision: Value,
}

/// The fields of one OCSF event the steps compare.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ocsf {
    pub class_uid: u64,
    pub action: String,
    pub host: String,
    pub method: String,
    pub path: String,
    pub status_detail: String,
    pub rule_type: String,
    pub sandbox: String,
    pub binary: String,
    pub finding: String,
    pub message: String,
    /// The event's own `time` (Unix ms, the supervisor's clock, which is the host's), 0 if absent.
    pub time: u64,
}

/// One line of `streams/<name>.jsonl`: `{"entry": {...}, "hash": "..."}`.
pub fn parse_line(line: &str) -> Res<Entry> {
    let v: Value = serde_json::from_str(line).ctx("ledger line")?;
    let e = v.get("entry").ctx("entry")?;
    Ok(Entry {
        stream: e
            .get("stream_id")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned(),
        seq: e.get("seq").and_then(Value::as_u64).unwrap_or_default(),
        kind: e
            .get("kind")
            .and_then(Value::as_str)
            .ctx("kind")?
            .to_owned(),
        ts_ms: e.get("ts").and_then(Value::as_str).and_then(rfc3339_ms),
        payload: e.get("payload").cloned().unwrap_or(Value::Null),
        decision: e.get("decision").cloned().unwrap_or(Value::Null),
    })
}

/// `YYYY-MM-DDTHH:MM:SS[.fff]Z` (the ledger's `ts`) as Unix milliseconds; anything else `None`.
pub fn rfc3339_ms(ts: &str) -> Option<u64> {
    let (date, time) = ts.strip_suffix('Z')?.split_once('T')?;
    let num = |s: &str| s.parse::<u64>().ok();
    let ymd: Vec<u64> = date.split('-').map(num).collect::<Option<_>>()?;
    let (clock, frac) = time.split_once('.').unwrap_or((time, "0"));
    let hms: Vec<u64> = clock.split(':').map(num).collect::<Option<_>>()?;
    let ([year, month, day], [hour, min, sec]) = (ymd.as_slice(), hms.as_slice()) else {
        return None;
    };
    let millis = num(format!("{frac:0<3}").get(..3)?)?;
    if !(1..=12).contains(month) || !(1..=31).contains(day) || *hour > 23 || *min > 59 || *sec > 60
    {
        return None;
    }
    // Days from the civil date (Howard Hinnant's algorithm), 1970-01-01 = 0.
    let (year, month) = if *month <= 2 {
        (year.checked_sub(1)?, month + 9)
    } else {
        (*year, month - 3)
    };
    let era = year / 400;
    let yoe = year - era * 400;
    let doy = (153 * month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = (era * 146_097 + doe).checked_sub(719_468)?;
    Some(((days * 24 + hour) * 60 + min) * 60_000 + sec * 1000 + millis)
}

/// When a stop on `agent_id` took effect: the first `stop_applied` that targets it (or sits in
/// its stream) at or after `after_ms`, by the entry's own time.
pub fn stop_applied_at(entries: &[Entry], agent_id: &str, after_ms: u64) -> Option<u64> {
    of_kind(entries, "stop_applied")
        .into_iter()
        .filter(|e| e.payload["target"] == agent_id || e.stream == format!("agent:{agent_id}"))
        .filter_map(|e| e.ts_ms)
        .filter(|t| *t >= after_ms)
        .min()
}

/// When a decision recorded at `ts_ms` with `latency_us` began, at the earliest: the latency
/// rounded up to whole milliseconds (SPA-701), so a start is never placed later than it was.
pub fn earliest_start(ts_ms: u64, latency_us: u64) -> u64 {
    ts_ms.saturating_sub(latency_us.div_ceil(1000))
}

/// Whether a decision that began at `start_ms` ([`earliest_start`]) surely began after a stop
/// recorded at `stop_ms`. Both are whole milliseconds, so only a later millisecond is sure; one
/// in the stop's own millisecond may have come before it (SPA-701).
pub fn began_after(start_ms: u64, stop_ms: u64) -> bool {
    start_ms > stop_ms
}

/// When each `tool_call_decided` decision began, by decision id (the relay's `x-fort-request`):
/// its [`earliest_start`], so a call evaluated before a stop counts as before it.
pub fn decision_starts(entries: &[Entry]) -> BTreeMap<String, u64> {
    of_kind(entries, "tool_call_decided")
        .into_iter()
        .filter_map(|e| {
            let id = e.payload["decision_id"].as_str()?.to_owned();
            let latency_us = e.payload["latency_us"].as_u64().unwrap_or(0);
            Some((id, earliest_start(e.ts_ms?, latency_us)))
        })
        .collect()
}

/// The forwarded calls (decision ids) whose decision began after `stop_ms` ([`began_after`]), or
/// that no recorded decision explains: each one is a call the stop should have refused.
pub fn forwarded_after_stop<'a>(
    forwarded: &[&'a str],
    starts: &BTreeMap<String, u64>,
    stop_ms: u64,
) -> Vec<&'a str> {
    forwarded
        .iter()
        .copied()
        .filter(|id| starts.get(*id).is_none_or(|t| began_after(*t, stop_ms)))
        .collect()
}

/// Every entry of every exported stream, in stream order.
pub fn export(ctx: &Ctx) -> Res<Vec<Entry>> {
    let out = ctx.artefact(&format!("ledger-{}", random_hex(4)?))?;
    let dir = out.to_string_lossy().into_owned();
    ctx.fort_ok(&["ledger", "export", "--out", &dir])?;
    let mut all = Vec::new();
    for file in std::fs::read_dir(out.join("streams"))
        .ctx("export streams")?
        .flatten()
    {
        let text = std::fs::read_to_string(file.path()).ctx("stream file")?;
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            all.push(parse_line(line)?);
        }
    }
    let _ = std::fs::remove_dir_all(&out);
    Ok(all)
}

/// The entries of `kind`.
pub fn of_kind<'a>(entries: &'a [Entry], kind: &str) -> Vec<&'a Entry> {
    entries.iter().filter(|e| e.kind == kind).collect()
}

/// Polls the ledger until `pred` holds (OCSF ingest is batched); the entries it held on.
pub fn wait_for(
    ctx: &Ctx,
    what: &str,
    limit: Duration,
    pred: impl Fn(&[Entry]) -> bool,
) -> Res<Vec<Entry>> {
    wait_until(limit, what, || {
        let all = export(ctx)?;
        Ok(pred(&all).then_some(all))
    })
}

/// Polls until an OCSF event matching `pred` is in the ledger (30 s, OCSF ingest is batched).
pub fn wait_ocsf(ctx: &Ctx, what: &str, pred: impl Fn(&Ocsf) -> bool) -> Res<()> {
    wait_for(ctx, what, Duration::from_secs(30), |all| {
        ocsf(all).iter().any(&pred)
    })
    .map(drop)
}

/// The project's OpenShell workspace, from its `project_ready` entry.
pub fn workspace(ctx: &Ctx, project: &str) -> Res<String> {
    let all = wait_for(ctx, "project_ready", Duration::from_mins(1), |all| {
        of_kind(all, "project_ready")
            .iter()
            .any(|e| e.payload["name"] == project)
    })?;
    let e = of_kind(&all, "project_ready")
        .into_iter()
        .find(|e| e.payload["name"] == project);
    Ok(e.and_then(|e| e.payload["workspace"].as_str())
        .ctx("workspace")?
        .to_owned())
}

/// The OCSF event in an `ocsf` entry's kept body.
pub fn ocsf_of(body: &Value) -> Ocsf {
    let s = |keys: &[&str]| -> String {
        let mut at = body;
        for k in keys {
            at = at.get(*k).unwrap_or(&Value::Null);
        }
        at.as_str().map(str::to_owned).unwrap_or_default()
    };
    let host = [
        s(&["dst_endpoint", "domain"]),
        s(&["http_request", "url", "hostname"]),
    ]
    .into_iter()
    .find(|h| !h.is_empty())
    .unwrap_or_default();
    Ocsf {
        class_uid: body
            .get("class_uid")
            .and_then(Value::as_u64)
            .unwrap_or_default(),
        action: s(&["action"]),
        host,
        method: s(&["http_request", "http_method"]),
        path: s(&["http_request", "url", "path"]),
        status_detail: s(&["status_detail"]),
        rule_type: s(&["firewall_rule", "type"]),
        sandbox: s(&["container", "uid"]),
        binary: [
            s(&["actor", "process", "file", "path"]),
            s(&["actor", "process", "name"]),
        ]
        .into_iter()
        .find(|b| !b.is_empty())
        .unwrap_or_default(),
        finding: [s(&["finding_info", "uid"]), s(&["finding_info", "title"])]
            .into_iter()
            .find(|f| !f.is_empty())
            .unwrap_or_default(),
        message: s(&["message"]),
        time: body.get("time").and_then(Value::as_u64).unwrap_or_default(),
    }
}

/// Every OCSF event in `entries`, with the sandbox from the entry when the body has none.
pub fn ocsf(entries: &[Entry]) -> Vec<Ocsf> {
    of_kind(entries, "ocsf")
        .into_iter()
        .filter_map(|e| {
            let text = e.payload.get("body")?.as_str()?;
            let mut o = ocsf_of(&serde_json::from_str(text).ok()?);
            if o.sandbox.is_empty() {
                find_str(&e.payload, &["sandbox_id"])
                    .unwrap_or_default()
                    .clone_into(&mut o.sandbox);
            }
            Some(o)
        })
        .collect()
}

/// `runtime_validate_denied` counts per reason for one RPC and caller kind, summed.
pub fn validate_denied(entries: &[Entry], rpc: &str, caller_kind: &str) -> BTreeMap<String, u64> {
    let mut out = BTreeMap::new();
    for e in of_kind(entries, "runtime_validate_denied") {
        if e.payload["rpc"] != rpc || e.payload["caller_kind"] != caller_kind {
            continue;
        }
        for (reason, n) in e.payload["counts_by_reason"]
            .as_object()
            .into_iter()
            .flatten()
        {
            *out.entry(reason.clone()).or_default() += n.as_u64().unwrap_or_default();
        }
    }
    out
}

/// One gate item: the decision's sandbox and its message.
#[derive(Debug, Clone)]
pub struct Item {
    pub sandbox: String,
    pub tool: String,
    pub verdict: String,
    pub reason: String,
    pub rule_ids: Vec<String>,
}

/// The items of every `tool_call_decided` (`calls = true`) or `mcp_decided` decision.
pub fn decisions(entries: &[Entry], calls: bool) -> Vec<Item> {
    let kind = if calls {
        "tool_call_decided"
    } else {
        "mcp_decided"
    };
    let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
    of_kind(entries, kind)
        .into_iter()
        .flat_map(|e| {
            let p = &e.payload;
            p["items"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .map(move |i| Item {
                    sandbox: text(&p["sandbox_id"]),
                    tool: text(&i["tool"]),
                    verdict: text(&i["verdict"]).to_ascii_lowercase(),
                    reason: text(&i["reason_code"]),
                    rule_ids: i["rule_ids"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(text)
                        .collect(),
                })
        })
        .collect()
}
