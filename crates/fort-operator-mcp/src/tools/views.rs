//! The §2.5 output shapes built from the daemon's messages. Operator-authored values (names,
//! rule ids, tool-server names) are plain fields; agent-written and runtime-reported values are
//! only `Untrusted` values under `untrusted` (OPM-004). A missing required field, or an enum
//! value outside the API's lists, is `internal` (fail closed).

use fort_core::TimestampMs;
use fort_core::ledger::ts;
use fort_proto::v1::{
    Agent, AgentState, Approval, ApprovalState, ChallengeState, Decision, DecisionView,
    GetChallengeResponse, GrantScope, LedgerEntry, StopScope,
};
use prost_types::Timestamp;
use serde_json::{Map, Value, json};

use super::progress::approvals_view;
use super::schema::AGENT_STATES;
use super::{Reply, malformed};
use crate::errors::ToolError;
use crate::limits::{Limits, TOOL_NAME_CAP};
use crate::quote::{UntrustedFields, UntrustedSource, quote, quote_rendered};

/// RFC 3339 with milliseconds (`ts::format`), or `None` for an unset or unrepresentable time.
pub(crate) fn time(t: Option<&Timestamp>) -> Option<String> {
    let t = t?;
    let ms = t
        .seconds
        .checked_mul(1_000)?
        .checked_add(i64::from(t.nanos / 1_000_000))?;
    ts::format(TimestampMs::from_millis(ms)).ok()
}

pub(crate) fn time_ms(t: TimestampMs) -> Result<String, ToolError> {
    ts::format(t).map_err(|_| ToolError::internal("time out of range"))
}

/// A `Ts` input, any RFC 3339 date-time: `YYYY-MM-DDTHH:MM:SS`, an optional fraction, then `Z`
/// or `±HH:MM` (either case). The calendar is checked by `ts::parse`.
pub(crate) fn parse_time(input: &str) -> Result<Timestamp, ToolError> {
    let bad = ToolError::invalid_argument;
    let text = input.to_ascii_uppercase();
    let base = text.get(..19).ok_or_else(bad)?;
    let rest = text.get(19..).ok_or_else(bad)?;
    let (frac, zone) = match rest.strip_prefix('.') {
        Some(r) => r.split_at(r.bytes().take_while(u8::is_ascii_digit).count()),
        None => ("", rest),
    };
    if rest.starts_with('.') && frac.is_empty() {
        return Err(bad());
    }
    let whole = ts::parse(&format!("{base}.000Z"))
        .map_err(|_| bad())?
        .as_millis()
        / 1_000;
    let nanos: String = frac.chars().chain(std::iter::repeat('0')).take(9).collect();
    Ok(Timestamp {
        seconds: whole - zone_offset(zone).ok_or_else(bad)?,
        nanos: nanos.parse().map_err(|_| bad())?,
    })
}

/// `Z` or `±HH:MM`, in seconds east of UTC.
fn zone_offset(zone: &str) -> Option<i64> {
    if zone == "Z" {
        return Some(0);
    }
    let sign = match zone.as_bytes() {
        [b'+', _, _, b':', _, _] => 1,
        [b'-', _, _, b':', _, _] => -1,
        _ => return None,
    };
    let hours: i64 = zone.get(1..3)?.parse().ok()?;
    let minutes: i64 = zone.get(4..6)?.parse().ok()?;
    (hours <= 23 && minutes <= 59).then_some(sign * (hours * 3_600 + minutes * 60))
}

/// The rule behind a non-allow decision: the first rule of the first item whose verdict after
/// grants is the decision's (design/04 §2.3: an ask that consumed a grant was allowed). With no
/// such item (an ask refused for a cap denies), the first item still not allowed. The
/// decision's own `rule_ids` are a sorted union over every item, so its first rule may belong
/// to an allowed call; it is used only when it names a single rule.
pub(crate) fn deciding_rule(e: &LedgerEntry) -> Option<String> {
    let core: Value = serde_json::from_str(&e.entry_json).ok()?;
    let first = |v: &Value| {
        v.pointer("/rule_ids/0")
            .and_then(Value::as_str)
            .map(str::to_owned)
    };
    if let Some(items) = core.pointer("/payload/items").and_then(Value::as_array) {
        fn after_grants(i: &Value) -> Option<&str> {
            match i.get("verdict").and_then(Value::as_str) {
                Some("ask") if i.get("grant_id").is_some() => Some("allow"),
                v => v,
            }
        }
        let verdict = core.pointer("/decision/verdict").and_then(Value::as_str);
        let verdict = verdict.filter(|v| *v != "allow");
        let item = items
            .iter()
            .find(|i| verdict.is_some() && after_grants(i) == verdict);
        let item = item.or_else(|| items.iter().find(|i| after_grants(i) != Some("allow")));
        return item.and_then(first);
    }
    let rules = core
        .pointer("/decision/rule_ids")
        .and_then(Value::as_array)?;
    if rules.len() == 1 {
        rules.first()?.as_str().map(str::to_owned)
    } else {
        None
    }
}

/// The API's state name in lower case; `UNSPECIFIED` or an unknown value is `internal`.
pub(crate) fn agent_state(v: i32) -> Result<&'static str, ToolError> {
    let name = AgentState::try_from(v)
        .map_err(|_| malformed())?
        .as_str_name()
        .trim_start_matches("AGENT_STATE_")
        .to_ascii_lowercase();
    AGENT_STATES
        .into_iter()
        .find(|s| *s == name)
        .ok_or_else(malformed)
}

/// The `AgentState` of a lower-case name from [`AGENT_STATES`].
pub(crate) fn agent_state_of(name: &str) -> Option<AgentState> {
    AGENT_STATES
        .contains(&name)
        .then(|| AgentState::from_str_name(&format!("AGENT_STATE_{}", name.to_ascii_uppercase())))
        .flatten()
}

pub(crate) fn approval_state(v: i32) -> Result<&'static str, ToolError> {
    Ok(match ApprovalState::try_from(v).map_err(|_| malformed())? {
        ApprovalState::Pending => "pending",
        ApprovalState::Approved => "approved",
        ApprovalState::Denied => "denied",
        ApprovalState::Expired => "expired",
        ApprovalState::Refused => "refused",
        ApprovalState::Unspecified => return Err(malformed()),
    })
}

/// `stop_scope`, or `None` when the agent is not stopped.
pub(crate) fn stop_scope(v: i32) -> Result<Option<&'static str>, ToolError> {
    Ok(match StopScope::try_from(v).map_err(|_| malformed())? {
        StopScope::Unspecified => None,
        StopScope::Agent => Some("agent"),
        StopScope::All => Some("all"),
    })
}

fn put(m: &mut Map<String, Value>, k: &str, v: impl Into<Value>) {
    m.insert(k.into(), v.into());
}

pub(super) fn put_time(m: &mut Map<String, Value>, k: &str, t: Option<&Timestamp>) {
    if let Some(s) = time(t) {
        put(m, k, s);
    }
}

/// `AgentSummary` (plan decision 4: the fields `Agent` carries).
pub(crate) fn agent_summary(a: &Agent) -> Result<Map<String, Value>, ToolError> {
    if a.id.is_empty() || a.name.is_empty() {
        return Err(malformed());
    }
    let mut m = Map::new();
    put(&mut m, "id", a.id.as_str());
    put(&mut m, "project", a.project_name.as_str());
    put(&mut m, "name", a.name.as_str());
    put(&mut m, "status", agent_state(a.state)?);
    put(&mut m, "generation", a.generation);
    let scope = stop_scope(a.stop_scope)?;
    put(&mut m, "stopped", scope.is_some());
    if let Some(s) = scope {
        put(&mut m, "stop_scope", s);
    }
    put(&mut m, "image_digest", a.image_digest.as_str());
    put(&mut m, "bundle_hash", a.bundle_hash.as_str());
    put(&mut m, "providers", a.providers.clone());
    Ok(m)
}

/// `get_agent`'s `agent`: the summary plus runtime details.
pub(crate) fn agent_detail(a: &Agent) -> Result<Value, ToolError> {
    let mut m = agent_summary(a)?;
    if !a.sandbox_id.is_empty() {
        put(&mut m, "sandbox_id", a.sandbox_id.as_str());
    }
    put(&mut m, "policy_version", a.policy_version);
    put(&mut m, "binaries", a.binaries.clone());
    put(&mut m, "tools", a.tool_servers.clone());
    put_time(&mut m, "created_at", a.created_time.as_ref());
    Ok(Value::Object(m))
}

fn untrusted(f: &UntrustedFields) -> Value {
    serde_json::to_value(f).unwrap_or(Value::Null)
}

/// The grant-hash prefix every approval display shows (APR-017): 16 lower-case hex digits, or
/// the approval is not shown.
pub(crate) fn hash_prefix(a: &Approval) -> Result<&str, ToolError> {
    let p = a.grant_hash_prefix.as_str();
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    (p.len() == 16 && p.bytes().all(hex))
        .then_some(p)
        .ok_or_else(malformed)
}

/// `ApprovalSummary`. The arguments are fortd's own rendering, quoted (R87, APR-008).
pub(crate) fn approval_summary(
    a: &Approval,
    lim: &Limits,
) -> Result<Map<String, Value>, ToolError> {
    if a.id.is_empty() {
        return Err(malformed());
    }
    let mut m = Map::new();
    put(&mut m, "id", a.id.as_str());
    let agent = json!({"id": a.agent_id, "name": a.agent_name, "project_id": a.project_id});
    put(&mut m, "agent", agent);
    put(&mut m, "state", approval_state(a.state)?);
    put_time(&mut m, "requested_at", a.requested_time.as_ref());
    put_time(&mut m, "expires_at", a.expires_time.as_ref());
    put(&mut m, "rule_ids", a.rule_ids.clone());
    put(&mut m, "server", a.tool_server.as_str());
    put(&mut m, "grant_hash_prefix", hash_prefix(a)?);
    put(&mut m, "approvals", approvals_view(a)?);
    let fields = UntrustedFields {
        tool: Some(quote(UntrustedSource::Agent, &a.tool, TOOL_NAME_CAP)),
        arguments: Some(quote_rendered(
            UntrustedSource::Agent,
            &a.arguments_json,
            a.arguments_truncated,
            lim.untrusted_value,
        )),
        ..UntrustedFields::default()
    };
    put(&mut m, "untrusted", untrusted(&fields));
    Ok(m)
}

pub(crate) fn decision_name(v: i32) -> Result<&'static str, ToolError> {
    match Decision::try_from(v).map_err(|_| malformed())? {
        Decision::Approve => Ok("approve"),
        Decision::Deny => Ok("deny"),
        Decision::Unspecified => Err(malformed()),
    }
}

fn scope_name(v: i32) -> Result<&'static str, ToolError> {
    match GrantScope::try_from(v).map_err(|_| malformed())? {
        GrantScope::Unspecified | GrantScope::Once => Ok("once"),
        GrantScope::Run => Ok("run"),
    }
}

fn decision_view(d: &DecisionView) -> Result<Value, ToolError> {
    let via = ["slack", "oidc", "probe"]
        .into_iter()
        .find(|v| *v == d.via)
        .ok_or_else(malformed)?;
    let principal = d.principal.as_ref().ok_or_else(malformed)?;
    let who = if principal.display.is_empty() {
        &principal.id
    } else {
        &principal.display
    };
    let mut m = Map::new();
    put(&mut m, "principal", who.as_str());
    put(&mut m, "via", via);
    put(&mut m, "decision", decision_name(d.decision)?);
    put(&mut m, "scope", scope_name(d.scope)?);
    put_time(&mut m, "at", d.time.as_ref());
    put(&mut m, "voided", d.voided);
    if d.voided {
        put(&mut m, "void_reason", d.void_reason.as_str());
    }
    Ok(Value::Object(m))
}

/// `get_approval`'s `approval`, with the challenges this process began.
pub(crate) fn approval_detail(a: &Approval, lim: &Limits, started: Vec<Value>) -> Reply {
    let mut m = approval_summary(a, lim)?;
    put(&mut m, "generation", a.generation);
    put(&mut m, "grant_hash", a.grant_hash.as_str());
    let decisions = a
        .decisions
        .iter()
        .map(decision_view)
        .collect::<Result<Vec<_>, _>>()?;
    put(&mut m, "decisions", decisions);
    put(&mut m, "challenges_started_here", started);
    Ok(Value::Object(m))
}

/// One `challenges_started_here` item. Never a URL, user code or device code: the daemon's
/// `GetChallenge` answer carries none.
pub(crate) fn challenge(c: &GetChallengeResponse) -> Reply {
    let (state, failure) = match ChallengeState::try_from(c.state).map_err(|_| malformed())? {
        ChallengeState::Waiting => ("pending", None),
        ChallengeState::Completed => ("completed", None),
        ChallengeState::Failed if c.failure == "expired" => ("expired", None),
        ChallengeState::Failed => ("failed", Some(c.failure.as_str())),
        ChallengeState::Cancelled => ("failed", Some("cancelled")),
        ChallengeState::Unspecified => return Err(malformed()),
    };
    let mut m = Map::new();
    put(&mut m, "challenge_id", c.challenge_id.as_str());
    put(&mut m, "state", state);
    if let Some(f) = failure {
        put(&mut m, "failure", f);
    }
    put_time(&mut m, "expires_at", c.expires_time.as_ref());
    Ok(Value::Object(m))
}

/// `system | runtime | agent:<id> | principal:<display>` from an entry's `actor`.
fn actor(a: &Value) -> Result<String, ToolError> {
    let s = |k: &str| a.get(k).and_then(Value::as_str);
    Ok(match s("kind").ok_or_else(malformed)? {
        "system" => "system".into(),
        "runtime" => "runtime".into(),
        "break_glass" => "break_glass".into(),
        "agent" => format!("agent:{}", s("agent_id").ok_or_else(malformed)?),
        "principal" => {
            let who = s("display")
                .or_else(|| s("principal_id"))
                .ok_or_else(malformed)?;
            format!("principal:{who}")
        }
        _ => return Err(malformed()),
    })
}

/// `LedgerEntrySummary`. `entry_json` is parsed as data, never trusted: the decision's fields
/// are read from it, the first item's tool name and call and an OCSF event's summary are
/// quoted, and `raw` holds the whole entry (capped) only when asked for.
pub(crate) fn entry_summary(e: &LedgerEntry, lim: &Limits, raw: bool) -> Reply {
    let core: Value = serde_json::from_str(&e.entry_json).map_err(|_| malformed())?;
    let mut m = Map::new();
    put(&mut m, "stream_id", e.stream_id.as_str());
    put(&mut m, "seq", e.seq);
    put(&mut m, "ts", e.ts.as_str());
    put(&mut m, "kind", e.kind.as_str());
    put(&mut m, "hash", e.hash.as_str());
    let item = core
        .pointer("/payload/items")
        .and_then(Value::as_array)
        .and_then(|i| i.first());
    if let Some(d) = core.get("decision") {
        let verdict = d.get("verdict").and_then(Value::as_str);
        let verdict = ["allow", "ask", "deny"]
            .into_iter()
            .find(|v| Some(*v) == verdict)
            .ok_or_else(malformed)?;
        put(&mut m, "verdict", verdict);
        if let Some(c) = d.get("reason_code").and_then(Value::as_str) {
            put(&mut m, "reason_code", c);
        }
        let rules = d.get("rule_ids").and_then(Value::as_array).cloned();
        put(&mut m, "rule_ids", rules.unwrap_or_default());
        let approval = d
            .pointer("/approval_ids/0")
            .or_else(|| item.and_then(|i| i.get("approval_id")))
            .and_then(Value::as_str);
        if let Some(id) = approval {
            put(&mut m, "approval_id", id);
        }
    }
    let actor_v = core.get("actor").ok_or_else(malformed)?;
    put(&mut m, "actor", actor(actor_v)?);
    let source = if actor_v.get("kind").and_then(Value::as_str) == Some("agent") {
        UntrustedSource::Agent
    } else {
        UntrustedSource::Runtime
    };
    let fields = quoted_fields(e, &core, item, source, lim, raw);
    if fields != UntrustedFields::default() {
        put(&mut m, "untrusted", untrusted(&fields));
    }
    Ok(Value::Object(m))
}

/// The agent- or runtime-written parts of an entry, each quoted.
fn quoted_fields(
    e: &LedgerEntry,
    core: &Value,
    item: Option<&Value>,
    source: UntrustedSource,
    lim: &Limits,
    raw: bool,
) -> UntrustedFields {
    let mut fields = UntrustedFields::default();
    if let Some(i) = item {
        fields.tool = i
            .get("tool")
            .and_then(Value::as_str)
            .map(|t| quote(source, t, TOOL_NAME_CAP));
        fields.arguments = i
            .get("call")
            .map(|c| quote(source, &c.to_string(), lim.untrusted_value));
    }
    // An OCSF event's extracted fields (design/04 §3.6), quoted like any runtime text.
    if let Some(summary) = core
        .pointer("/payload/summary")
        .filter(|_| e.kind == "ocsf")
    {
        fields.ocsf_summary = Some(quote(source, &summary.to_string(), lim.untrusted_value));
    }
    if raw {
        fields.raw = Some(quote(source, &e.entry_json, lim.raw_entry));
    }
    fields
}

/// The entry's `decision.bundle_hash`, for `GetRule`.
pub(crate) fn entry_bundle(e: &LedgerEntry) -> Option<String> {
    let core: Value = serde_json::from_str(&e.entry_json).ok()?;
    core.pointer("/decision/bundle_hash")?
        .as_str()
        .map(str::to_owned)
}
