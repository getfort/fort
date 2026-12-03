//! `explain_denial` (design/09 §2.5): finds the reason code (given, from one ledger entry, or the
//! agent's latest non-allow decision), classifies it with the static catalogue, and adds the
//! rule, approval or stop behind it. Lookups the caller may not read, or whose object is
//! gone, are left out.

use fort_proto::v1::{
    GetAgentRequest, GetApprovalRequest, GetRuleRequest, LedgerEntry, Order, QueryLedgerRequest,
};
use rmcp::handler::server::router::tool::ToolRoute;
use serde::Deserialize;
use serde_json::{Value, json};
use tonic::Code;

use super::agents::{DECISION_KINDS, agent_id_of};
use super::approvals::approval_id;
use super::{Cx, Reply, malformed, not_found, progress, schema, set, views};
use crate::client::ClientError;
use crate::errors::ToolError;
use crate::limits::Limits;
use crate::server::OperatorMcp;

pub(super) fn routes() -> Vec<ToolRoute<OperatorMcp>> {
    vec![route!(schema::explain_denial(), explain_denial)]
}

/// One catalogue row: an exact code, or a prefix when `code` ends in `_`.
pub(crate) struct Row {
    pub(crate) code: &'static str,
    pub(crate) class: &'static str,
    pub(crate) layer: &'static str,
    pub(crate) meaning: &'static str,
}

#[rustfmt::skip]
const fn row(code: &'static str, class: &'static str, layer: &'static str, meaning: &'static str) -> Row {
    Row { code, class, layer, meaning }
}

const GATE: &str = "fort_gate";
const APPROVALS: &str = "fort_approvals";

/// design/09 §2.5's catalogue with design/02 §8.1's fixed codes. Exact codes win; otherwise the
/// longest matching prefix.
#[rustfmt::skip]
pub(crate) const CATALOGUE: &[Row] = &[
    row("arc_deny_no_matching_rule", "deny", GATE, "No rule allowed the call: default deny (POL-008)."),
    row("arc_deny_unknown_tool", "deny", GATE, "The tool is not declared by its server (POL-023)."),
    row("arc_deny_tool_server_not_allowed", "deny", GATE, "The tool server is not in the agent's tool access (POL-023)."),
    row("arc_deny_arguments_not_object", "deny", GATE, "The tool call's arguments were not a JSON object."),
    row("arc_deny_method_not_allowed", "deny", GATE, "The MCP method is not allowed (ENF-006)."),
    row("arc_deny_transport_not_allowed", "deny", GATE, "The MCP transport is not allowed (ENF-006)."),
    row("arc_deny_sandbox_unknown", "deny", GATE, "The request came from a sandbox Fort does not know."),
    row("arc_deny_sandbox_mismatch", "deny", GATE, "The request's sandbox does not match the agent's current generation."),
    row("arc_deny_entry_config", "deny", GATE, "The agent's entry configuration is missing or invalid."),
    row("arc_deny_target_unknown", "deny", GATE, "The request's target is not a known tool server."),
    row("arc_deny_server_unknown", "deny", GATE, "The tool server is not declared in the policy."),
    row("arc_deny_header_abuse", "deny", GATE, "The request carried headers Fort does not allow."),
    row("arc_deny_http_method", "deny", GATE, "The HTTP method is not allowed for MCP."),
    row("arc_deny_mcp_", "deny", GATE, "MCP protocol refusal: the request broke a protocol rule (ENF-006, design/02 §8.1)."),
    row("arc_deny_approval_cap", "deny", APPROVALS, "Too many approvals are pending for this agent (APR-007)."),
    row("arc_deny_approval_rate", "deny", APPROVALS, "Approvals were opened too fast (APR-009, APR-010)."),
    row("arc_deny_declined_", "deny", APPROVALS, "A human denied this exact call; identical retries are refused during the cooldown (ENF-018)."),
    row("arc_deny_limit_", "deny", GATE, "A limit set in the policy was exceeded."),
    row("arc_deny_a2a_", "deny", GATE, "An agent-to-agent call was refused."),
    row("arc_deny_", "deny", GATE, "A policy rule denied this tool call; the rest of the code is the rule's reason (design/01, R33)."),
    row("arc_ask_", "ask", APPROVALS, "The call needs a human approval; retry after it is approved. After expiry or a new generation the retry opens a new approval (design/03 §3.17)."),
    row("arc_stop_agent", "stop", GATE, "The stop switch is on for this agent."),
    row("arc_stop_all", "stop", GATE, "The stop switch is on for all agents."),
    row("arc_stop_tree", "stop", GATE, "The stop switch is on for this agent's tree."),
    row("arc_stop_", "stop", GATE, "The agent is stopped."),
    row("arc_fail_ledger_backpressure", "fail", GATE, "The evidence ledger could not record the decision in time, so it was denied (LED-005, LED-019)."),
    row("arc_fail_ledger_unavailable", "fail", GATE, "The evidence ledger was unavailable, so the decision was denied (LED-005, LED-019)."),
    row("arc_fail_ledger_disk", "fail", GATE, "The evidence ledger's disk is too full, so the decision was denied (LED-005, LED-019)."),
    row("arc_fail_policy_", "fail", GATE, "The policy engine could not decide (evaluation or request error, or no bundle loaded); fail closed (POL-018, ENF-011)."),
    row("arc_fail_", "fail", GATE, "Internal failure; fail closed (ENF-011)."),
    row("middleware_failed", "openshell", "openshell_mcp", "OpenShell could not reach Fort's gate (fortd down or slow)."),
    row("middleware_denied", "openshell", "openshell_mcp", "OpenShell's MCP middleware refused the request."),
    row("credential_endpoint_mismatch", "openshell", "openshell_credentials", "A credential placeholder was sent to a host outside its provider's endpoints (design/08 §4)."),
    row("policy_denied", "openshell", "openshell_network", "Destination or binary not allowed by the agent's network policy."),
];

const UNKNOWN: Row = row(
    "",
    "unknown",
    "unknown",
    "This code is not in Fort's catalogue.",
);

/// The row for `code`.
pub(crate) fn classify(code: &str) -> &'static Row {
    CATALOGUE
        .iter()
        .find(|r| r.code == code)
        .or_else(|| {
            CATALOGUE
                .iter()
                .filter(|r| r.code.ends_with('_') && code.starts_with(r.code))
                .max_by_key(|r| r.code.len())
        })
        .unwrap_or(&UNKNOWN)
}

/// The fixed next steps of a class (retries per design/03 §3.17).
fn steps(class: &str, code: &str) -> Vec<String> {
    if class == "ask"
        && let Some(id) = code
            .strip_prefix("arc_ask_")
            .and_then(|i| approval_id(i).ok())
    {
        let approve = format!("An approver can run approve(approval_id={id})");
        return vec![approve, "Retry the call once it is approved.".into()];
    }
    let s: &[&str] = match class {
        "deny" if code.starts_with("arc_deny_declined_") => &[
            "A human denied this exact call; retrying it is refused during the cooldown.",
            "Ask the person who denied it, or change the call.",
        ],
        "deny" => &[
            "Retrying the same call is denied again until the policy changes.",
            "Check the rule, then change the policy if the call should be allowed (policy_diff before fort apply).",
        ],
        "stop" => &[
            "Every governed tool call is denied while the stop is on.",
            "Release needs system:admin: fort agent release <agent> in a terminal.",
        ],
        "fail" => &[
            "Check stats for the daemon's state.",
            "Retry later: Fort could not decide safely, so it denied the call.",
        ],
        "openshell" => {
            &["Check the agent's network policy and providers (get_agent, policy_diff)."]
        }
        _ => &["Query the ledger for the entry that carries this code (query_ledger)."],
    };
    s.iter().map(|x| (*x).to_owned()).collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EntryRef {
    stream_id: String,
    seq: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainIn {
    reason_code: Option<String>,
    entry: Option<EntryRef>,
    agent: Option<String>,
}

/// `^[a-z][a-z0-9_]{0,127}$`: the shape of every reason code.
fn code_shape(c: &str) -> bool {
    c.len() <= 128
        && c.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && c.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A lookup the caller may not read, or whose object is gone: `None` instead of failing.
fn optional<T>(r: Result<T, ClientError>) -> Result<Option<T>, ToolError> {
    match r {
        Ok(v) => Ok(Some(v)),
        Err(ClientError::Rpc(f)) if matches!(f.code, Code::PermissionDenied | Code::NotFound) => {
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// A decision entry as `LedgerEntrySummary`, with the bundle it was evaluated against.
struct Decided {
    summary: Value,
    bundle: Option<String>,
    rule: Option<String>,
}

fn decided(e: &LedgerEntry, lim: &Limits) -> Result<Decided, ToolError> {
    Ok(Decided {
        summary: views::entry_summary(e, lim, false)?,
        bundle: views::entry_bundle(e),
        rule: views::deciding_rule(e),
    })
}

/// The code to explain, the agent it concerns (when known) and the entry that carries it.
struct Found {
    code: String,
    agent_id: Option<String>,
    decision: Option<Decided>,
}

fn code_of(d: &Decided) -> String {
    let c = d.summary.get("reason_code").and_then(Value::as_str);
    c.unwrap_or_default().to_owned()
}

async fn find(cx: &Cx<'_>, p: ExplainIn) -> Result<Found, ToolError> {
    match (p.reason_code, p.entry, p.agent) {
        (Some(code), None, None) => Ok(Found {
            code,
            agent_id: None,
            decision: None,
        }),
        (None, Some(e), None) => from_entry(cx, e).await,
        (None, None, Some(a)) => from_agent(cx, &a).await,
        _ => Err(ToolError::invalid_argument()),
    }
}

/// The code of one ledger entry.
async fn from_entry(cx: &Cx<'_>, e: EntryRef) -> Result<Found, ToolError> {
    if e.seq == 0 || e.stream_id.len() > 64 {
        return Err(ToolError::invalid_argument());
    }
    let req = QueryLedgerRequest {
        stream_ids: vec![e.stream_id.clone()],
        from_seq: e.seq,
        page_size: 1,
        order: Order::Asc.into(),
        ..QueryLedgerRequest::default()
    };
    let r = cx.mcp.daemon.query_ledger(req).await?;
    let entry = r.entries.iter().find(|x| x.seq == e.seq);
    let d = decided(entry.ok_or_else(not_found)?, &cx.mcp.settings.limits)?;
    Ok(Found {
        code: code_of(&d),
        agent_id: e.stream_id.strip_prefix("agent:").map(str::to_owned),
        decision: Some(d),
    })
}

/// The code of the agent's latest non-allow decision among its last 20.
async fn from_agent(cx: &Cx<'_>, a: &str) -> Result<Found, ToolError> {
    let agent_id = agent_id_of(cx, a).await?;
    let req = QueryLedgerRequest {
        agent_id: agent_id.clone(),
        kinds: DECISION_KINDS.map(str::to_owned).to_vec(),
        order: Order::Desc.into(),
        page_size: 20,
        ..QueryLedgerRequest::default()
    };
    let r = cx.mcp.daemon.query_ledger(req).await?;
    for entry in &r.entries {
        let d = decided(entry, &cx.mcp.settings.limits)?;
        if d.summary.get("verdict").and_then(Value::as_str) != Some("allow") {
            return Ok(Found {
                code: code_of(&d),
                agent_id: Some(agent_id),
                decision: Some(d),
            });
        }
    }
    Err(not_found())
}

async fn explain_denial(cx: Cx<'_>, p: ExplainIn) -> Reply {
    let mut found = find(&cx, p).await?;
    // An entry with no reason code, or text that is not a code, is class unknown (§2.5 tool 3);
    // such text is not echoed.
    let code = Some(found.code.clone()).filter(|c| code_shape(c));
    let row = code.as_deref().map_or(&UNKNOWN, classify);
    let code = code.unwrap_or_default();
    let mut out = json!({
        "class": row.class,
        "layer": row.layer,
        "meaning": row.meaning,
        "next_steps": steps(row.class, &code),
    });
    if !code.is_empty() {
        set(&mut out, "reason_code", code.as_str().into());
    }
    let approval = code
        .strip_prefix("arc_deny_declined_")
        .or_else(|| code.strip_prefix("arc_ask_"))
        .filter(|id| id.len() == 26);
    if let Some(id) = approval {
        add_approval(&cx, &mut out, id, row.class == "ask").await?;
    } else if row.class == "deny" && found.decision.is_none() {
        found.decision = latest(&cx, &code).await?;
    }
    if row.class == "stop"
        && let Some(id) = found.agent_id
    {
        add_stop(&cx, &mut out, id).await?;
    }
    if let Some(d) = found.decision {
        if row.class == "deny" {
            add_rule(&cx, &mut out, &d).await?;
        }
        set(&mut out, "decision", d.summary);
    }
    Ok(out)
}

/// The approval behind an `arc_ask_` or `arc_deny_declined_` code; for an ask, how to approve.
async fn add_approval(cx: &Cx<'_>, out: &mut Value, id: &str, ask: bool) -> Result<(), ToolError> {
    let req = GetApprovalRequest {
        approval_id: approval_id(id)?,
        raw: false,
    };
    let Some(a) = optional(cx.mcp.daemon.get_approval(req).await)? else {
        return Ok(());
    };
    if ask {
        let mut next = vec![format!("An approver can run approve(approval_id={})", a.id)];
        if let Some(t) = views::time(a.expires_time.as_ref()) {
            next.push(format!("Expires at {t}"));
        }
        next.extend(progress::next_step(&a));
        set(out, "next_steps", json!(next));
    }
    let summary = views::approval_summary(&a, &cx.mcp.settings.limits)?;
    set(out, "approval", Value::Object(summary));
    Ok(())
}

/// The latest decision entry with `code`.
async fn latest(cx: &Cx<'_>, code: &str) -> Result<Option<Decided>, ToolError> {
    let req = QueryLedgerRequest {
        reason_code: code.to_owned(),
        order: Order::Desc.into(),
        page_size: 1,
        ..QueryLedgerRequest::default()
    };
    let Some(r) = optional(cx.mcp.daemon.query_ledger(req).await)? else {
        return Ok(None);
    };
    r.entries
        .first()
        .map(|e| decided(e, &cx.mcp.settings.limits))
        .transpose()
}

async fn add_stop(cx: &Cx<'_>, out: &mut Value, agent_id: String) -> Result<(), ToolError> {
    let req = GetAgentRequest { agent_id };
    if let Some(a) = optional(cx.mcp.daemon.get_agent(req).await)?
        && let Some(scope) = views::stop_scope(a.stop_scope)?
    {
        set(out, "stop", json!({ "scope": scope }));
    }
    Ok(())
}

/// The rule behind the denied item, from the bundle the decision was evaluated against.
async fn add_rule(cx: &Cx<'_>, out: &mut Value, d: &Decided) -> Result<(), ToolError> {
    let (Some(rule_id), Some(bundle_hash)) = (d.rule.clone(), d.bundle.clone()) else {
        return Ok(());
    };
    let req = GetRuleRequest {
        project: String::new(),
        bundle_hash,
        rule_id,
    };
    if let Some(r) = optional(cx.mcp.daemon.get_rule(req).await)? {
        let rule = json!({
            "rule_id": r.rule_id, "effect": rule_effect(&r.outcome)?, "description": r.description,
            "source_file": r.source_file, "source_line": r.source_line, "bundle_hash": r.bundle_hash,
        });
        set(out, "rule", rule);
    }
    Ok(())
}

fn rule_effect(o: &str) -> Result<&'static str, ToolError> {
    ["allow", "ask", "deny"]
        .into_iter()
        .find(|x| *x == o)
        .ok_or_else(malformed)
}
