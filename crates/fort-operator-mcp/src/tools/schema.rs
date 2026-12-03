//! The tools' names, descriptions and JSON Schemas, written out as design/09 §2.5 gives them
//! (with plan decision 4's corrections to the fields the API carries). Each schema carries the
//! `$defs` it references, so it stands alone in `tools/list`.

use std::collections::BTreeSet;
use std::sync::Arc;

use rmcp::model::{JsonObject, Tool};
use serde_json::{Map, Value, json};

/// The agent states the API reports (`AgentState`, lower case).
pub(crate) const AGENT_STATES: [&str; 12] = [
    "pending",
    "creating",
    "running",
    "updating",
    "restarting",
    "crashed",
    "stopping",
    "stopped",
    "deleting",
    "deleted",
    "failed",
    "completed",
];

fn defs() -> Value {
    json!({
      "AgentRef":   { "type": "string", "description": "Agent as <project>/<name>, <name> (default project), or ULID", "pattern": "^([a-z][a-z0-9-]{0,30}/)?[a-z][a-z0-9-]{0,62}$|^[0-9A-HJKMNP-TV-Z]{26}$" },
      "ApprovalId": { "type": "string", "pattern": "^[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{26}$" },
      "Ts":         { "type": "string", "format": "date-time" },
      "PageToken":  { "type": "string", "maxLength": 2048 },
      "Untrusted":  { "type": "object", "required": ["untrusted","source","value","bytes","truncated","sha256"],
                      "properties": { "untrusted": {"const": true}, "source": {"enum": ["agent","runtime"]},
                                      "value": {"type": "string"}, "bytes": {"type": "integer"},
                                      "truncated": {"type": "boolean"}, "sha256": {"type": "string"} } },
      "AgentSummary": { "type": "object", "properties": {
          "id": {"type": "string"}, "project": {"type": "string"}, "name": {"type": "string"},
          "status": {"enum": AGENT_STATES},
          "generation": {"type": "integer"}, "stopped": {"type": "boolean"},
          "stop_scope": {"enum": ["agent","all"]}, "image_digest": {"type": "string"},
          "bundle_hash": {"type": "string"}, "providers": {"type": "array", "items": {"type": "string"}} } },
      "ApprovalSummary": { "type": "object", "properties": {
          "id": {"type": "string"},
          "agent": {"type": "object", "properties": {
              "id": {"type": "string"}, "name": {"type": "string"}, "project_id": {"type": "string"} } },
          "state": {"enum": ["pending","approved","denied","expired","refused"]},
          "requested_at": {"$ref": "#/$defs/Ts"}, "expires_at": {"$ref": "#/$defs/Ts"},
          "rule_ids": {"type": "array", "items": {"type": "string"}},
          "server": {"type": "string", "description": "tool server name (operator-defined)"},
          "grant_hash_prefix": {"type": "string", "description": "first 16 hex of the grant hash; identifies the exact call (APR-017)"},
          "approvals": {"type": "object", "description": "two-person approvals (design/03 §3.15, APR-025): approves that count so far (never voided ones), approves needed, and who recorded each; voided approves are listed separately with their reason",
              "properties": {"recorded": {"type": "integer"}, "required": {"type": "integer"},
                  "approvers": {"type": "array", "items": {"type": "object", "properties": {
                      "principal": {"type": "string"}, "via": {"enum": ["slack","oidc","probe"]}, "at": {"$ref": "#/$defs/Ts"}}}},
                  "voided": {"type": "array", "items": {"type": "object", "properties": {
                      "principal": {"type": "string"}, "reason": {"type": "string"}}}}}},
          "untrusted": {"type": "object", "properties": {
              "tool": {"$ref": "#/$defs/Untrusted"}, "arguments": {"$ref": "#/$defs/Untrusted"} } } } },
      "LedgerEntrySummary": { "type": "object", "properties": {
          "stream_id": {"type": "string"}, "seq": {"type": "integer"}, "ts": {"$ref": "#/$defs/Ts"},
          "kind": {"type": "string"}, "hash": {"type": "string"},
          "verdict": {"enum": ["allow","ask","deny"]}, "reason_code": {"type": "string"},
          "rule_ids": {"type": "array", "items": {"type": "string"}}, "approval_id": {"type": "string"},
          "actor": {"type": "string", "description": "system | runtime | agent:<id> | principal:<display>"},
          "untrusted": {"type": "object", "properties": {
              "tool": {"$ref": "#/$defs/Untrusted"}, "arguments": {"$ref": "#/$defs/Untrusted"},
              "ocsf_summary": {"$ref": "#/$defs/Untrusted"}, "raw": {"$ref": "#/$defs/Untrusted"} } } } }
    })
}

fn refs(v: &Value, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(m) => {
            if let Some(Value::String(r)) = m.get("$ref")
                && let Some(name) = r.strip_prefix("#/$defs/")
            {
                out.insert(name.to_owned());
            }
            m.values().for_each(|x| refs(x, out));
        }
        Value::Array(a) => a.iter().for_each(|x| refs(x, out)),
        _ => {}
    }
}

/// `v` with the `$defs` it references, directly or through another definition.
fn standalone(v: Value) -> Arc<JsonObject> {
    let all = defs();
    let mut need = BTreeSet::new();
    refs(&v, &mut need);
    loop {
        let before = need.len();
        for n in need.clone() {
            if let Some(d) = all.get(&n) {
                refs(d, &mut need);
            }
        }
        if need.len() == before {
            break;
        }
    }
    let mut m = match v {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    let used: Map<String, Value> = need
        .into_iter()
        .filter_map(|n| all.get(&n).map(|d| (n, d.clone())))
        .collect();
    if !used.is_empty() {
        m.insert("$defs".into(), Value::Object(used));
    }
    Arc::new(m)
}

fn tool(name: &'static str, description: &'static str, input: Value, output: Value) -> Tool {
    Tool::new_with_raw(name, Some(description.into()), standalone(input))
        .with_raw_output_schema(standalone(output))
}

fn page_size() -> Value {
    json!({"type": "integer", "minimum": 1, "maximum": 200, "default": 50})
}

pub(crate) fn list_agents() -> Tool {
    tool(
        "list_agents",
        "List agents and their state. Use get_agent for details.",
        json!({ "type": "object", "additionalProperties": false, "properties": {
            "project": {"type": "string", "pattern": "^[a-z][a-z0-9-]{0,30}$"},
            "status": {"enum": AGENT_STATES},
            "page_size": page_size(),
            "page_token": {"$ref": "#/$defs/PageToken"} } }),
        json!({ "type": "object", "required": ["agents"], "properties": {
            "agents": {"type": "array", "items": {"$ref": "#/$defs/AgentSummary"}},
            "next_page_token": {"type": "string"} } }),
    )
}

pub(crate) fn get_agent() -> Tool {
    tool(
        "get_agent",
        "Show one agent: its state, runtime details, stop, and recent gate decisions.",
        json!({ "type": "object", "additionalProperties": false, "required": ["agent"], "properties": {
            "agent": {"$ref": "#/$defs/AgentRef"},
            "recent_decisions": {"type": "integer", "minimum": 0, "maximum": 50, "default": 10} } }),
        json!({ "type": "object", "required": ["agent"], "properties": {
            "agent": {"allOf": [{"$ref": "#/$defs/AgentSummary"}, {"type": "object", "properties": {
                "sandbox_id": {"type": "string"}, "policy_version": {"type": "integer"},
                "binaries": {"type": "array", "items": {"type": "string"}},
                "tools": {"type": "array", "items": {"type": "string"}},
                "created_at": {"$ref": "#/$defs/Ts"} }}]},
            "stop": {"type": "object", "properties": {"scope": {"enum": ["agent","all"]}}},
            "recent_decisions": {"type": "array", "items": {"$ref": "#/$defs/LedgerEntrySummary"}},
            "recent_decisions_truncated": {"type": "boolean"},
            "omitted": {"type": "array", "items": {"type": "string"}, "description": "sections left out for lack of permission"} } }),
    )
}

pub(crate) fn explain_denial() -> Tool {
    tool(
        "explain_denial",
        "Explain a denial or hold: what it means, which rule or approval caused it, and what to do. Pass the reason_code the agent received, or a ledger entry, or an agent to explain its latest denial.",
        json!({ "type": "object", "additionalProperties": false, "oneOf": [
              {"required": ["reason_code"]}, {"required": ["entry"]}, {"required": ["agent"]} ],
            "properties": {
              "reason_code": {"type": "string", "maxLength": 128},
              "entry": {"type": "object", "additionalProperties": false, "required": ["stream_id","seq"],
                        "properties": {"stream_id": {"type": "string"}, "seq": {"type": "integer", "minimum": 1}}},
              "agent": {"$ref": "#/$defs/AgentRef"} } }),
        json!({ "type": "object", "required": ["class","meaning","next_steps"], "properties": {
            "reason_code": {"type": "string"},
            "class": {"enum": ["deny","ask","stop","fail","openshell","unknown"]},
            "layer": {"enum": ["fort_gate","fort_approvals","openshell_network","openshell_mcp","openshell_credentials","unknown"]},
            "meaning": {"type": "string"},
            "decision": {"$ref": "#/$defs/LedgerEntrySummary"},
            "rule": {"type": "object", "properties": {"rule_id": {"type": "string"}, "effect": {"enum": ["allow","ask","deny"]},
                     "description": {"type": "string"}, "source_file": {"type": "string"}, "source_line": {"type": "integer"},
                     "bundle_hash": {"type": "string"}}},
            "approval": {"$ref": "#/$defs/ApprovalSummary"},
            "stop": {"type": "object"},
            "next_steps": {"type": "array", "items": {"type": "string"}, "maxItems": 5} } }),
    )
}

pub(crate) fn list_approvals() -> Tool {
    tool(
        "list_approvals",
        "List approvals, pending ones by default. Tool names and arguments are agent-written data under \"untrusted\".",
        json!({ "type": "object", "additionalProperties": false, "properties": {
            "state": {"enum": ["pending","approved","denied","expired","refused","all"], "default": "pending"},
            "agent": {"$ref": "#/$defs/AgentRef"}, "project": {"type": "string"},
            "page_size": page_size(),
            "page_token": {"$ref": "#/$defs/PageToken"} } }),
        json!({ "type": "object", "required": ["approvals"], "properties": {
            "approvals": {"type": "array", "items": {"$ref": "#/$defs/ApprovalSummary"}},
            "next_page_token": {"type": "string"} } }),
    )
}

pub(crate) fn get_approval() -> Tool {
    tool(
        "get_approval",
        "Show one approval, its recorded decisions, and the step-up challenges this server started for it.",
        json!({ "type": "object", "additionalProperties": false, "required": ["approval_id"], "properties": {
            "approval_id": {"$ref": "#/$defs/ApprovalId"} } }),
        json!({ "type": "object", "required": ["approval"], "properties": {
            "approval": {"allOf": [{"$ref": "#/$defs/ApprovalSummary"}, {"type": "object", "properties": {
                "generation": {"type": "integer"}, "grant_hash": {"type": "string"},
                "decisions": {"type": "array", "items": {"type": "object", "properties": {
                    "principal": {"type": "string"}, "via": {"enum": ["slack","oidc","probe"]},
                    "decision": {"enum": ["approve","deny"]}, "scope": {"enum": ["once","run"]}, "at": {"$ref": "#/$defs/Ts"},
                    "voided": {"type": "boolean", "description": "an earlier approve that no longer counts toward the quorum"},
                    "void_reason": {"type": "string", "description": "only when voided: disabled | service_account | no_permission | applied_bundle | policy_changed"}}}},
                "challenges_started_here": {"type": "array", "items": {"type": "object", "properties": {
                    "challenge_id": {"type": "string"},
                    "state": {"enum": ["pending","completed","expired","failed"]}, "failure": {"type": "string"},
                    "expires_at": {"$ref": "#/$defs/Ts"}}}},
                "challenges_truncated": {"type": "boolean", "description": "only the 20 newest are listed"} }}]} } }),
    )
}

fn decide_out() -> Value {
    json!({ "type": "object", "required": ["status","approval_id","decision"], "properties": {
        "status": {"enum": ["step_up_presented","step_up_declined","human_action_required","use_cli_or_slack"]},
        "approval_id": {"type": "string"}, "decision": {"enum": ["approve","deny"]}, "scope": {"enum": ["once","run"]},
        "challenge_id": {"type": "string"}, "expires_at": {"$ref": "#/$defs/Ts"},
        "presented_via": {"enum": ["elicitation_url","elicitation_form","tool_result","none"]},
        "human_action": {"type": "object", "description": "only when presented_via = tool_result",
            "properties": {"verification_uri": {"type": "string"}, "user_code": {"type": "string"}, "instructions": {"type": "string"}}},
        "next": {"type": "string"} } })
}

pub(crate) fn approve() -> Tool {
    tool(
        "approve",
        "Start approving a pending approval. This only begins a human sign-in step-up; a person must finish it in their own browser (or approve in Slack). It never completes the approval.",
        json!({ "type": "object", "additionalProperties": false, "required": ["approval_id"], "properties": {
            "approval_id": {"$ref": "#/$defs/ApprovalId"},
            "scope": {"enum": ["once","run"], "default": "once",
                      "description": "once = this exact call once; run = same tool and arguments for the rest of this agent's run"} } }),
        decide_out(),
    )
}

pub(crate) fn deny() -> Tool {
    tool(
        "deny",
        "Start denying a pending approval. This only begins a human sign-in step-up; a person must finish it in their own browser (or deny in Slack). It never completes the denial.",
        json!({ "type": "object", "additionalProperties": false, "required": ["approval_id"], "properties": {
            "approval_id": {"$ref": "#/$defs/ApprovalId"} } }),
        decide_out(),
    )
}

/// `stop_agent`'s fixed `release` text.
pub(crate) const RELEASE: &str = "Releasing a stop is not available here. A principal with system:admin runs `fort agent release <agent>` in a terminal.";

const REASON: &str = "Fort keeps the first 256 characters (design/03 StopReason)";

pub(crate) fn stop_agent() -> Tool {
    tool(
        "stop_agent",
        "Stop one agent now: every governed tool call it makes is denied until an admin releases the stop. Releasing is not available here.",
        json!({ "type": "object", "additionalProperties": false, "required": ["agent"], "properties": {
            "agent": {"$ref": "#/$defs/AgentRef"},
            "reason": {"type": "string", "description": REASON} } }),
        json!({ "type": "object", "required": ["stopped","agent"], "properties": {
            "stopped": {"type": "boolean"}, "already_stopped": {"type": "boolean"},
            "runtime_stop_pending": {"type": "boolean", "description": RUNTIME_STOP_PENDING},
            "agent": {"$ref": "#/$defs/AgentSummary"},
            "release": {"type": "string", "const": RELEASE} } }),
    )
}

/// `stop_agent`'s `runtime_stop_pending`: the daemon's `!already`, never a confirmation
/// (design/09 §2.5, SPA-364).
const RUNTIME_STOP_PENDING: &str = "true: this call engaged the stop (the gate already denies the agent's calls); sandbox shutdown is not yet confirmed. false: the agent was already stopped before this call; it does not mean the sandbox has stopped.";

pub(crate) fn stop_all() -> Tool {
    tool(
        "stop_all",
        "Stop ALL agents now. It needs a confirmation: a dialog when the client supports one, otherwise a second call with the confirmation value this tool returns.",
        json!({ "type": "object", "additionalProperties": false, "properties": {
            "reason": {"type": "string", "description": REASON},
            "confirmation": {"type": "string", "pattern": "^[A-Z2-7]{26}$",
                             "description": "Value returned by a previous stop_all call, when the client cannot show a confirmation dialog"} } }),
        json!({ "type": "object", "required": ["status"], "properties": {
            "status": {"enum": ["stopped","confirmation_required","cancelled"]},
            "stop_id": {"type": "string"},
            "agents_affected": {"type": "integer"}, "refused_approvals": {"type": "integer"},
            "persisted": {"type": "boolean", "description": "false: in effect in memory only while Fort retries saving it (STP-007)"}, "warning": {"type": "string"},
            "confirmation": {"type": "string"}, "confirmation_expires_at": {"$ref": "#/$defs/Ts"}, "next": {"type": "string"} } }),
    )
}

pub(crate) fn query_ledger() -> Tool {
    tool(
        "query_ledger",
        "Query the evidence ledger. Agent-written values appear only under \"untrusted\".",
        json!({ "type": "object", "additionalProperties": false, "properties": {
            "stream_id": {"type": "string", "pattern": "^(system|gateway|agent:[0-9A-HJKMNP-TV-Z]{26}|tools:[0-9A-HJKMNP-TV-Z]{26})$"},
            "agent": {"$ref": "#/$defs/AgentRef"},
            "kinds": {"type": "array", "items": {"type": "string", "pattern": "^[a-z_]{2,40}$"}, "maxItems": 10},
            "since": {"$ref": "#/$defs/Ts"}, "until": {"$ref": "#/$defs/Ts"},
            "reason_code": {"type": "string", "maxLength": 128},
            "approval_id": {"$ref": "#/$defs/ApprovalId"},
            "order": {"enum": ["asc","desc"], "default": "desc"},
            "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 20},
            "page_token": {"$ref": "#/$defs/PageToken"},
            "include_raw": {"type": "boolean", "default": false} } }),
        json!({ "type": "object", "required": ["entries"], "properties": {
            "entries": {"type": "array", "items": {"$ref": "#/$defs/LedgerEntrySummary"}},
            "next_page_token": {"type": "string"} } }),
    )
}

pub(crate) fn verify_ledger() -> Tool {
    tool(
        "verify_ledger",
        "Verify the evidence ledger's hash chains and signatures: on the server, or from a local export tar under the allowed folders.",
        json!({ "type": "object", "additionalProperties": false, "oneOf": [
              {"properties": {"mode": {"const": "server"}}, "required": ["mode"]},
              {"properties": {"mode": {"const": "export"}}, "required": ["mode","export_path"]} ],
            "properties": {
              "mode": {"enum": ["server","export"]},
              "stream_id": {"type": "string"}, "from_seq": {"type": "integer", "minimum": 1}, "to_seq": {"type": "integer", "minimum": 1},
              "export_path": {"type": "string", "maxLength": 4096},
              "trusted_key": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
              "baseline_path": {"type": "string", "maxLength": 4096} } }),
        json!({ "type": "object", "required": ["valid","findings"], "properties": {
            "valid": {"type": "boolean"}, "mode": {"enum": ["server","export"]},
            "anchored": {"type": "boolean", "description": "export mode: verified against trusted_key"},
            "entries_checked": {"type": "integer"}, "checkpoints_checked": {"type": "integer"},
            "findings": {"type": "array", "maxItems": 100, "items": {"type": "object", "properties": {
                "code": {"type": "string"}, "severity": {"enum": ["error","warn","info"]},
                "stream_id": {"type": "string"}, "seq": {"type": "integer"}, "detail": {"type": "string"}}}},
            "findings_truncated": {"type": "boolean"} } }),
    )
}

pub(crate) fn policy_diff() -> Tool {
    let names = json!({"type": "array", "items": {"type": "string"}});
    tool(
        "policy_diff",
        "Compare a local policy repo with the active bundle (or the one with the given hash). File contents are never returned.",
        json!({ "type": "object", "additionalProperties": false, "properties": {
            "path": {"type": "string", "maxLength": 4096, "default": "."},
            "against": {"type": "string", "pattern": "^(active|[0-9a-f]{64})$", "default": "active"} } }),
        json!({ "type": "object", "required": ["valid","bundle_hash"], "properties": {
            "valid": {"type": "boolean"}, "bundle_hash": {"type": "string"}, "against": {"type": "string"},
            "diagnostics": {"type": "array", "maxItems": 100, "items": {"type": "object", "properties": {
                "severity": {"enum": ["error","warning"]}, "code": {"type": "string"}, "file": {"type": "string"},
                "line": {"type": "integer"}, "message": {"type": "string"}}}},
            "diagnostics_truncated": {"type": "boolean"},
            "diff_truncated": {"type": "boolean"},
            "diff": {"type": "object", "properties": {
                "projects_added": names, "projects_removed": names,
                "agents_added": names, "agents_removed": names,
                "agents_changed": {"type": "array", "items": {"type": "object", "properties": {
                    "agent": {"type": "string"}, "fields": names, "requires_restart": {"type": "boolean"}}}},
                "tools_added": names, "tools_removed": names, "tools_changed": names }} } }),
    )
}

pub(crate) fn stats() -> Tool {
    let mut agents = Map::new();
    agents.insert("total".into(), json!({"type": "integer"}));
    for s in AGENT_STATES {
        agents.insert(s.into(), json!({"type": "integer"}));
    }
    tool(
        "stats",
        "Counts of agents by state, pending approvals, projects, tool servers and ledger entries.",
        json!({ "type": "object", "additionalProperties": false, "properties": {} }),
        json!({ "type": "object", "properties": {
            "agents": {"type": "object", "properties": agents},
            "approvals": {"type": "object", "properties": {"pending": {"type": "integer"}}},
            "projects": {"type": "integer"}, "tool_servers": {"type": "integer"},
            "ledger": {"type": "object", "properties": {"entries": {"type": "integer"}, "streams": {"type": "integer"}}},
            "gate_decisions_since_boot": {"type": "integer"},
            "boot_time": {"$ref": "#/$defs/Ts"} } }),
    )
}

pub(crate) fn explain_agent() -> Tool {
    tool(
        "explain_agent",
        "Explain in plain words what an agent is allowed to do, generated from the applied policy (never hand-written).",
        json!({ "type": "object", "additionalProperties": false, "required": ["agent"], "properties": {
            "agent": {"$ref": "#/$defs/AgentRef"} } }),
        json!({ "type": "object", "required": ["card","text"], "properties": {
            "card": {"type": "object", "description": "AgentCard, proto3 JSON of design/06 §2.4 (fields: design/16 §2.1)"},
            "text": {"type": "string", "maxLength": 65536},
            "truncated": {"type": "boolean"},
            "generated_at": {"$ref": "#/$defs/Ts"} } }),
    )
}
