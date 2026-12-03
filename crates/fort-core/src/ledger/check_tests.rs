use serde_json::{Value, json};

use std::collections::BTreeSet;

use super::{AGENT as AGENT_STREAM, GATEWAY, SYSTEM, TOOLS, Writer, allowed_streams, writer};
use crate::ledger::EntryCore;
use crate::ledger_payload::EntryKind;

/// design/04 §7.1 `e2` (a denied tool call) and `e3` (a loss record).
pub(super) const E2: &str = r#"{"actor":{"agent_id":"01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","generation":3,"kind":"agent","sandbox_id":"sbx-7f3a"},"decision":{"bundle_hash":"aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0","engine_id":"cedar@4.14.0","layer":"fort_gate","reason_code":"arc_deny_no_delete","rule_ids":["ops.deny-delete"],"verdict":"deny"},"kind":"tool_call_decided","payload":{"batch":false,"decision_id":"01JB2K70000000000000000D01","deployment_bundle_hash":"aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0","http_method":"POST","items":[{"call":{"arguments":{"namespace":"prod"},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"delete_namespace"},"call_bytes":156,"call_hash":"91adb224ca4314e0b8a867e7b6c67d05a5e0526a43e6f5de5a22b36543faf550","index":0,"kind":"call","method":"tools/call","reason_code":"arc_deny_no_delete","rule_ids":["ops.deny-delete"],"tool":"delete_namespace","verdict":"deny"}],"latency_us":840,"mcp_revision":"2025-11-25","request_id":"5b0c6c1e-8f0e-4c55-9d1e-2b7f3c9a0d11","sandbox_id":"sbx-7f3a","server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"transport":"post"},"payload_version":1,"prev_hash":"4fe3ed566de6166e937b1b240a5c5274b66d41f8611537d04d33e66e095bd1ce","seq":1,"stream_id":"agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","ts":"2026-10-22T09:00:05.250Z","v":1}"#;
pub(super) const E3: &str = r#"{"actor":{"kind":"runtime"},"kind":"loss","payload":{"cause":"openshell_reported","dropped":12,"origin":"supervisor","sandbox_id":"sbx-7f3a","since_unix_ms":1792659604000,"source":"openshell_otlp"},"payload_version":1,"prev_hash":"615e0d5402b3d8d678a713f607ac40445ff93fc2413262a0813a101eecafc4b7","seq":2,"stream_id":"agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","ts":"2026-10-22T09:00:05.300Z","v":1}"#;

pub(super) const AGENT: &str = "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";

pub(super) fn with(
    base: &str,
    change: impl FnOnce(&mut Value),
) -> Result<EntryCore, serde_json::Error> {
    let mut v: Value = serde_json::from_str(base).unwrap();
    change(&mut v);
    serde_json::from_value(v)
}

/// An unbound sandbox's `mcp_decided` deny: on `system`, actor Runtime, no items.
pub(super) fn unbound(v: &mut Value) {
    v["kind"] = json!("mcp_decided");
    v["stream_id"] = json!("system");
    v["actor"] = json!({"kind": "runtime"});
    v["payload"]["items"] = json!([]);
    v["decision"] = json!({"layer": "fort_gate", "verdict": "deny", "reason_code": "arc_deny_sandbox_unknown",
        "rule_ids": [], "bundle_hash": "a".repeat(64), "engine_id": "cedar@4.14.0"});
}

#[test]
fn kinds_stay_on_their_streams() {
    assert!(with(E2, |_| {}).is_ok());
    assert!(with(E2, |v| v["stream_id"] = json!("system")).is_err());
    assert!(with(E2, |v| v["stream_id"] = json!("gateway")).is_err());
    assert!(with(E3, |v| v["stream_id"] = json!("gateway")).is_ok());
    assert!(with(E3, |v| v["stream_id"] = json!("system")).is_err());
}

#[test]
fn actors_fit_their_kind_and_stream() {
    assert!(with(E2, |v| v["actor"] = json!({"kind": "system"})).is_err());
    assert!(
        with(E2, |v| v["actor"]["agent_id"] =
            json!("01JB2K70000000000000000006"))
        .is_err()
    );
    assert!(
        with(
            E3,
            |v| v["actor"] = json!({"kind": "agent", "agent_id": "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C",
        "generation": 3, "sandbox_id": "s"})
        )
        .is_err()
    );
    assert!(with(E2, unbound).is_ok());
    assert!(
        with(E2, |v| {
            unbound(v);
            v["actor"] = json!({"kind": "agent", "agent_id": "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C",
                "generation": 3, "sandbox_id": "s"});
        })
        .is_err()
    );
}

#[test]
fn agent_stops_stay_on_their_stream() {
    let stop = |stream: &str, target: &str, scope: &str| {
        with(E3, |v| {
            v["kind"] = json!("stop_applied");
            v["stream_id"] = json!(stream);
            v["actor"] = json!({"kind": "system"});
            v["payload"] = json!({"stop_id": "01JB2K70000000000000000005", "scope": scope, "target": target, "via": "signal"});
        })
    };
    assert!(stop(AGENT, "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C", "agent").is_ok());
    assert!(stop("system", "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C", "agent").is_err());
    assert!(stop("system", "*", "all").is_ok());
    assert!(stop(AGENT, "*", "all").is_err());
}

/// design/04 §2.3, written out independently of `allowed_streams`: the kinds that may leave
/// `system` and where they go. Every other kind is `system`-only.
const OFF_SYSTEM: &[(&str, u8)] = &[
    ("tool_call_decided", AGENT_STREAM),
    ("mcp_decided", AGENT_STREAM | SYSTEM),
    ("gate_overload", AGENT_STREAM | SYSTEM),
    ("approval_opened", AGENT_STREAM),
    ("step_up_started", AGENT_STREAM),
    ("step_up_failed", AGENT_STREAM),
    ("approval_decided", AGENT_STREAM),
    ("approval_decision_recorded", AGENT_STREAM),
    ("approval_decision_voided", AGENT_STREAM),
    ("approval_expired", AGENT_STREAM),
    ("approval_refused", AGENT_STREAM),
    ("grant_created", AGENT_STREAM),
    ("grant_revoked", AGENT_STREAM),
    ("grant_expired", AGENT_STREAM),
    ("stop_applied", AGENT_STREAM | SYSTEM),
    ("stop_released", AGENT_STREAM | SYSTEM),
    ("tool_call_result", AGENT_STREAM),
    ("runtime_sandbox_committed", AGENT_STREAM | SYSTEM),
    ("runtime_sandbox_delete_committed", AGENT_STREAM | SYSTEM),
    ("runtime_policy_committed", AGENT_STREAM | SYSTEM),
    ("runtime_write_requested", AGENT_STREAM | SYSTEM),
    ("ocsf", AGENT_STREAM | GATEWAY),
    ("loss", AGENT_STREAM | GATEWAY),
    ("tool_server_deployed", TOOLS),
    ("tool_server_restarted", TOOLS),
    ("tool_server_unhealthy", TOOLS),
    ("tool_server_failed", TOOLS),
    ("tool_server_stopped", TOOLS),
    ("purge", AGENT_STREAM | SYSTEM | GATEWAY | TOOLS),
];

/// The 23 reconciler kinds: agent stream, actor System.
const RECONCILER: &[&str] = &[
    "agent_desired",
    "deploy_requested",
    "deployed",
    "deploy_failed",
    "policy_update_requested",
    "policy_updated",
    "policy_update_failed",
    "redeploy_requested",
    "agent_removal_requested",
    "sandbox_deleted",
    "agent_deleted",
    "agent_restarted",
    "agent_crash_loop",
    "sandbox_lost",
    "sandbox_restart_after_gateway",
    "agent_completed",
    "agent_stop_requested",
    "agent_stopped",
    "agent_start_requested",
    "stop_violation_corrected",
    "runtime_ungoverned_stop",
    "sandbox_adopted",
    "drift_detected",
    "drift_corrected",
];

#[test]
fn every_kind_has_the_streams_of_design_04() {
    for kind in EntryKind::ALL {
        let name = kind.as_str();
        let fallback = if RECONCILER.contains(&name) {
            AGENT_STREAM
        } else {
            SYSTEM
        };
        let expected = OFF_SYSTEM
            .iter()
            .find(|(k, _)| *k == name)
            .map_or(fallback, |(_, s)| *s);
        assert_eq!(allowed_streams(*kind), expected, "{name}");
    }
}

/// design/04 §2.3's actor column, written out independently of `writer`.
#[test]
fn every_kind_has_the_writer_of_design_04() {
    let runtime: BTreeSet<&str> = [
        "tool_call_result",
        "ocsf",
        "runtime_sandbox_committed",
        "runtime_sandbox_delete_committed",
        "runtime_policy_committed",
        "runtime_provider_committed",
        "runtime_profiles_committed",
        "runtime_unattributed_commit",
        "relay_rejected",
    ]
    .into();
    let not_agent: BTreeSet<&str> = [
        "step_up_started",
        "step_up_failed",
        "approval_decided",
        "grant_created",
        "stop_applied",
        "stop_released",
        "tool_secret_set",
        "tool_secret_deleted",
        "bundle_applied",
        "bundle_preapproved",
        "ledger_exported",
        "ledger_heads_accepted",
        "probe_run",
        "identity_changed",
        "role_changed",
        "break_glass_session",
        "provider_registered",
        "provider_registration_failed",
        "provider_rotated",
        "provider_deleted",
        "project_created",
    ]
    .into();
    for kind in EntryKind::ALL {
        let name = kind.as_str();
        let expected = match name {
            "tool_call_decided" | "approval_opened" | "mcp_decided" => Writer::Agent,
            "approval_decision_recorded" => Writer::Principal,
            "loss" => Writer::RuntimeOrSystem,
            _ if runtime.contains(name) => Writer::Runtime,
            _ if not_agent.contains(name) => Writer::PrincipalOrSystem,
            _ => Writer::System,
        };
        assert_eq!(writer(*kind, false), expected, "{name}");
    }
    assert_eq!(writer(EntryKind::McpDecided, true), Writer::Runtime);
}

#[test]
fn fixed_writers_are_enforced() {
    let system_kind = |kind: &str, payload: Value, actor: Value| {
        with(E3, |v| {
            v["kind"] = json!(kind);
            v["stream_id"] = json!("system");
            v["actor"] = actor;
            v["payload"] = payload;
        })
    };
    let overload = json!({"window_ms": 10000, "counts_by_code": {"arc_fail_overloaded": 3}});
    let p =
        json!({"kind": "principal", "principal_id": "01JB2K70000000000000000008", "via": "cli"});
    assert!(system_kind("gate_overload", overload.clone(), json!({"kind": "system"})).is_ok());
    assert!(system_kind("gate_overload", overload.clone(), p).is_err());
    assert!(system_kind("gate_overload", overload, json!({"kind": "runtime"})).is_err());
    let stop = json!({"cause": "sigterm", "uptime_ms": 1, "drained": true});
    assert!(system_kind("daemon_stop", stop.clone(), json!({"kind": "runtime"})).is_err());
    let relay = json!({"reason": "attest_replay", "count": 2});
    assert!(system_kind("relay_rejected", relay.clone(), json!({"kind": "runtime"})).is_ok());
    assert!(system_kind("relay_rejected", relay, json!({"kind": "system"})).is_err());
    // Counts that record nothing are refused.
    let empty = json!({"window_ms": 10000, "counts_by_code": {}});
    assert!(system_kind("gate_overload", empty, json!({"kind": "system"})).is_err());
    let zero = json!({"window_ms": 10000, "counts_by_code": {"arc_fail_overloaded": 0}});
    assert!(system_kind("gate_overload", zero, json!({"kind": "system"})).is_err());
}

/// `runtime_write_requested`: actor System, on an agent stream with every `AgentCommon` field
/// and on `system` with none.
#[test]
fn runtime_write_requested_carries_agent_common_only_on_agent_streams() {
    let write = |stream: &str, common: bool, actor: Value| {
        with(E3, |v| {
            v["kind"] = json!("runtime_write_requested");
            v["stream_id"] = json!(stream);
            v["actor"] = actor;
            v["payload"] = json!({"op_id": "0f8fad5b-d9cb-469f-a165-70867728950e",
                "write": "ensure_project", "target": "fort", "cause": "project_missing"});
            if common {
                v["payload"]["generation"] = json!(3);
                v["payload"]["bundle_hash"] = json!("a".repeat(64));
                v["payload"]["intent_hash"] = json!("b".repeat(64));
            }
        })
    };
    let system = || json!({"kind": "system"});
    assert!(write(AGENT, true, system()).is_ok());
    assert!(write("system", false, system()).is_ok());
    assert!(write(AGENT, false, system()).is_err());
    assert!(write("system", true, system()).is_err());
    assert!(write("gateway", false, system()).is_err());
    assert!(write(AGENT, true, json!({"kind": "runtime"})).is_err());
    let p =
        json!({"kind": "principal", "principal_id": "01JB2K70000000000000000008", "via": "cli"});
    assert!(write("system", false, p).is_err());
    // Some but not all of the `AgentCommon` fields.
    let partial = with(E3, |v| {
        v["kind"] = json!("runtime_write_requested");
        v["stream_id"] = json!(AGENT);
        v["actor"] = system();
        v["payload"] = json!({"generation": 3, "op_id": "0f8fad5b-d9cb-469f-a165-70867728950e",
            "write": "stop", "target": "sbx-7f3a", "cause": "stop_switch"});
    });
    assert!(partial.is_err());
}

/// The verifier accepts every provider write value of `runtime_write_requested` on `system`
/// (design/04 §2.3, RTM-011) and still refuses a value outside the list.
#[test]
fn runtime_write_requested_provider_writes() {
    let write = |value: &str| {
        with(E3, |v| {
            v["kind"] = json!("runtime_write_requested");
            v["stream_id"] = json!("system");
            v["actor"] = json!({"kind": "system"});
            v["payload"] = json!({"op_id": "0f8fad5b-d9cb-469f-a165-70867728950e",
                "write": value, "target": "anthropic", "cause": "api_delete"});
        })
    };
    for value in ["create_provider", "rotate_provider", "delete_provider"] {
        assert!(write(value).is_ok(), "{value}");
    }
    assert!(write("update_provider").is_err());
    assert!(write("").is_err());
}

/// The two kinds of multi-person approvals (design/04 §2.3, design/03 §3.15): on the agent's
/// stream, no decision record, `approval_decision_recorded` by a principal and only for a human
/// approve, `approval_decision_voided` by the system.
#[test]
fn led_009_decision_recorded_kind() {
    // contract: LED-006
    // contract: LED-009
    let principal =
        json!({"kind": "principal", "principal_id": "01JB2K70000000000000000008", "via": "slack"});
    let recorded = json!({"approval_id": "01JB2K70000000000000000002", "decision": "approve",
        "scope": "once", "required_approvals": 2, "step_up": {"method": "slack", "slack_user_id": "U1"}});
    let voided = json!({"approval_id": "01JB2K70000000000000000002",
        "principal_id": "01JB2K70000000000000000008", "reason": "policy_changed"});
    let entry = |kind: &str, payload: Value, actor: Value| {
        with(E2, |v| {
            v["kind"] = json!(kind);
            v["actor"] = actor;
            v["payload"] = payload;
            v.as_object_mut().map(|o| o.remove("decision"));
        })
    };
    let ok = entry(
        "approval_decision_recorded",
        recorded.clone(),
        principal.clone(),
    )
    .unwrap();
    assert_eq!(ok.body.kind(), EntryKind::ApprovalDecisionRecorded);
    let back: EntryCore = serde_json::from_value(serde_json::to_value(&ok).unwrap()).unwrap();
    assert_eq!(back, ok);
    assert!(
        entry(
            "approval_decision_recorded",
            recorded.clone(),
            json!({"kind": "system"})
        )
        .is_err()
    );
    let mut deny = recorded.clone();
    deny["decision"] = json!("deny");
    assert!(entry("approval_decision_recorded", deny, principal.clone()).is_err());
    let mut probe = recorded.clone();
    probe["step_up"] = json!({"method": "probe"});
    assert!(entry("approval_decision_recorded", probe, principal.clone()).is_err());
    // No decision record: the base entry's allow-shaped record is refused on this kind.
    let with_record = with(E2, |v| {
        v["kind"] = json!("approval_decision_recorded");
        v["actor"] = principal.clone();
        v["payload"] = recorded.clone();
    });
    assert!(with_record.is_err());
    assert!(
        entry(
            "approval_decision_voided",
            voided.clone(),
            json!({"kind": "system"})
        )
        .is_ok()
    );
    assert!(entry("approval_decision_voided", voided.clone(), principal).is_err());
    let mut bad = voided;
    bad["reason"] = json!("bored");
    assert!(entry("approval_decision_voided", bad, json!({"kind": "system"})).is_err());
}

/// `project_created` (M24a): on `system` only, written by a principal or break-glass caller
/// (or System), never by an agent or the runtime; the payload names the project and no more.
#[test]
fn led_project_created_entry() {
    // contract: LED-009
    let created = |stream: &str, actor: Value, payload: Value| {
        with(E3, |v| {
            v["kind"] = json!("project_created");
            v["stream_id"] = json!(stream);
            v["actor"] = actor;
            v["payload"] = payload;
        })
    };
    let payload = json!({"project_id": "01JB2K70000000000000000009", "name": "sre"});
    let principal =
        json!({"kind": "principal", "principal_id": "01JB2K70000000000000000008", "via": "api"});
    let break_glass = json!({"kind": "break_glass", "uid": 0});
    for actor in [principal.clone(), break_glass, json!({"kind": "system"})] {
        assert!(created("system", actor, payload.clone()).is_ok());
    }
    assert!(created("system", json!({"kind": "runtime"}), payload.clone()).is_err());
    assert!(
        created(
            "agent:01JB2K70000000000000000001",
            principal,
            payload.clone()
        )
        .is_err()
    );
    let extra = json!({"project_id": "01JB2K70000000000000000009", "name": "sre", "x": 1});
    assert!(created("system", json!({"kind": "system"}), extra).is_err());
    let bad = json!({"project_id": "01JB2K70000000000000000009", "name": "Not A Name"});
    assert!(created("system", json!({"kind": "system"}), bad).is_err());
}

#[test]
fn auth_017_local_ledger_evidence_is_typed_and_not_oidc() {
    // contract: AUTH-017
    let base = |step_up: Value| {
        with(E3, |v| {
            v["kind"] = json!("approval_decision_recorded");
            v["actor"] = json!({"kind":"principal", "principal_id":"01JB2K70000000000000000008", "via":"local_password"});
            v["payload"] = json!({"approval_id":"01JB2K70000000000000000D01", "decision":"approve", "scope":"once", "required_approvals":2, "step_up": step_up});
        })
    };
    let valid = json!({"method":"local_password", "challenge_id":"01JB2K70000000000000000D02", "local_credential_epoch":1, "verified_at":"2026-10-22T09:00:05.250Z"});
    assert!(base(valid.clone()).is_ok());
    let mut no_epoch = valid.clone();
    no_epoch
        .as_object_mut()
        .unwrap()
        .remove("local_credential_epoch");
    assert!(base(no_epoch).is_err());
    let mut oidc = valid;
    oidc["idp_iss"] = json!("https://idp.example");
    assert!(base(oidc).is_err());
}
