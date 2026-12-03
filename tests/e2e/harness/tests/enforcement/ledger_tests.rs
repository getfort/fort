//! The ledger parsers over M0's recorded OCSF events (`spike/fixtures/ocsf/`, OpenShell
//! v0.1.5) wrapped the way `fort ledger export` writes an entry.

use serde_json::{Value, json};

use crate::ledger::{
    Entry, decision_starts, decisions, forwarded_after_stop, ocsf, ocsf_of, parse_line, rfc3339_ms,
    stop_applied_at, validate_denied,
};

fn recorded(name: &str) -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../spike/fixtures/ocsf")
        .join(name);
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["body"].clone()
}

fn entry(kind: &str, payload: &Value) -> Entry {
    entry_at(kind, payload, "2026-11-09T00:00:00.000Z")
}

fn entry_at(kind: &str, payload: &Value, ts: &str) -> Entry {
    let line = json!({"entry": {"v": 1, "payload_version": 1, "stream_id": "agent:01J", "seq": 7,
                                "ts": ts, "prev_hash": "00", "actor": {},
                                "kind": kind, "payload": payload}, "hash": "ff"});
    parse_line(&line.to_string()).unwrap()
}

#[test]
fn an_exported_line_parses() {
    let e = entry(
        "relay_rejected",
        &json!({"reason": "attest_replay", "count": 1}),
    );
    assert_eq!(
        (e.stream.as_str(), e.seq, e.kind.as_str()),
        ("agent:01J", 7, "relay_rejected")
    );
    assert_eq!(e.payload["reason"], "attest_replay");
    assert!(parse_line(r#"{"hash":"ff"}"#).is_err());
}

#[test]
fn a_middleware_deny_names_its_reason_code() {
    let o = ocsf_of(&recorded(
        "c4r-4002-middleware-denied-middleware_denied.json",
    ));
    assert_eq!(
        (o.class_uid, o.action.as_str(), o.rule_type.as_str()),
        (4002, "Denied", "middleware")
    );
    assert_eq!(o.status_detail, "middleware_denied:arcology:arc_deny_x");
    assert_eq!(
        (o.host.as_str(), o.method.as_str(), o.path.as_str()),
        ("host.openshell.internal", "POST", "/tools/ops/mcp")
    );
    assert_eq!(o.sandbox, "6a9ab074-0866-4798-8e4e-01ce10a79c77");
}

#[test]
fn an_l7_mcp_deny_and_a_credential_mismatch_are_told_apart() {
    let l7 = ocsf_of(&recorded("d3-4002-l7-mcp-denied-none.json"));
    assert_eq!(
        (l7.rule_type.as_str(), l7.action.as_str()),
        ("l7-mcp", "Denied")
    );
    let cred = ocsf_of(&recorded(
        "misc-4002-credential-binding-denied-credential_endpoint_mismatch.json",
    ));
    assert_eq!(cred.rule_type, "credential-binding");
    assert!(cred.status_detail.contains("credential_endpoint_mismatch"));
    let finding = ocsf_of(&recorded("misc-2004-none-denied-none.json"));
    assert_eq!(
        (finding.class_uid, finding.finding.as_str()),
        (2004, "openshell.provider_credential.endpoint_mismatch")
    );
}

#[test]
fn a_network_activity_names_its_binary() {
    let net = ocsf_of(&recorded("c4r-4001-opa-allowed-none.json"));
    assert_eq!(
        (net.class_uid, net.binary.as_str(), net.action.as_str()),
        (4001, "/usr/bin/curl", "Allowed")
    );
}

#[test]
fn ocsf_entries_keep_the_body_text_and_fall_back_to_the_entry_sandbox() {
    let mut body = recorded("c4r-4002-l7-mcp-allowed-none.json");
    body.as_object_mut().unwrap().remove("container");
    let e = entry(
        "ocsf",
        &json!({"sandbox_id": "sbx-1", "body": body.to_string()}),
    );
    let got = ocsf(&[e]);
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].sandbox.as_str(), got[0].rule_type.as_str()),
        ("sbx-1", "l7-mcp")
    );
}

#[test]
fn validate_denied_sums_per_reason_for_one_rpc_and_caller() {
    let entries = [
        entry(
            "runtime_validate_denied",
            &json!({"rpc": "CreateSandbox", "caller_kind": "operator", "counts_by_reason": {"no_write_intent": 1}}),
        ),
        entry(
            "runtime_validate_denied",
            &json!({"rpc": "CreateSandbox", "caller_kind": "operator", "counts_by_reason": {"no_write_intent": 2, "operator_not_pinned": 1}, "window_ms": 10000}),
        ),
        entry(
            "runtime_validate_denied",
            &json!({"rpc": "CreateSandbox", "caller_kind": "sandbox", "counts_by_reason": {"no_write_intent": 5}}),
        ),
        entry(
            "runtime_validate_denied",
            &json!({"rpc": "UpdateConfig", "caller_kind": "operator", "counts_by_reason": {"no_write_intent": 7}}),
        ),
    ];
    let got = validate_denied(&entries, "CreateSandbox", "operator");
    assert_eq!(got.get("no_write_intent"), Some(&3));
    assert_eq!(got.get("operator_not_pinned"), Some(&1));
    assert!(validate_denied(&entries, "SubmitPolicyAnalysis", "sandbox").is_empty());
}

#[test]
fn gate_decisions_are_read_per_item() {
    let e = entry(
        "tool_call_decided",
        &json!({"sandbox_id": "sbx", "request_id": "r", "items": [
        {"index": 0, "kind": "call", "method": "tools/call", "tool": "guarded", "verdict": "deny",
         "reason_code": "arc_deny_e2e_protected", "rule_ids": ["e2e/agents/drv#guarded-protected"]}]}),
    );
    let items = decisions(&[e], true);
    assert_eq!(items.len(), 1);
    assert_eq!(
        (items[0].tool.as_str(), items[0].verdict.as_str()),
        ("guarded", "deny")
    );
    assert_eq!(items[0].rule_ids, ["e2e/agents/drv#guarded-protected"]);
    assert!(decisions(&[], false).is_empty());
}

#[test]
fn ledger_times_are_unix_milliseconds() {
    assert_eq!(rfc3339_ms("1970-01-01T00:00:00Z"), Some(0));
    assert_eq!(
        rfc3339_ms("2026-10-22T09:00:05.250Z"),
        Some(1_792_659_605_250)
    );
    assert_eq!(
        rfc3339_ms("2024-02-29T23:59:59.9Z"),
        Some(1_709_251_199_900)
    );
    assert_eq!(
        entry("x", &json!({})).ts_ms,
        rfc3339_ms("2026-11-09T00:00:00.000Z")
    );
    for bad in [
        "2026-10-22 09:00:05Z",
        "2026-13-01T00:00:00Z",
        "2026-10-22T09:00:05+01:00",
        "",
    ] {
        assert_eq!(rfc3339_ms(bad), None, "{bad}");
    }
}

#[test]
fn only_calls_decided_after_the_recorded_stop_are_violations() {
    // contract: ENF-024
    let cc = "01JCC";
    let all = vec![
        entry_at(
            "stop_applied",
            &json!({"scope": "agent", "target": "01JOTHER"}),
            "2026-11-09T00:00:09.000Z",
        ),
        entry_at(
            "stop_applied",
            &json!({"scope": "agent", "target": cc}),
            "2026-11-09T00:00:10.000Z",
        ),
        // Evaluated before the stop, recorded just after it: legitimately allowed.
        entry_at(
            "tool_call_decided",
            &json!({"decision_id": "d-before", "latency_us": 40_000}),
            "2026-11-09T00:00:10.020Z",
        ),
        entry_at(
            "tool_call_decided",
            &json!({"decision_id": "d-after", "latency_us": 1_000}),
            "2026-11-09T00:00:11.000Z",
        ),
    ];
    let after = rfc3339_ms("2026-11-09T00:00:08.000Z").unwrap();
    let stop = stop_applied_at(&all, cc, after).unwrap();
    assert_eq!(Some(stop), rfc3339_ms("2026-11-09T00:00:10.000Z"));
    assert_eq!(
        stop_applied_at(&all, cc, stop + 1),
        None,
        "an earlier stop is not this one"
    );
    let starts = decision_starts(&all);
    let late = forwarded_after_stop(&["d-before", "d-after", "d-unknown"], &starts, stop);
    // An allow decided after the stop, and a forwarded call no decision explains, both fail.
    assert_eq!(late, ["d-after", "d-unknown"]);
    assert!(forwarded_after_stop(&["d-before"], &starts, stop).is_empty());
}

/// SPA-701: a forwarded call decided in `stop_applied`'s own millisecond (50 µs of latency) is
/// not after the stop; one whose decision began 1 ms after that millisecond still is.
#[test]
fn a_forward_decided_in_the_stops_own_millisecond_is_not_after_it() {
    // contract: ENF-024
    let decided = |id: &str, at: &str, latency_us: u64| {
        entry_at(
            "tool_call_decided",
            &json!({"decision_id": id, "latency_us": latency_us}),
            at,
        )
    };
    let all = [
        decided("d-same", "2026-11-09T00:00:10.000Z", 50),
        decided("d-next", "2026-11-09T00:00:10.001Z", 50),
        decided("d-later", "2026-11-09T00:00:10.002Z", 50),
        decided("d-exact", "2026-11-09T00:00:10.001Z", 0),
    ];
    let stop = rfc3339_ms("2026-11-09T00:00:10.000Z").unwrap();
    let starts = decision_starts(&all);
    assert_eq!(starts["d-same"], stop - 1, "50 µs rounds up to 1 ms");
    let ids = ["d-same", "d-next", "d-later", "d-exact"];
    assert_eq!(
        forwarded_after_stop(&ids, &starts, stop),
        ["d-later", "d-exact"]
    );
}
