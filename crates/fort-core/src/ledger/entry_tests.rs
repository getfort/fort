use serde_json::{Value, json};

use crate::ledger::{Actor, DecisionRecord, EntryCore};
use crate::ledger_payload::{CheckpointBody, EntryKind};

/// design/04 §7.1 `e2` and `e3`: the JCS bytes of two entry cores.
const E2: &str = r#"{"actor":{"agent_id":"01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","generation":3,"kind":"agent","sandbox_id":"sbx-7f3a"},"decision":{"bundle_hash":"aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0","engine_id":"cedar@4.14.0","layer":"fort_gate","reason_code":"arc_deny_no_delete","rule_ids":["ops.deny-delete"],"verdict":"deny"},"kind":"tool_call_decided","payload":{"batch":false,"decision_id":"01JB2K70000000000000000D01","deployment_bundle_hash":"aa9f93d00149377b6d1ec8d2e35cb6b67f13751e52f9cbccc0109972efa4bcc0","http_method":"POST","items":[{"call":{"arguments":{"namespace":"prod"},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"delete_namespace"},"call_bytes":156,"call_hash":"91adb224ca4314e0b8a867e7b6c67d05a5e0526a43e6f5de5a22b36543faf550","index":0,"kind":"call","method":"tools/call","reason_code":"arc_deny_no_delete","rule_ids":["ops.deny-delete"],"tool":"delete_namespace","verdict":"deny"}],"latency_us":840,"mcp_revision":"2025-11-25","request_id":"5b0c6c1e-8f0e-4c55-9d1e-2b7f3c9a0d11","sandbox_id":"sbx-7f3a","server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"transport":"post"},"payload_version":1,"prev_hash":"4fe3ed566de6166e937b1b240a5c5274b66d41f8611537d04d33e66e095bd1ce","seq":1,"stream_id":"agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","ts":"2026-10-22T09:00:05.250Z","v":1}"#;
const E3: &str = r#"{"actor":{"kind":"runtime"},"kind":"loss","payload":{"cause":"openshell_reported","dropped":12,"origin":"supervisor","sandbox_id":"sbx-7f3a","since_unix_ms":1792659604000,"source":"openshell_otlp"},"payload_version":1,"prev_hash":"615e0d5402b3d8d678a713f607ac40445ff93fc2413262a0813a101eecafc4b7","seq":2,"stream_id":"agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","ts":"2026-10-22T09:00:05.300Z","v":1}"#;
/// design/04 §7.1 `cp1`.
const CP1: &str = r#"{"epoch":1,"head_hash":"146eb11360d8b98e31c42e55164bc7d4ac4e707c6919cb667d212433aeccbb0d","key_id":"ed25519:21fe31dfa154a261626bf854046fd227","ledger_id":"01JB2K00000000000000000000","seq":2,"stream_id":"agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C","ts":"2026-10-22T09:01:05.000Z","v":1}"#;

fn core(text: &str) -> Result<EntryCore, serde_json::Error> {
    serde_json::from_str(text)
}

#[test]
fn golden_vectors_reproduce_byte_for_byte() {
    for text in [E2, E3] {
        let entry = core(text).unwrap();
        assert_eq!(
            String::from_utf8(serde_jcs::to_vec(&entry).unwrap()).unwrap(),
            text
        );
    }
    let cp: CheckpointBody = serde_json::from_str(CP1).unwrap();
    assert_eq!(
        String::from_utf8(serde_jcs::to_vec(&cp).unwrap()).unwrap(),
        CP1
    );
    assert_eq!(core(E2).unwrap().body.kind(), EntryKind::ToolCallDecided);
}

#[test]
fn entry_core_rejects_unknown_members_versions_and_kinds() {
    let base: Value = serde_json::from_str(E3).unwrap();
    let with = |key: &str, v: Value| {
        let mut e = base.clone();
        e[key] = v;
        e.to_string()
    };
    for bad in [
        with("provenance", json!({})),
        with("taint", json!([])),
        with("v", json!(2)),
        with("payload_version", json!(2)),
        with("kind", json!("model_call_decided")),
        with("kind", json!("ocsf")),
        with("ts", json!("2026-10-22T09:00:05Z")),
        with("seq", json!(0)),
    ] {
        assert!(core(&bad).is_err(), "{bad}");
    }
    let mut payload_extra = base.clone();
    payload_extra["payload"]["x"] = json!(1);
    assert!(core(&payload_extra.to_string()).is_err());
}

fn decision() -> Value {
    serde_json::from_str::<Value>(E2).unwrap()["decision"].clone()
}

// contract: LED-006 (decision records name the bundle and engine; neither may be absent)
#[test]
fn led_006_decision_payload_fields_required() {
    let full: DecisionRecord = serde_json::from_value(decision()).unwrap();
    assert_eq!(serde_json::to_value(&full).unwrap(), decision());
    for field in ["bundle_hash", "engine_id"] {
        let mut missing = decision();
        missing.as_object_mut().unwrap().remove(field);
        assert!(
            serde_json::from_value::<DecisionRecord>(missing).is_err(),
            "{field}"
        );
        let mut null = decision();
        null[field] = Value::Null;
        assert!(
            serde_json::from_value::<DecisionRecord>(null).is_err(),
            "{field}"
        );
        let mut entry: Value = serde_json::from_str(E2).unwrap();
        entry["decision"].as_object_mut().unwrap().remove(field);
        assert!(core(&entry.to_string()).is_err(), "{field}");
    }
}

#[test]
fn actors_have_their_documented_forms() {
    let p = "01JB2K70000000000000000008";
    for form in [
        json!({"kind": "system"}),
        json!({"kind": "runtime"}),
        json!({"kind": "break_glass", "uid": 0}),
        json!({"kind": "principal", "principal_id": p, "via": "admin_socket", "display": "Alice"}),
        json!({"kind": "principal", "principal_id": p, "via": "cli"}),
    ] {
        let actor: Actor = serde_json::from_value(form.clone()).unwrap();
        assert_eq!(serde_json::to_value(&actor).unwrap(), form);
    }
    for extra in ["system", "runtime"] {
        assert!(serde_json::from_value::<Actor>(json!({"kind": extra, "x": 1})).is_err());
    }
}

// contract: LED-006 (the kinds that record a decision carry one; no other kind does)
#[test]
fn led_006_decision_present_exactly_where_required() {
    let mut no_decision: Value = serde_json::from_str(E2).unwrap();
    no_decision.as_object_mut().unwrap().remove("decision");
    assert!(core(&no_decision.to_string()).is_err());
    let mut extra_decision: Value = serde_json::from_str(E3).unwrap();
    extra_decision["decision"] = decision();
    assert!(core(&extra_decision.to_string()).is_err());
    for kind in EntryKind::ALL {
        let expected = matches!(
            kind.as_str(),
            "tool_call_decided" | "mcp_decided" | "approval_opened" | "approval_decided"
        );
        assert_eq!(kind.requires_decision(), expected, "{kind}");
    }
}

#[test]
fn from_jcs_accepts_only_the_canonical_form() {
    assert!(EntryCore::from_jcs(E2.as_bytes()).is_ok());
    let pretty = serde_json::to_string_pretty(&serde_json::from_str::<Value>(E2).unwrap()).unwrap();
    assert!(EntryCore::from_jcs(pretty.as_bytes()).is_err());
    let mut null: Value = serde_json::from_str(E3).unwrap();
    null["payload"]["gateway_name"] = Value::Null;
    assert!(EntryCore::from_jcs(&serde_jcs::to_vec(&null).unwrap()).is_err());
    let array = E3.replace(
        r#""payload":{"cause":"openshell_reported","dropped":12,"origin":"supervisor","sandbox_id":"sbx-7f3a","since_unix_ms":1792659604000,"source":"openshell_otlp"}"#,
        r#""payload":["openshell_otlp","openshell_reported","supervisor","sbx-7f3a",null,12,1792659604000,null]"#,
    );
    assert_ne!(array, E3);
    assert!(EntryCore::from_jcs(array.as_bytes()).is_err());
}

#[test]
fn actor_display_is_capped_and_never_null() {
    let p = "01JB2K70000000000000000008";
    let actor = |display: Value| {
        serde_json::from_value::<Actor>(
            json!({"kind": "principal", "principal_id": p, "via": "cli", "display": display}),
        )
    };
    assert!(actor(json!("é".repeat(128))).is_ok());
    assert!(actor(json!("é".repeat(129))).is_err());
    assert!(actor(json!("")).is_err());
    assert!(actor(Value::Null).is_err());
}

#[test]
fn reason_codes_are_absent_exactly_on_allow() {
    let mut allow_with_reason: Value = serde_json::from_str(E2).unwrap();
    allow_with_reason["decision"]["verdict"] = json!("allow");
    assert!(core(&allow_with_reason.to_string()).is_err());
    let mut deny_without_reason: Value = serde_json::from_str(E2).unwrap();
    deny_without_reason["decision"]
        .as_object_mut()
        .unwrap()
        .remove("reason_code");
    assert!(core(&deny_without_reason.to_string()).is_err());
}

#[test]
fn ocsf_bodies_never_print() {
    use crate::ledger_payload::OcsfBody;
    let body = OcsfBody("{\"http_request\":{\"url\":\"/secret?token=abc\"}}".into());
    assert!(!format!("{body:?}").contains("token"));
}

/// E2 with one change applied to its JSON.
fn e2_with(change: impl FnOnce(&mut Value)) -> Result<EntryCore, serde_json::Error> {
    let mut v: Value = serde_json::from_str(E2).unwrap();
    change(&mut v);
    core(&v.to_string())
}

#[test]
fn gate_decisions_are_at_least_as_strict_as_their_items() {
    assert!(e2_with(|_| {}).is_ok());
    // An allowed item may not carry a reason code, a denied one must.
    assert!(e2_with(|v| v["payload"]["items"][0]["verdict"] = json!("allow")).is_err());
    assert!(
        e2_with(|v| {
            v["payload"]["items"][0]
                .as_object_mut()
                .unwrap()
                .remove("reason_code");
        })
        .is_err()
    );
    // A decision weaker than a denied item is refused.
    assert!(
        e2_with(|v| {
            v["decision"]["verdict"] = json!("ask");
        })
        .is_err()
    );
    // An ask item that opened an approval: the decision is `ask`, also in a batch (the wire
    // answer to an ask is already a deny, ENF-012), or stricter.
    let ask = |batch: bool, verdict: &str| {
        e2_with(|v| {
            v["payload"]["items"][0]["verdict"] = json!("ask");
            v["payload"]["items"][0]["reason_code"] = json!("arc_ask_01jb2k70000000000000000002");
            v["payload"]["items"][0]["approval_id"] = json!("01JB2K70000000000000000002");
            v["payload"]["batch"] = json!(batch);
            v["decision"]["verdict"] = json!(verdict);
            v["decision"]["approval_ids"] = json!(["01JB2K70000000000000000002"]);
        })
    };
    assert!(ask(false, "ask").is_ok());
    assert!(ask(true, "ask").is_ok());
    assert!(ask(true, "deny").is_ok());
    assert!(ask(false, "allow").is_err());
}

#[test]
fn arguments_at_the_depth_limit_read_back() {
    let mut deep = json!(1);
    for _ in 0..63 {
        deep = json!([deep]);
    }
    let entry =
        e2_with(|v| v["payload"]["items"][0]["call"]["arguments"] = json!({"d": deep})).unwrap();
    let jcs = serde_jcs::to_vec(&entry).unwrap();
    assert!(EntryCore::from_jcs(&jcs).is_ok());
    let deeper = json!({"d": [deep]});
    assert!(e2_with(|v| v["payload"]["items"][0]["call"]["arguments"] = deeper).is_err());
}

const SECRET_KINDS: [&str; 2] = ["tool_secret_set", "tool_secret_deleted"];

/// A `tool_secret_set` or `tool_secret_deleted` payload; version 2 names the project.
fn secret_payload(kind: &str, with_project: bool) -> Value {
    let by = "principal:01JB2K70000000000000000008";
    let mut p = if kind == "tool_secret_set" {
        json!({"name": "kube-token", "version": 2, "by": by})
    } else {
        json!({"name": "kube-token", "by": by})
    };
    if with_project {
        p["project_id"] = json!("01JB2K70000000000000000P01");
    }
    p
}

/// The canonical bytes of a `system` entry of `kind` at `payload_version` with `payload`.
fn secret_entry(kind: &str, payload_version: u16, payload: &Value) -> Vec<u8> {
    let entry = json!({
        "v": 1, "payload_version": payload_version, "stream_id": "system", "seq": 1,
        "ts": "2026-10-22T09:00:05.250Z", "prev_hash": "0".repeat(64),
        "actor": {"kind": "principal", "principal_id": "01JB2K70000000000000000008", "via": "api"},
        "kind": kind, "payload": payload,
    });
    serde_jcs::to_vec(&entry).unwrap()
}

#[test]
fn tool_secret_v2_without_project_is_refused() {
    // contract: LED-009 (a version 2 tool-secret payload must name its project, and a version 1
    // one must not)
    for kind in SECRET_KINDS {
        let v2 = secret_entry(kind, 2, &secret_payload(kind, true));
        assert!(EntryCore::from_jcs(&v2).is_ok(), "{kind}: version 2");
        let v2_bare = secret_entry(kind, 2, &secret_payload(kind, false));
        assert!(
            EntryCore::from_jcs(&v2_bare).is_err(),
            "{kind}: version 2 without project_id"
        );
        let v1_with = secret_entry(kind, 1, &secret_payload(kind, true));
        assert!(
            EntryCore::from_jcs(&v1_with).is_err(),
            "{kind}: version 1 with project_id"
        );
    }
}

#[test]
fn tool_secret_v1_entries_still_read() {
    // contract: LED-009 (entries written at payload version 1 are never rewritten: they still
    // decode, at version 1, and re-encode to exactly their bytes)
    for kind in SECRET_KINDS {
        let bytes = secret_entry(kind, 1, &secret_payload(kind, false));
        let core = EntryCore::from_jcs(&bytes).unwrap();
        assert_eq!(
            (core.payload_version, core.body.payload_version()),
            (1, 1),
            "{kind}"
        );
        assert_eq!(serde_jcs::to_vec(&core).unwrap(), bytes, "{kind}");
    }
}

#[test]
fn new_draft_refuses_a_v1_secret_body() {
    // contract: LED-009 (nothing new is written at payload version 1, while a version 1 draft
    // already in the outbox before an upgrade still loads, so the drain never sticks)
    use crate::ledger::{LedgerDraft, LedgerRecord, StreamId, StreamRef};
    use crate::ledger_payload::EntryBody;
    use crate::time::TimestampMs;
    let actor_json =
        json!({"kind": "principal", "principal_id": "01JB2K70000000000000000008", "via": "api"});
    let actor: Actor = serde_json::from_value(actor_json.clone()).unwrap();
    let (stream, ts) = (
        StreamId::new("system").unwrap(),
        TimestampMs::from_millis(1),
    );
    for kind in SECRET_KINDS {
        let body = |project: bool| -> EntryBody {
            serde_json::from_value(json!({"kind": kind, "payload": secret_payload(kind, project)}))
                .unwrap()
        };
        let draft = |b: EntryBody| LedgerDraft::new(stream.clone(), ts, actor.clone(), None, b);
        assert!(draft(body(true)).is_ok(), "{kind}: version 2");
        assert!(draft(body(false)).is_err(), "{kind}: a new version 1 draft");
        let record = LedgerRecord::new(
            StreamRef::from(&stream),
            ts,
            actor.clone(),
            None,
            body(false),
            None,
        );
        assert!(record.is_err(), "{kind}: a new version 1 record");
        let stored = json!({
            "stream_id": "system", "ts": "2026-10-22T09:00:05.250Z", "actor": actor_json,
            "kind": kind, "payload": secret_payload(kind, false),
        });
        assert!(
            serde_json::from_value::<LedgerDraft>(stored).is_ok(),
            "{kind}: outbox reload"
        );
    }
}
