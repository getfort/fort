//! Tests of the gate-item and decision rules of `ledger::check` (split from `check_tests.rs`
//! to keep each file small).

use serde_json::{Value, json};

use super::tests::{AGENT, E2, E3, unbound, with};
use crate::ids::EngineId;
use crate::ledger::EntryCore;

/// An `mcp_decided` denied before any bundle was chosen: unbound, with no bundle and engine none.
fn pre_bundle(v: &mut Value) {
    unbound(v);
    v["decision"]["bundle_hash"] = json!("0".repeat(64));
    v["decision"]["engine_id"] = json!("none");
}

/// E2's item made an ask; `extra` adjusts it.
fn ask_item(extra: impl FnOnce(&mut Value)) -> Result<EntryCore, serde_json::Error> {
    with(E2, |v| {
        v["payload"]["items"][0]["verdict"] = json!("ask");
        v["payload"]["items"][0]
            .as_object_mut()
            .unwrap()
            .remove("reason_code");
        extra(v);
    })
}

#[test]
fn items_fit_the_request() {
    let second = |v: &mut Value, index: u16| {
        let mut item = v["payload"]["items"][0].clone();
        item["index"] = json!(index);
        v["payload"]["items"].as_array_mut().unwrap().push(item);
    };
    assert!(
        with(E2, |v| second(v, 1)).is_err(),
        "two items without batch"
    );
    assert!(
        with(E2, |v| {
            second(v, 1);
            v["payload"]["batch"] = json!(true);
        })
        .is_ok()
    );
    assert!(
        with(E2, |v| {
            second(v, 0);
            v["payload"]["batch"] = json!(true);
        })
        .is_err(),
        "duplicate index"
    );
    assert!(
        with(E2, |v| v["payload"]["items"] = json!([])).is_err(),
        "a tool call names a call"
    );
}

#[test]
fn decisions_fit_their_payload() {
    assert!(with(E2, |v| v["decision"]["layer"] = json!("fort_approvals")).is_err());
    assert!(
        with(E2, |v| {
            pre_bundle(v);
            v["decision"]["layer"] = json!("openshell");
        })
        .is_err()
    );
    // No bundle: never with items or rules.
    assert!(
        with(E2, |v| {
            let items = v["payload"]["items"].clone();
            pre_bundle(v);
            v["payload"]["items"] = items;
            v["payload"]["items"][0]["method"] = json!("tools/list");
            v["stream_id"] = json!(AGENT);
            v["actor"] = json!({"kind": "agent", "agent_id": "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C",
                "generation": 3, "sandbox_id": "s"});
        })
        .is_err()
    );
    assert!(
        with(E2, |v| {
            pre_bundle(v);
            v["decision"]["rule_ids"] = json!(["a.x"]);
        })
        .is_err()
    );
}

#[test]
fn the_kind_follows_the_method_and_the_batch_size() {
    // A tool call is recorded as `tool_call_decided`, anything else as `mcp_decided`.
    assert!(
        with(E2, |v| v["payload"]["items"][0]["method"] =
            json!("tools/list"))
        .is_err()
    );
    assert!(with(E2, |v| v["kind"] = json!("mcp_decided")).is_err());
    // A batch may be empty (denied before parsing) but holds at most 64 items.
    let batch = |n: u16| {
        with(E2, |v| {
            let item = v["payload"]["items"][0].clone();
            v["payload"]["batch"] = json!(true);
            v["payload"]["items"] = (0..n)
                .map(|i| {
                    let mut it = item.clone();
                    it["index"] = json!(i);
                    it
                })
                .collect();
        })
    };
    assert!(batch(64).is_ok());
    assert!(batch(65).is_err());
    assert!(
        with(E2, |v| {
            pre_bundle(v);
            v["payload"]["batch"] = json!(true);
        })
        .is_ok()
    );
}

#[test]
fn grants_turn_asks_into_allows() {
    let grant = "01JB2K70000000000000000003";
    // The main path: the ask consumed a grant, so the decision allows (no approval opened).
    let granted = |verdict: &'static str| {
        ask_item(move |v| {
            v["payload"]["items"][0]["grant_id"] = json!(grant);
            v["decision"]["grant_ids"] = json!([grant]);
            v["decision"]["verdict"] = json!(verdict);
            if verdict == "allow" {
                v["decision"].as_object_mut().unwrap().remove("reason_code");
            }
        })
    };
    assert!(granted("allow").is_ok());
    // The decision must list the grant, and a grant never turns a deny into anything.
    assert!(
        ask_item(|v| {
            v["payload"]["items"][0]["grant_id"] = json!(grant);
            v["decision"]["verdict"] = json!("allow");
            v["decision"].as_object_mut().unwrap().remove("reason_code");
        })
        .is_err()
    );
    assert!(
        with(E2, |v| {
            v["payload"]["items"][0]["grant_id"] = json!(grant);
            v["decision"]["grant_ids"] = json!([grant]);
        })
        .is_err()
    );
}

#[test]
fn asks_without_an_approval_carry_no_code() {
    // A cap, a rate or a cooldown refused to open an approval: the item stays an ask with no
    // code, and the decision denies with the refusal's code.
    let cap = |v: &mut Value| v["decision"]["reason_code"] = json!("arc_deny_approval_cap");
    assert!(ask_item(cap).is_ok());
    assert!(
        ask_item(|v| {
            cap(v);
            v["payload"]["items"][0]["reason_code"] = json!("arc_deny_approval_cap");
        })
        .is_err()
    );
    // An approval listed on the decision must come from an item, and an allow opens none.
    assert!(
        ask_item(|v| {
            cap(v);
            v["decision"]["approval_ids"] = json!(["01JB2K70000000000000000002"]);
        })
        .is_err()
    );
}

#[test]
fn mcp_decided_on_system_is_an_unbound_deny() {
    assert!(with(E2, pre_bundle).is_ok());
    assert!(
        with(E2, |v| {
            pre_bundle(v);
            v["decision"] = json!({"layer": "fort_gate", "verdict": "allow", "rule_ids": [],
            "bundle_hash": "a".repeat(64), "engine_id": "cedar@4.14.0"});
        })
        .is_err()
    );
}

#[test]
fn approval_decisions_carry_their_codes() {
    let approval = "01JB2K70000000000000000002";
    let decided = |decision: &str, verdict: &str, code: Option<&str>| {
        with(E3, |v| {
            v["kind"] = json!("approval_decided");
            v["actor"] = json!({"kind": "system"});
            v["payload"] = json!({"approval_id": approval, "decision": decision,
                "step_up": {"method": "probe"}});
            let mut d = json!({"layer": "fort_approvals", "verdict": verdict, "rule_ids": [],
                "bundle_hash": "a".repeat(64), "engine_id": "cedar@4.14.0"});
            if let Some(c) = code {
                d["reason_code"] = json!(c);
            }
            v["decision"] = d;
        })
    };
    assert!(decided("approve", "allow", None).is_ok());
    assert!(
        decided(
            "deny",
            "deny",
            Some("arc_deny_declined_01jb2k70000000000000000002")
        )
        .is_ok()
    );
    assert!(decided("deny", "deny", Some("arc_deny_no_delete")).is_err());
    assert!(
        decided(
            "approve",
            "deny",
            Some("arc_deny_declined_01jb2k70000000000000000002")
        )
        .is_err()
    );
}

#[test]
fn rule_ids_are_sorted_and_unique() {
    assert!(with(E2, |v| v["decision"]["rule_ids"] = json!(["a.x", "b.y"])).is_ok());
    assert!(with(E2, |v| v["decision"]["rule_ids"] = json!(["b.y", "a.x"])).is_err());
    assert!(with(E2, |v| v["decision"]["rule_ids"] = json!(["a.x", "a.x"])).is_err());
}

#[test]
fn no_bundle_only_on_a_pre_bundle_gate_deny() {
    assert_eq!(EngineId::none().as_str(), "none");
    assert!(EngineId::new("none").unwrap().is_none());
    assert!(EngineId::new("None").is_err());
    for code in [
        "arc_deny_sandbox_unknown",
        "arc_deny_sandbox_mismatch",
        "arc_deny_entry_config",
        "arc_fail_policy_unloaded",
        "arc_fail_internal",
        "arc_fail_timeout",
        "arc_fail_draining",
    ] {
        assert!(
            with(E2, |v| {
                pre_bundle(v);
                v["decision"]["reason_code"] = json!(code);
            })
            .is_ok(),
            "{code}"
        );
    }
    assert!(
        with(E2, |v| {
            pre_bundle(v);
            v["decision"]["reason_code"] = json!("arc_deny_no_delete");
        })
        .is_err()
    );
    assert!(
        with(E2, |v| {
            pre_bundle(v);
            v["decision"]["engine_id"] = json!("cedar@4.14.0");
        })
        .is_err()
    );
    assert!(
        with(E2, |v| {
            pre_bundle(v);
            v["decision"]["bundle_hash"] = json!("a".repeat(64));
        })
        .is_err()
    );
    assert!(
        with(E2, |v| {
            pre_bundle(v);
            v["decision"]["verdict"] = json!("allow");
            v["decision"].as_object_mut().unwrap().remove("reason_code");
        })
        .is_err()
    );
    // The tool call itself, with no bundle: never (a rule decided it, so a bundle existed).
    assert!(
        with(E2, |v| {
            v["decision"]["engine_id"] = json!("none");
            v["decision"]["bundle_hash"] = json!("0".repeat(64));
        })
        .is_err()
    );
}

#[test]
fn applied_bundles_have_an_engine() {
    let applied = |engine: &str| {
        with(E3, |v| {
            v["kind"] = json!("bundle_applied");
            v["stream_id"] = json!("system");
            v["actor"] = json!({"kind": "break_glass", "uid": 0});
            v["payload"] = json!({"bundle_hash": "a".repeat(64), "schema_version": 1, "engine_id": engine,
                "diff": {"projects_added": [], "projects_removed": [], "agents_added": [], "agents_changed": [],
                         "agents_removed": [], "tools_added": [], "tools_changed": [], "tools_removed": []}});
        })
    };
    assert!(applied("cedar@4.14.0").is_ok());
    assert!(applied("none").is_err());
}
