use std::time::Duration;

use serde_json::Value;

use super::ir_fixture::{fixture, key, n};
use super::*;

/// Every struct object in the fixture's JSON, as a JSON pointer.
const STRUCT_OBJECTS: &[&str] = &[
    "",
    "/projects/sre",
    "/projects/sre/source",
    "/projects/sre/agents/sre-agent",
    "/projects/sre/agents/sre-agent/key",
    "/projects/sre/agents/sre-agent/runtime",
    "/projects/sre/agents/sre-agent/runtime/agent",
    "/projects/sre/agents/sre-agent/runtime/image",
    "/projects/sre/agents/sre-agent/runtime/resources",
    "/projects/sre/agents/sre-agent/runtime/egress/0",
    "/projects/sre/agents/sre-agent/runtime/egress/0/kind/rest/rules/0",
    "/projects/sre/agents/sre-agent/runtime/tool_endpoints/0",
    "/projects/sre/agents/sre-agent/tool_access/ops",
    "/projects/sre/agents/sre-agent/tool_access/ops/rules/0",
    "/projects/sre/agents/sre-agent/tool_access/ops/rules/0/origin/ruleset",
    "/projects/sre/agents/sre-agent/tool_access/ops/rules/0/predicates/0",
    "/projects/sre/agents/sre-agent/tool_access/ops/rules/0/predicates/0/path",
    "/projects/sre/agents/sre-agent/tool_access/ops/rules/1/ask",
    "/projects/sre/agents/sre-agent/tool_access/ops/rules/1/predicates/0/op/in",
    "/projects/sre/tool_servers/ops",
    "/projects/sre/tool_servers/ops/credentials/0",
    "/projects/sre/tool_servers/ops/backends/0",
    "/projects/sre/tool_servers/ops/resources",
    "/projects/sre/tool_servers/ops/health/http",
    "/projects/sre/tool_servers/ops/mcp",
    "/projects/sre/tool_servers/ops/tools/get_logs",
];

#[test]
fn policy_ir_serde_roundtrip() {
    let ir = fixture();
    let json = serde_json::to_value(&ir).unwrap();
    let back: PolicyIr = serde_json::from_value(json.clone()).unwrap();
    assert_eq!(back, ir);
    assert_eq!(serde_json::to_value(&back).unwrap(), json);
    for pointer in STRUCT_OBJECTS {
        let mut doc = json.clone();
        let Some(Value::Object(obj)) = doc.pointer_mut(pointer) else {
            panic!("{pointer} is not an object in the fixture");
        };
        obj.insert("zz_unknown".into(), Value::Bool(true));
        assert!(
            serde_json::from_value::<PolicyIr>(doc).is_err(),
            "unknown field accepted at {pointer:?}"
        );
    }
}

#[test]
fn policy_ir_rejects_invalid_names_inside() {
    let mut json = serde_json::to_value(fixture()).unwrap();
    json["projects"]["sre"]["name"] = Value::String("Not A Name".into());
    assert!(serde_json::from_value::<PolicyIr>(json).is_err());
}

#[test]
fn lookup_agent() {
    let ir = fixture();
    assert_eq!(ir.agent(&key()).unwrap().key, key());
    let other = AgentKey {
        project: n("sre"),
        agent: n("nobody"),
    };
    assert!(ir.agent(&other).is_none());
    let other = AgentKey {
        project: n("ops"),
        agent: n("sre-agent"),
    };
    assert!(ir.agent(&other).is_none());
}

// contract: ENF-006 (lookup half; the gate's use is tested in M04)
#[test]
fn lookup_method_allowed() {
    let ir = fixture();
    let ops: ServerName = n("ops");
    assert!(ir.method_allowed(&key(), &ops, "tools/list"));
    assert!(ir.method_allowed(&key(), &ops, "ping"));
    assert!(!ir.method_allowed(&key(), &ops, "resources/read"));
    assert!(!ir.method_allowed(&key(), &ops, TOOLS_CALL));
    assert!(!ir.method_allowed(&key(), &n("db"), "ping"));
    let ghost = AgentKey {
        project: n("sre"),
        agent: n("ghost"),
    };
    assert!(!ir.method_allowed(&ghost, &ops, "ping"));
}

// contract: POL-023 (lookup half)
#[test]
fn lookup_tool_reachable() {
    let mut ir = fixture();
    let ops: ServerName = n("ops");
    assert_eq!(ir.tool_reachable(&key(), &ops, "get_logs"), ToolReach::Ok);
    assert_eq!(
        ir.tool_reachable(&key(), &ops, "delete_all"),
        ToolReach::UnknownTool
    );
    assert_eq!(
        ir.tool_reachable(&key(), &n("db"), "get_logs"),
        ToolReach::ServerNotAllowed
    );
    let ghost = AgentKey {
        project: n("nowhere"),
        agent: n("sre-agent"),
    };
    assert_eq!(
        ir.tool_reachable(&ghost, &ops, "get_logs"),
        ToolReach::ServerNotAllowed
    );
    // A granted server the project does not declare reaches nothing.
    if let Some(p) = ir.projects.get_mut(&n::<ProjectName>("sre")) {
        p.tool_servers.clear();
    }
    assert_eq!(
        ir.tool_reachable(&key(), &ops, "get_logs"),
        ToolReach::ServerNotAllowed
    );
}

#[test]
fn sub_second_durations_do_not_serialise() {
    let mut ir = fixture();
    if let Some(s) = ir
        .projects
        .get_mut(&n::<ProjectName>("sre"))
        .and_then(|p| p.tool_servers.get_mut(&n::<ServerName>("ops")))
    {
        s.response_headers_timeout = Duration::from_millis(1500);
    }
    assert!(serde_json::to_value(&ir).is_err());
}

/// The IR is stored and hashed as JCS (design/15 `bundles.ir_json`, design/01 `ir_hash`); JCS
/// writes numbers as doubles, so every i64 operand must survive it exactly.
#[test]
fn policy_ir_jcs_roundtrip_keeps_i64_operands() {
    let mut ir = fixture();
    let ops = [
        PredicateOp::Equals(Scalar::Int(i64::MAX)),
        PredicateOp::NotEquals(Scalar::Int(i64::MIN)),
        PredicateOp::Equals(Scalar::Int((1 << 53) + 1)),
        PredicateOp::Between(
            Number::Dec(Decimal4(i64::MIN)),
            Number::Dec(Decimal4(i64::MAX)),
        ),
        PredicateOp::Gt(Number::Int(-((1 << 53) + 1))),
    ];
    let rules = &mut ir
        .projects
        .get_mut(&n::<ProjectName>("sre"))
        .and_then(|p| p.agents.get_mut(&n::<AgentName>("sre-agent")))
        .and_then(|a| a.tool_access.get_mut(&n::<ServerName>("ops")))
        .unwrap()
        .rules;
    for (rule, op) in rules.iter_mut().zip(ops) {
        rule.predicates[0].op = op;
    }
    let jcs = serde_jcs::to_vec(&ir).unwrap();
    let back: PolicyIr = serde_json::from_slice(&jcs).unwrap();
    assert_eq!(back, ir);
    assert_eq!(serde_jcs::to_vec(&back).unwrap(), jcs);
}

#[test]
fn integer_operands_reject_non_canonical_text() {
    assert_eq!(
        serde_json::to_string(&Decimal4(25_000)).unwrap(),
        "\"25000\""
    );
    for bad in ["\"025000\"", "\"+1\"", "\"-0\"", "25000", "\"1e3\""] {
        assert!(serde_json::from_str::<Decimal4>(bad).is_err(), "{bad}");
    }
    assert_eq!(
        serde_json::from_str::<Scalar>(r#"{"int":"-7"}"#).unwrap(),
        Scalar::Int(-7)
    );
}

#[test]
fn step_up_requirement_text_form() {
    for (r, text) in [
        (StepUpRequirement::Any, "any"),
        (StepUpRequirement::Oidc, "oidc"),
    ] {
        assert_eq!(r.as_str(), text);
        assert_eq!(text.parse::<StepUpRequirement>().unwrap(), r);
    }
    assert!("OIDC".parse::<StepUpRequirement>().is_err());
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
struct Secs(#[serde(with = "super::duration_secs")] Duration);

/// JCS writes numbers as doubles, so an IR duration above 2^53 − 1 seconds would not survive
/// `ir_hash` exactly; it is refused both ways.
#[test]
fn durations_fit_a_double() {
    let max = (1_u64 << 53) - 1;
    let ok: Secs = serde_json::from_str(&max.to_string()).unwrap();
    assert_eq!(ok.0, Duration::from_secs(max));
    assert_eq!(serde_json::to_string(&ok).unwrap(), max.to_string());
    assert!(serde_json::from_str::<Secs>(&(max + 1).to_string()).is_err());
    assert!(serde_json::to_string(&Secs(Duration::from_secs(max + 1))).is_err());
}

// contract: POL-012 (ask.quorum reaches the IR; design/03 §3.15)
#[test]
fn ir_version_2_and_quorum_default() {
    assert_eq!(IR_VERSION, 2);
    // A version-1 ask without the field reads as one approver.
    let v1 = serde_json::json!({"expiry": 900, "allow_run_grant": false, "summary": null, "step_up": "any"});
    let ask: AskOptions = serde_json::from_value(v1).unwrap();
    assert_eq!(ask.required_approvals, 1);
    let mut two = ask.clone();
    two.required_approvals = 2;
    let back: AskOptions = serde_json::from_value(serde_json::to_value(&two).unwrap()).unwrap();
    assert_eq!(back, two);
}
