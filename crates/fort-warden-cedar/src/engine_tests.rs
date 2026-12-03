use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

use fort_core::BundleHash;
use fort_core::policy_ir::{AgentKey, IR_VERSION, IrHash, ServerName, ValueKind};
use fort_warden_policy::authz_ir::{AuthzPrincipal, AuthzResource};
use fort_warden_policy::{
    AuthzRequest, EngineFailure, LoadedAuthz, LoadedPolicy, PolicyEngine, PolicyError,
    ToolCallContext, VerdictOutcome,
};
use serde_json::{Value, json};

use super::*;
use crate::tools::slots::Slot;

/// Parses a validated name; fixtures are static, so a bad one is a test bug.
pub(crate) fn n<T: FromStr>(s: &str) -> T
where
    T::Err: std::fmt::Debug,
{
    s.parse().unwrap()
}

/// M02d's committed IR fixture `example-a` or `example-b`.
pub(crate) fn fixture(name: &str) -> PolicyIr {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fort-warden-policy/tests/vectors/decisions");
    let text = std::fs::read_to_string(dir.join(format!("{name}.ir.json"))).unwrap();
    serde_json::from_str(&text).unwrap()
}

pub(crate) fn sre_agent() -> AgentKey {
    AgentKey {
        project: n("sre"),
        agent: n("sre-agent"),
    }
}

fn wrap(loaded: Loaded) -> LoadedPolicy {
    let hash = loaded.ir.bundle_hash;
    let (ir_hash, version) = (loaded.ir.ir_hash, loaded.ir.ir_version);
    LoadedPolicy::new(CedarEngine.id(), hash, ir_hash, version, Arc::new(loaded))
}

fn decide_on(p: &LoadedPolicy, key: &AgentKey, tool: &str, args: &Value) -> VerdictOutcome {
    let server: ServerName = n("ops");
    let c = ToolCallContext {
        agent: key,
        server: &server,
        tool,
        arguments: Some(args),
        caller_chain: &[],
    };
    CedarEngine.decide_tool_call(p, &c).outcome
}

#[test]
fn cedar_engine_id_names_the_linked_cedar_version() {
    let id = CedarEngine.id();
    assert_eq!(
        id.as_str(),
        format!("cedar@{}", cedar_policy::get_sdk_version())
    );
    assert!(id.as_str().starts_with("cedar@4.14."));
}

#[test]
fn foreign_state_and_authz_fail_closed() {
    let e = CedarEngine;
    let hash = BundleHash::from_bytes([1; 32]);
    let p = LoadedPolicy::new(e.id(), hash, IrHash::from_bytes([1; 32]), 1, Arc::new(()));
    let v = decide_on(&p, &sre_agent(), "get_logs", &json!({}));
    assert_eq!(
        v,
        VerdictOutcome::Error {
            failure: EngineFailure::Internal
        }
    );
    assert!(e.export(&p).files.is_empty());
    let authz = LoadedAuthz::new(e.id(), 0, Arc::new(()));
    let req = AuthzRequest {
        principal: AuthzPrincipal::BreakGlass,
        permission: fort_core::identity::Permission::ALL[0],
        resource: AuthzResource::System,
    };
    assert!(!e.authorize(&authz, &req).is_allowed());
}

#[test]
fn load_refuses_another_ir_version() {
    let mut ir = fixture("example-a");
    ir.ir_version = IR_VERSION + 1;
    assert_eq!(
        CedarEngine.load(&ir).unwrap_err(),
        PolicyError::IrVersion(IR_VERSION + 1)
    );
}

#[test]
fn pol_018_generator_bug_rejected_at_load() {
    // contract: POL-018 (T-POL-018-a: a generator bug is E0901 at load, never a runtime error)
    let ir = fixture("example-a");
    let (good, slots) = generate(&ir).unwrap();
    assert!(assemble(&ir, &good, &slots).is_ok());
    let reads = |g: &Generated| {
        g.policies
            .iter()
            .position(|p| p.id == "sre/rulesets/ops-read#allow-reads@sre/sre-agent")
            .unwrap()
    };
    let edits: [(&str, &str); 4] = [
        // An undeclared slot.
        (
            "resource\n);",
            "resource\n) when { context.args.a_nope == 1 };",
        ),
        // Always false: strict validation's "impossible policy" warning is an error too.
        ("resource\n);", "resource\n) when { false };"),
        // An annotation that disagrees with the IR table.
        ("@fort_outcome(\"allow\")", "@fort_outcome(\"deny\")"),
        (
            "@fort_rule(\"sre/rulesets/ops-read#allow-reads\")",
            "@fort_rule(\"x\")",
        ),
    ];
    for (from, to) in edits {
        let mut bad = good.clone();
        let i = reads(&bad);
        bad.policies[i].text = bad.policies[i].text.replace(from, to);
        assert_ne!(bad.policies[i].text, good.policies[i].text, "{to}");
        let err = assemble(&ir, &bad, &slots).err().unwrap();
        assert!(matches!(err, PolicyError::Validation(_)), "{to}: {err:?}");
    }
    let mut bad = good.clone();
    bad.schema = bad
        .schema
        .replace("present: Set<String>", "present: Set<Strin>");
    assert!(matches!(
        assemble(&ir, &bad, &slots).err().unwrap(),
        PolicyError::Validation(_)
    ));
}

#[test]
fn pol_018_eval_error_is_error_eval() {
    // contract: POL-018 (T-POL-018-b: a Cedar evaluation error decides Error{Eval})
    let ir = fixture("example-a");
    let (mut g, slots) = generate(&ir).unwrap();
    let i = g
        .policies
        .iter()
        .position(|p| p.id == "sre/rulesets/ops-read#allow-reads@sre/sre-agent")
        .unwrap();
    // Long overflow passes strict validation but fails at evaluation.
    g.policies[i].text = g.policies[i].text.replace(
        "resource\n);",
        "resource\n) when { 9223372036854775807 + 1 > 0 };",
    );
    let p = wrap(assemble(&ir, &g, &slots).unwrap());
    assert_eq!(
        decide_on(&p, &sre_agent(), "list_deployments", &json!({})),
        VerdictOutcome::Error {
            failure: EngineFailure::Eval
        }
    );
}

#[test]
fn pol_018_erroring_forbid_on_a_permitted_call_is_error_eval() {
    // contract: POL-018 (T-POL-018-b: Cedar skips a forbid that errors, so its own decision for a
    // call another rule permits is Allow; only the errors-first check makes it Error{Eval})
    let mut ir = fixture("example-a");
    let access = ir
        .projects
        .get_mut("sre")
        .unwrap()
        .agents
        .get_mut("sre-agent")
        .unwrap()
        .tool_access
        .get_mut("ops")
        .unwrap();
    let mut broken = access
        .rules
        .iter()
        .find(|r| r.id.as_str() == "sre/rulesets/ops-guardrails#never-delete")
        .unwrap()
        .clone();
    broken.id = n("sre/rulesets/ops-guardrails#zz-broken");
    broken.tools = std::collections::BTreeSet::from([n("get_logs")]);
    access.rules.push(broken);
    let (mut g, slots) = generate(&ir).unwrap();
    let i = g
        .policies
        .iter()
        .position(|p| p.id == "sre/rulesets/ops-guardrails#zz-broken@sre/sre-agent")
        .unwrap();
    g.policies[i].text = g.policies[i].text.replace(
        "resource\n);",
        "resource\n) when { 9223372036854775807 + 1 > 0 };",
    );
    let loaded = assemble(&ir, &g, &slots).unwrap();
    let args = json!({"tail_lines": 200});

    // Cedar's own answer: the permit holds, the forbid errored and was skipped.
    let part = &loaded.agents[&sre_agent()];
    let action = &part.actions["ops"]["get_logs"];
    let ctx = context::build(&action.slots, &action.facts, &args).unwrap();
    let req = Request::new(
        part.principal.clone(),
        action.action.clone(),
        action.resource.clone(),
        ctx,
        Some(&loaded.schema),
    )
    .unwrap();
    let resp = Authorizer::new().is_authorized(&req, &part.policies, &loaded.entities);
    assert_eq!(resp.decision(), cedar_policy::Decision::Allow);
    assert_eq!(resp.diagnostics().errors().count(), 1);
    assert_eq!(
        outcome(&resp, &part.table),
        Err(EngineFailure::Eval),
        "verdict::outcome reads the errors before the decision"
    );

    let p = wrap(loaded);
    assert_eq!(
        decide_on(&p, &sre_agent(), "get_logs", &args),
        VerdictOutcome::Error {
            failure: EngineFailure::Eval
        }
    );
}

#[test]
fn pol_018_request_validation_error_is_error_request() {
    // contract: POL-018 (a context the schema rejects decides Error{Request})
    let ir = fixture("example-a");
    let (g, slots) = generate(&ir).unwrap();
    let mut loaded = assemble(&ir, &g, &slots).unwrap();
    let part = loaded
        .agents
        .get_mut(&sre_agent())
        .unwrap()
        .actions
        .get_mut("ops")
        .unwrap()
        .get_mut("get_logs")
        .unwrap();
    // The schema types `a_tail_lines` as Long; a recipe that sends a string is a bug.
    let mut wrong: Vec<Slot> = part.slots.to_vec();
    for s in &mut wrong {
        s.kind = Some(ValueKind::Str);
    }
    part.slots = Arc::from(wrong);
    let p = wrap(loaded);
    assert_eq!(
        decide_on(&p, &sre_agent(), "get_logs", &json!({"tail_lines": "200"})),
        VerdictOutcome::Error {
            failure: EngineFailure::Request
        }
    );
}

#[test]
fn unknown_agent_is_internal_and_partitions_are_per_agent() {
    let ir = fixture("example-a");
    let p = CedarEngine.load(&ir).unwrap();
    let stranger = AgentKey {
        project: n("sre"),
        agent: n("nobody"),
    };
    assert_eq!(
        decide_on(&p, &stranger, "get_logs", &json!({})),
        VerdictOutcome::Error {
            failure: EngineFailure::Internal
        }
    );
}

#[test]
fn export_is_deterministic_and_matches_the_design() {
    let ir = fixture("example-a");
    let a = CedarEngine.export(&CedarEngine.load(&ir).unwrap());
    let b = CedarEngine.export(&CedarEngine.load(&ir).unwrap());
    assert_eq!(a, b);
    let names: Vec<&str> = a.files.keys().map(String::as_str).collect();
    assert_eq!(names, ["policies.cedar", "schema.cedarschema"]);
    insta::assert_snapshot!("example_a_schema", a.files["schema.cedarschema"]);
    insta::assert_snapshot!("example_a_policies", a.files["policies.cedar"]);
    let b_ir = fixture("example-b");
    let b = CedarEngine.export(&CedarEngine.load(&b_ir).unwrap());
    // design/01 §2.10: example B's not_regex is a fact.
    assert!(
        b.files["policies.cedar"].contains(
            "context.facts.contains(\"support/agents/support-triage#internal-notes.p1\")"
        )
    );
}
