use std::path::PathBuf;
use std::time::Duration;

use fort_core::policy_ir::{
    AgentKey, AskOptions, Outcome, PolicyIr, PredicateOp, RuleId, ServerName, StepUpRequirement,
};
use serde_json::{Value, json};

use super::*;
use crate::eval::examples_tests::{example_a, example_b};
use crate::eval::fixture_tests::{agent, ask, built, n, project, rule, server};

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/vectors/decisions")
}

/// The committed IR fixture `name`, checked against the one built here; `FORT_BLESS=1`
/// rewrites it.
fn fixture(name: &str) -> PolicyIr {
    let ir = match name {
        "example-a" => example_a(),
        "example-b" => example_b(),
        other => panic!("unknown fixture {other}"),
    };
    let file = vectors_dir().join(format!("{name}.ir.json"));
    let text = serde_json::to_string_pretty(&ir).unwrap() + "\n";
    if std::env::var_os("FORT_BLESS").is_some() {
        std::fs::write(&file, &text).unwrap();
    }
    let committed = std::fs::read_to_string(&file).unwrap();
    assert_eq!(
        committed, text,
        "{name}.ir.json is stale; rerun with FORT_BLESS=1"
    );
    serde_json::from_str(&committed).unwrap()
}

fn agent_key(s: &str) -> AgentKey {
    let (project, agent) = s.split_once('/').unwrap();
    AgentKey {
        project: n(project),
        agent: n(agent),
    }
}

fn expected(e: &Value) -> VerdictOutcome {
    let rules: Vec<RuleId> = e["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| n(r.as_str().unwrap()))
        .collect();
    let reason = || n(e["reason"].as_str().unwrap());
    match e["outcome"].as_str().unwrap() {
        "allow" => VerdictOutcome::Allow { rules },
        "deny" => VerdictOutcome::Deny {
            rules,
            reason: reason(),
        },
        "ask" => VerdictOutcome::Ask {
            rules,
            reason: reason(),
            options: serde_json::from_value(e["ask"].clone()).unwrap(),
        },
        other => panic!("unknown outcome {other}"),
    }
}

fn decide_on(
    ir: &PolicyIr,
    agent: &AgentKey,
    server: &str,
    tool: &str,
    args: Option<&Value>,
) -> Verdict {
    let engine = ReferenceEngine;
    let p = engine.load(ir).unwrap();
    let server: ServerName = n(server);
    engine.decide_tool_call(
        &p,
        &ToolCallContext {
            agent,
            server: &server,
            tool,
            arguments: args,
            caller_chain: &[],
        },
    )
}

#[test]
fn pol_022_reference_vectors() {
    // contract: POL-022 (design/01 §7.3: V-SRE-01…18 and V-SUP-01…08, exact)
    let text = std::fs::read_to_string(vectors_dir().join("vectors.json")).unwrap();
    let doc: Value = serde_json::from_str(&text).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 26);
    let (a, b) = (fixture("example-a"), fixture("example-b"));
    for v in vectors {
        let ir = if v["fixture"] == "example-a" { &a } else { &b };
        let agent = agent_key(v["agent"].as_str().unwrap());
        let verdict = decide_on(
            ir,
            &agent,
            v["server"].as_str().unwrap(),
            v["tool"].as_str().unwrap(),
            v.get("arguments"),
        );
        assert_eq!(verdict.outcome, expected(&v["expect"]), "{}", v["id"]);
    }
}

#[test]
fn pol_022_absent_arguments_evaluate_as_empty_object() {
    // contract: POL-022 (design/01 §2.9 step 1: `None` is `{}`)
    let ir = example_a();
    let verdict = decide_on(&ir, &agent_key("sre/sre-agent"), "ops", "get_logs", None);
    assert_eq!(
        verdict.outcome,
        VerdictOutcome::Allow {
            rules: vec![n("sre/rulesets/ops-read#allow-default-logs")]
        }
    );
}

#[test]
fn pol_023_undeclared_tool_and_unlisted_server_denied() {
    // contract: POL-023 (T-POL-023-a)
    let mut ir = example_a();
    let project = ir.projects.get_mut("sre").unwrap();
    let extra = server("sre", "extra", '5', &["get_logs"]);
    project.tool_servers.insert(n("extra"), extra);
    let agent = agent_key("sre/sre-agent");
    let deny = |slug: &str| VerdictOutcome::Deny {
        rules: vec![],
        reason: n(slug),
    };
    let args = json!({});
    let cases = [
        ("ops", "drop_database", "unknown_tool"),
        ("ops", "get_log", "unknown_tool"),
        ("extra", "get_logs", "tool_server_not_allowed"),
        ("nowhere", "get_logs", "tool_server_not_allowed"),
    ];
    for (server, tool, reason) in cases {
        let verdict = decide_on(&ir, &agent, server, tool, Some(&args));
        assert_eq!(verdict.outcome, deny(reason), "{server}/{tool}");
    }
}

#[test]
fn pol_023_rules_naming_an_undeclared_tool_never_allow_it() {
    // contract: POL-023 (a rule cannot reach a tool the server does not declare)
    let mut ir = example_a();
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
    let tools = ["drop_database".to_string()]
        .into_iter()
        .collect::<std::collections::BTreeSet<String>>();
    access.rules.push(rule(
        "sre/agents/sre-agent#x",
        Outcome::Allow,
        tools,
        vec![],
        None,
        None,
    ));
    let verdict = decide_on(
        &ir,
        &agent_key("sre/sre-agent"),
        "ops",
        "drop_database",
        None,
    );
    assert_eq!(
        verdict.outcome,
        VerdictOutcome::Deny {
            rules: vec![],
            reason: n("unknown_tool")
        }
    );
}

#[test]
fn pol_010_verdict_carries_engine_bundle_and_ir_version() {
    // contract: POL-010 (T-POL-010-a against ReferenceEngine)
    let ir = example_b();
    let agent = agent_key("support/support-triage");
    for (tool, args) in [
        ("get_ticket", json!({})),
        ("close_ticket", json!({})),
        ("x", json!(1)),
    ] {
        let verdict = decide_on(&ir, &agent, "tickets", tool, Some(&args));
        assert_eq!(verdict.engine, ReferenceEngine.id());
        assert!(verdict.engine.as_str().starts_with("reference@"));
        assert_eq!(verdict.bundle_hash, ir.bundle_hash);
        assert_eq!(verdict.ir_version, ir.ir_version);
    }
    let p = ReferenceEngine.load(&ir).unwrap();
    assert_eq!((p.ir_hash, p.bundle_hash), (ir.ir_hash, ir.bundle_hash));
}

#[test]
fn pol_009_parallel_and_round_trip_decisions_identical() {
    // contract: POL-009 (T-POL-009-a: 1,000 evaluations in parallel; IR → JSON → IR)
    let ir = example_a();
    let agent = agent_key("sre/sre-agent");
    let args = json!({"replicas": -1, "namespace": "kube-system"});
    let first = decide_on(&ir, &agent, "ops", "scale_deployment", Some(&args));
    let engine = ReferenceEngine;
    let p = engine.load(&ir).unwrap();
    let server: ServerName = n("ops");
    let ctx = ToolCallContext {
        agent: &agent,
        server: &server,
        tool: "scale_deployment",
        arguments: Some(&args),
        caller_chain: &[],
    };
    std::thread::scope(|s| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                s.spawn(|| {
                    (0..125)
                        .map(|_| engine.decide_tool_call(&p, &ctx))
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        for h in handles {
            assert!(h.join().unwrap().iter().all(|v| *v == first));
        }
    });
    let back: PolicyIr = serde_json::from_str(&serde_json::to_string(&ir).unwrap()).unwrap();
    assert_eq!(
        decide_on(&back, &agent, "ops", "scale_deployment", Some(&args)),
        first
    );
}

#[test]
fn pol_008_ask_options_merge_over_every_matching_ask() {
    // contract: POL-008 (design/01 §2.10: expiry = min, run grant = AND, OIDC if any, smallest
    // id's summary)
    let mut ir = example_a();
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
    let mut oidc = ask(60, true, Some("later"));
    oidc.step_up = StepUpRequirement::Oidc;
    let tools = ["restart_deployment".to_string()]
        .into_iter()
        .collect::<std::collections::BTreeSet<String>>();
    access.rules.push(rule(
        "sre/agents/sre-agent#z-oidc",
        Outcome::Ask,
        tools,
        vec![],
        Some("needs_oidc"),
        Some(oidc),
    ));
    let args = json!({"namespace": "checkout"});
    let verdict = decide_on(
        &ir,
        &agent_key("sre/sre-agent"),
        "ops",
        "restart_deployment",
        Some(&args),
    );
    assert_eq!(
        verdict.outcome,
        VerdictOutcome::Ask {
            rules: vec![
                n("sre/agents/sre-agent#change-needs-approval"),
                n("sre/agents/sre-agent#z-oidc")
            ],
            reason: n("change_requires_approval"),
            options: AskOptions {
                expiry: Duration::from_mins(30),
                allow_run_grant: true,
                summary: Some("Restart or roll back a production deployment".into()),
                step_up: StepUpRequirement::Oidc,
                required_approvals: 1,
            },
        }
    );
}

#[test]
fn unknown_agent_and_foreign_state_are_errors() {
    let ir = example_a();
    let verdict = decide_on(&ir, &agent_key("sre/ghost"), "ops", "get_logs", None);
    assert_eq!(
        verdict.outcome,
        VerdictOutcome::Error {
            failure: EngineFailure::Internal
        }
    );
    let foreign = LoadedPolicy::new(
        ReferenceEngine.id(),
        ir.bundle_hash,
        ir.ir_hash,
        ir.ir_version,
        std::sync::Arc::new(()),
    );
    let agent = agent_key("sre/sre-agent");
    let server: ServerName = n("ops");
    let ctx = ToolCallContext {
        agent: &agent,
        server: &server,
        tool: "get_logs",
        arguments: None,
        caller_chain: &[],
    };
    let verdict = ReferenceEngine.decide_tool_call(&foreign, &ctx);
    assert_eq!(
        verdict.outcome,
        VerdictOutcome::Error {
            failure: EngineFailure::Internal
        }
    );
    assert_eq!(
        evaluate(&ir, &ctx),
        VerdictOutcome::Allow {
            rules: vec![n("sre/rulesets/ops-read#allow-default-logs")]
        }
    );
}

#[test]
fn load_rejects_other_ir_versions_and_broken_rules() {
    let mut ir = example_a();
    ir.ir_version = IR_VERSION + 1;
    assert_eq!(
        ReferenceEngine.load(&ir).unwrap_err(),
        PolicyError::IrVersion(IR_VERSION + 1)
    );
    let mut ir = example_b();
    let access = ir
        .projects
        .get_mut("support")
        .unwrap()
        .agents
        .get_mut("support-triage")
        .unwrap()
        .tool_access
        .get_mut("tickets")
        .unwrap();
    assert!(access.rules[0].id.as_str().ends_with("#internal-notes"));
    access.rules[0].predicates[1].op = PredicateOp::Regex(n(r"(a)\1"));
    assert!(matches!(
        ReferenceEngine.load(&ir),
        Err(PolicyError::Validation(_))
    ));
}

#[test]
fn reference_engine_declines_model_calls_and_authz() {
    let ir = example_a();
    let p = ReferenceEngine.load(&ir).unwrap();
    let v = ReferenceEngine.decide_model_call(&p, &ModelCallContext::default());
    assert_eq!(
        v.outcome,
        VerdictOutcome::Error {
            failure: EngineFailure::Unsupported
        }
    );
    assert_eq!(ReferenceEngine.export(&p), EngineArtifacts::default());
}

/// One rule on tool `t`, decided for `args`: true when the rule matched.
fn single_rule_matches(outcome: Outcome, op: PredicateOp, args: &Value) -> bool {
    let reason = (outcome != Outcome::Allow).then_some("r");
    let opts = (outcome == Outcome::Ask).then(|| ask(15, false, None));
    let tools = ["t".to_string()]
        .into_iter()
        .collect::<std::collections::BTreeSet<String>>();
    let r = rule(
        "p/agents/a#r",
        outcome,
        tools,
        vec![("$.o.i", op)],
        reason,
        opts,
    );
    let a = agent("p", "a", '2', &[], vec![("s", vec![r])]);
    let ir = built(
        vec![project("p", vec![server("p", "s", '1', &["t"])], vec![a])],
        1,
    );
    match decide_on(&ir, &agent_key("p/a"), "s", "t", Some(args)).outcome {
        VerdictOutcome::Allow { rules }
        | VerdictOutcome::Ask { rules, .. }
        | VerdictOutcome::Deny { rules, .. } => !rules.is_empty(),
        VerdictOutcome::Error { failure } => panic!("{failure:?}"),
    }
}

#[test]
fn pol_016_malformed_path_is_true_on_the_deny_side_only() {
    // contract: POL-016 (design/01 §3.2: Malformed ⇒ side == DenySide, for present/absent and
    // typed operators alike)
    use fort_core::policy_ir::Number;
    let malformed = json!({"o": "x"});
    for op in [
        PredicateOp::Present,
        PredicateOp::Absent,
        PredicateOp::Lte(Number::Int(0)),
        PredicateOp::Gte(Number::Int(0)),
    ] {
        assert!(
            !single_rule_matches(Outcome::Allow, op.clone(), &malformed),
            "allow {op:?}"
        );
        assert!(
            single_rule_matches(Outcome::Deny, op.clone(), &malformed),
            "deny {op:?}"
        );
        assert!(
            single_rule_matches(Outcome::Ask, op.clone(), &malformed),
            "ask {op:?}"
        );
    }
    // Missing is not Malformed: only `absent` holds, on both sides.
    let missing = json!({"o": {}});
    for outcome in [Outcome::Allow, Outcome::Deny] {
        assert!(single_rule_matches(outcome, PredicateOp::Absent, &missing));
        assert!(!single_rule_matches(
            outcome,
            PredicateOp::Present,
            &missing
        ));
        assert!(!single_rule_matches(
            outcome,
            PredicateOp::Lte(Number::Int(0)),
            &missing
        ));
    }
}

#[test]
fn pol_016_mistyped_nested_field_never_allows() {
    // contract: POL-016 (CI seed cc 37ccdf75…: `o.i` a string where a numeric predicate wants a
    // number, or past the exact range, is true on the deny side and false on the allow side)
    use fort_core::policy_ir::Number;
    for bad in [
        json!({"o": {"i": "3"}}),
        json!({"o": {"i": 1e300}}),
        json!({"o": {"i": 1_152_921_504_606_846_976_u64}}),
        json!({"o": {"i": [[1]]}}),
    ] {
        for op in [
            PredicateOp::Gt(Number::Int(0)),
            PredicateOp::Lte(Number::Int(0)),
            PredicateOp::Between(Number::Int(-3), Number::Int(3)),
        ] {
            assert!(
                !single_rule_matches(Outcome::Allow, op.clone(), &bad),
                "allow {op:?} {bad}"
            );
            assert!(
                single_rule_matches(Outcome::Deny, op.clone(), &bad),
                "deny {op:?} {bad}"
            );
            assert!(
                single_rule_matches(Outcome::Ask, op.clone(), &bad),
                "ask {op:?} {bad}"
            );
        }
    }
}

#[test]
fn pol_016_presence_has_no_kind() {
    // contract: POL-016 (the CI failure's minimal input: `o: null` ⇒ `{"o": {"i": "3"}}` makes an
    // allow `o.i present` hold. The value exists; presence requires no kind, so this is not an
    // unrepresentable value and the rule rightly matches.)
    let before = json!({"o": null});
    let after = json!({"o": {"i": "3"}});
    for outcome in [Outcome::Allow, Outcome::Deny] {
        assert!(!single_rule_matches(outcome, PredicateOp::Present, &before));
        assert!(single_rule_matches(outcome, PredicateOp::Present, &after));
        assert!(single_rule_matches(outcome, PredicateOp::Absent, &before));
        assert!(!single_rule_matches(outcome, PredicateOp::Absent, &after));
    }
}

#[test]
fn load_refuses_duplicate_rule_ids() {
    // A hand-built IR (not through `build_ir`) must not decide by rule order (ENF-011).
    let mut ir = example_a();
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
    let mut twin = access.rules[0].clone();
    twin.outcome = Outcome::Deny;
    twin.reason = Some(n("twin"));
    access.rules.push(twin);
    assert!(matches!(
        ReferenceEngine.load(&ir),
        Err(PolicyError::Validation(_))
    ));
}
