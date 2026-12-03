use super::*;
use crate::eval::examples_tests::example_a;
use crate::eval::fixture_tests::{agent, n, project, rule, server};
use fort_core::policy_ir::Outcome;

fn parts(projects: Vec<ProjectIr>) -> IrParts {
    IrParts {
        source_schema_version: 1,
        bundle_hash: BundleHash::from_bytes([7; 32]),
        projects: projects.into_iter().map(|p| (p.name.clone(), p)).collect(),
    }
}

fn allow(id: &str) -> fort_core::policy_ir::RuleIr {
    rule(
        id,
        Outcome::Allow,
        ["t".to_string()]
            .into_iter()
            .collect::<std::collections::BTreeSet<String>>(),
        vec![],
        None,
        None,
    )
}

#[test]
fn build_sorts_and_deduplicates_rules_and_hashes() {
    let rules = vec![
        allow("p/rulesets/r#b"),
        allow("p/agents/a#a"),
        allow("p/rulesets/r#b"),
    ];
    let a = agent("p", "a", '2', &[], vec![("s", rules)]);
    let ir = build_ir(parts(vec![project(
        "p",
        vec![server("p", "s", '1', &["t"])],
        vec![a],
    )]))
    .unwrap();
    let ids: Vec<_> = ir.projects["p"].agents["a"].tool_access["s"]
        .rules
        .iter()
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(ids, ["p/agents/a#a", "p/rulesets/r#b"]);
    assert_eq!(ir.ir_version, IR_VERSION);
    assert_eq!(ir.compiler_version.as_str(), COMPILER_VERSION);
    assert_eq!(ir.ir_hash, super::super::hash::ir_hash(&ir).unwrap());
    assert_eq!(ir.projects["p"].agents["a"].runtime.tool_endpoints.len(), 1);
}

#[test]
fn build_refuses_inconsistent_input() {
    let s = || server("p", "s", '1', &["t"]);
    let mut clash = allow("p/agents/a#x");
    clash.description = "other".into();
    let two_rules = agent(
        "p",
        "a",
        '2',
        &[],
        vec![("s", vec![allow("p/agents/a#x"), clash])],
    );
    let mut tools_call = agent("p", "a", '2', &[], vec![("s", vec![])]);
    tools_call
        .tool_access
        .get_mut("s")
        .unwrap()
        .methods
        .insert(n("tools/call"));
    let mut wrong_project = agent("p", "a", '2', &[], vec![]);
    wrong_project.key.project = n("q");
    for a in [two_rules, tools_call, wrong_project] {
        assert!(build_ir(parts(vec![project("p", vec![s()], vec![a])])).is_err());
    }
    let mut renamed_agent = project("p", vec![], vec![agent("p", "a", '2', &[], vec![])]);
    let moved = renamed_agent.agents.remove("a").unwrap();
    renamed_agent.agents.insert(n("b"), moved);
    assert!(build_ir(parts(vec![renamed_agent])).is_err());
    let mut renamed = project("p", vec![], vec![]);
    renamed.name = n("q");
    let mut p = parts(vec![]);
    p.projects.insert(n("p"), renamed);
    assert!(build_ir(p).is_err());
}

#[test]
fn build_is_deterministic() {
    assert_eq!(example_a(), example_a());
}
