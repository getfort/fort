use std::collections::BTreeSet;

use fort_core::policy_ir::{
    JsonPath, Outcome, PathSegment, PredicateIr, PredicateOp, ProjectIr, RuleIr, RuleOrigin,
    Scalar, SourceRef,
};

use super::*;
use crate::engine::tests::{fixture, n};

fn path(text: &str, segments: Vec<PathSegment>) -> JsonPath {
    JsonPath {
        text: text.into(),
        segments,
    }
}

fn key(k: &str) -> PathSegment {
    PathSegment::Key(k.into())
}

fn src() -> SourceRef {
    SourceRef {
        file: n("projects/sre/agents/sre-agent.yaml"),
        line: 1,
        column: 1,
    }
}

fn rule(id: &str, tool: &str, preds: Vec<(JsonPath, PredicateOp)>) -> RuleIr {
    RuleIr {
        id: n(id),
        outcome: Outcome::Allow,
        tools: BTreeSet::from([n(tool)]),
        tool_patterns: vec![n(tool)],
        predicates: preds
            .into_iter()
            .enumerate()
            .map(|(i, (path, op))| PredicateIr {
                index: u16::try_from(i).unwrap(),
                path,
                op,
                each: None,
                source: src(),
            })
            .collect(),
        reason: None,
        ask: None,
        description: String::new(),
        origin: RuleOrigin::Agent,
        source: src(),
    }
}

/// Example A's project with the agent's `ops` rules replaced.
fn project_with(rules: Vec<RuleIr>) -> ProjectIr {
    let mut ir = fixture("example-a");
    let mut project = ir.projects.remove("sre").unwrap();
    let access = project
        .agents
        .get_mut("sre-agent")
        .unwrap()
        .tool_access
        .get_mut("ops")
        .unwrap();
    access.rules = rules;
    project
}

#[test]
fn slot_names_follow_the_sanitising_rule() {
    let cases = [
        (
            path("$.tail_lines", vec![key("tail_lines")]),
            "a_tail_lines",
        ),
        (
            path(
                "$.items[2].name",
                vec![key("items"), PathSegment::Index(2), key("name")],
            ),
            "a_items_2__name",
        ),
        (
            path("$.tags[*]", vec![key("tags"), PathSegment::Wildcard]),
            "a_tags_all",
        ),
        (path("$['a-b.c']", vec![key("a-b.c")]), "a_a_b_c"),
        (path("$.o.i", vec![key("o"), key("i")]), "a_o__i"),
    ];
    for (p, want) in cases {
        assert_eq!(slot_base(&p), want, "{}", p.text);
    }
}

#[test]
fn long_slot_names_are_truncated_with_a_hash() {
    let long = "k".repeat(200);
    let p = path(&format!("$.{long}"), vec![key(&long)]);
    let name = slot_base(&p);
    assert_eq!(name.len(), 128);
    assert!(name.starts_with("a_kkk"));
    let (prefix, hex) = name.split_at(120);
    assert!(prefix.ends_with('_'));
    assert!(hex.chars().all(|c| c.is_ascii_hexdigit()), "{hex}");
    let other = path(&format!("$['{long}']"), vec![key(&long)]);
    assert_ne!(
        slot_base(&other),
        name,
        "same segments, different text, different hash"
    );
}

#[test]
fn colliding_names_get_suffixes_in_path_text_order() {
    let dashed = path("$['a-b']", vec![key("a-b")]);
    let under = path("$.a_b", vec![key("a_b")]);
    let taken = path("$.a_b_2", vec![key("a_b_2")]);
    let rules = vec![
        rule(
            "sre/agents/sre-agent#r1",
            "get_logs",
            vec![(dashed, PredicateOp::Present)],
        ),
        rule(
            "sre/agents/sre-agent#r2",
            "get_logs",
            vec![(under, PredicateOp::Present)],
        ),
        rule(
            "sre/agents/sre-agent#r3",
            "scale_deployment",
            vec![(taken, PredicateOp::Present)],
        ),
    ];
    let slots = project_slots(&project_with(rules)).unwrap();
    // Path-text order: `$.a_b` < `$.a_b_2` < `$['a-b']`.
    assert_eq!(slots.names["$.a_b"], "a_a_b");
    assert_eq!(slots.names["$.a_b_2"], "a_a_b_2");
    assert_eq!(slots.names["$['a-b']"], "a_a_b_3");
    let get_logs = slots.of("ops", "get_logs");
    let names: Vec<&str> = get_logs.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["a_a_b", "a_a_b_3"]);
    assert!(slots.of("ops", "list_deployments").is_empty());
}

#[test]
fn kinds_are_per_tool_and_conflicts_are_refused() {
    let x = || path("$.x", vec![key("x")]);
    let ok = vec![
        rule(
            "sre/agents/sre-agent#r1",
            "get_logs",
            vec![(x(), PredicateOp::Equals(Scalar::Int(1)))],
        ),
        rule(
            "sre/agents/sre-agent#r2",
            "get_logs",
            vec![(x(), PredicateOp::Present)],
        ),
        rule(
            "sre/agents/sre-agent#r3",
            "scale_deployment",
            vec![(x(), PredicateOp::Equals(Scalar::Str("a".into())))],
        ),
        rule(
            "sre/agents/sre-agent#r4",
            "delete_pod",
            vec![(x(), PredicateOp::Absent)],
        ),
    ];
    let slots = project_slots(&project_with(ok)).unwrap();
    assert_eq!(slots.of("ops", "get_logs")[0].kind, Some(ValueKind::Int));
    assert_eq!(
        slots.of("ops", "scale_deployment")[0].kind,
        Some(ValueKind::Str)
    );
    assert_eq!(slots.of("ops", "delete_pod")[0].kind, None);
    let conflict = vec![
        rule(
            "sre/agents/sre-agent#r1",
            "get_logs",
            vec![(x(), PredicateOp::Equals(Scalar::Int(1)))],
        ),
        rule(
            "sre/agents/sre-agent#r2",
            "get_logs",
            vec![(x(), PredicateOp::Glob(n("a*")))],
        ),
    ];
    let err = project_slots(&project_with(conflict)).unwrap_err();
    assert!(matches!(err, PolicyError::Validation(m) if m.contains("E0504")));
}

#[test]
fn glob_only_paths_get_no_slot_and_undeclared_tools_are_skipped() {
    let s = || path("$.s", vec![key("s")]);
    let rules = vec![
        rule(
            "sre/agents/sre-agent#r1",
            "get_logs",
            vec![(s(), PredicateOp::Glob(n("a*")))],
        ),
        rule(
            "sre/agents/sre-agent#r2",
            "drop_database",
            vec![(s(), PredicateOp::Present)],
        ),
    ];
    let slots = project_slots(&project_with(rules)).unwrap();
    assert!(slots.of("ops", "get_logs").is_empty());
    assert!(slots.of("ops", "drop_database").is_empty());
    assert!(slots.names.is_empty());
}
