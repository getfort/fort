use std::collections::BTreeSet;

use fort_core::policy_ir::{JsonPath, PathSegment, PredicateIr, RuleOrigin, SourceRef};
use serde_json::json;

use super::*;
use crate::engine::tests::n;

fn rule(outcome: Outcome, path: JsonPath, op: PredicateOp, each: Option<Quantifier>) -> RuleIr {
    let src = SourceRef {
        file: n("projects/sre/agents/sre-agent.yaml"),
        line: 1,
        column: 1,
    };
    RuleIr {
        id: n("sre/agents/sre-agent#r"),
        outcome,
        tools: BTreeSet::from([n("get_logs")]),
        tool_patterns: vec![n("get_logs")],
        predicates: vec![PredicateIr {
            index: 0,
            path,
            op,
            each,
            source: src.clone(),
        }],
        reason: (outcome != Outcome::Allow).then(|| n("r")),
        ask: None,
        description: String::new(),
        origin: RuleOrigin::Agent,
        source: src,
    }
}

fn scalar_path() -> JsonPath {
    JsonPath {
        text: "$.s".into(),
        segments: vec![PathSegment::Key("s".into())],
    }
}

fn tags_path() -> JsonPath {
    JsonPath {
        text: "$.tags[*]".into(),
        segments: vec![PathSegment::Key("tags".into()), PathSegment::Wildcard],
    }
}

fn one(rule: &RuleIr) -> Fact {
    let mut facts = facts_for(rule, &mut Matchers::new()).unwrap();
    assert_eq!(facts.len(), 1);
    facts.remove(0)
}

#[test]
fn fact_ids_and_the_side_rule() {
    // contract: POL-016 (malformed or non-string values: true in deny rules, false in allow)
    let glob = PredicateOp::Glob(n("a*"));
    let deny = one(&rule(Outcome::Deny, scalar_path(), glob.clone(), None));
    let allow = one(&rule(Outcome::Allow, scalar_path(), glob, None));
    assert_eq!(deny.id, "sre/agents/sre-agent#r.p0");
    let cases = [
        (json!({"s": "abc"}), true, true),
        (json!({"s": "xyz"}), false, false),
        (json!({}), false, false),
        (json!({"s": 7}), true, false),
        (json!({"s": null}), true, false),
    ];
    for (args, d, a) in cases {
        assert_eq!(deny.holds(&args).unwrap(), d, "deny {args}");
        assert_eq!(allow.holds(&args).unwrap(), a, "allow {args}");
    }
    // The side rule is decided before the `not_` negation.
    let not_allow = one(&rule(
        Outcome::Allow,
        scalar_path(),
        PredicateOp::NotRegex(n("a.*")),
        None,
    ));
    assert!(!not_allow.holds(&json!({"s": 7})).unwrap());
    assert!(not_allow.holds(&json!({"s": "b"})).unwrap());
}

#[test]
fn wildcard_facts_are_quantified() {
    let any = one(&rule(
        Outcome::Deny,
        tags_path(),
        PredicateOp::Glob(n("t*")),
        Some(Quantifier::Any),
    ));
    let all = one(&rule(
        Outcome::Allow,
        tags_path(),
        PredicateOp::Glob(n("t*")),
        Some(Quantifier::All),
    ));
    assert!(any.holds(&json!({"tags": ["x", "tb"]})).unwrap());
    assert!(!all.holds(&json!({"tags": ["x", "tb"]})).unwrap());
    assert!(!any.holds(&json!({"tags": []})).unwrap());
    assert!(all.holds(&json!({"tags": []})).unwrap());
    assert!(
        any.holds(&json!({"tags": ["ta", 3]})).unwrap(),
        "deny side: bad element"
    );
    assert!(
        !all.holds(&json!({"tags": "ta"})).unwrap(),
        "allow side: malformed"
    );
}
