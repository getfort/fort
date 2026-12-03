use std::collections::BTreeSet;

use fort_core::policy_ir::{JsonPath, Number, Outcome, PredicateOp, Scalar};

use super::*;
use crate::eval::fixture_tests::{agent, project, rule, server};

fn tools(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|t| (*t).to_owned()).collect()
}

#[test]
fn kinds_compare_parsed_paths() {
    // design/01 §2.4.7: `$.count` and `$['count']` are one argument, so an
    // int and a string predicate on them conflict, E0504, naming both rules.
    let a = rule(
        "p/agents/a#by-dot",
        Outcome::Allow,
        tools(&["t"]),
        vec![("$.count", PredicateOp::Gt(Number::Int(1)))],
        None,
        None,
    );
    let mut b = rule(
        "p/agents/a#by-bracket",
        Outcome::Deny,
        tools(&["t"]),
        vec![("$.count", PredicateOp::Equals(Scalar::Str("x".into())))],
        Some("bad_count"),
        None,
    );
    b.predicates[0].path = JsonPath {
        text: "$['count']".into(),
        segments: vec![PathSegment::Key("count".into())],
    };
    let p = project(
        "p",
        vec![server("p", "s", '1', &["t"])],
        vec![agent("p", "a", '2', &[], vec![("s", vec![a, b])])],
    );
    let diags = check(&p);
    assert_eq!(diags.len(), 1, "{diags:?}");
    let d = &diags[0];
    assert_eq!(d.code, DiagCode::E0504);
    assert!(d.message.contains("p/agents/a#by-dot"), "{}", d.message);
    assert!(d.message.contains("p/agents/a#by-bracket"), "{}", d.message);
    assert_eq!(d.related.len(), 1);
}

#[test]
fn path_keys_quote_keys() {
    let key = path_key(&[
        PathSegment::Key("a\"b".into()),
        PathSegment::Index(2),
        PathSegment::Wildcard,
    ]);
    assert_eq!(key, r#"["a\"b"][2][*]"#);
}
