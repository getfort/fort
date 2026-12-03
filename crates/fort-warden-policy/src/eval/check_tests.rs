use fort_core::policy_ir::{
    GlobPattern, Number, PredicateOp, Quantifier, Scalar, ScalarSet, ValueKind,
};

use super::*;
use crate::eval::fixture_tests::{n, path};

fn regex(p: &str) -> Result<Regex, MatcherError> {
    compile_regex(&n(p))
}

fn glob(p: &str) -> Regex {
    compile_glob(&n::<GlobPattern>(p)).unwrap()
}

#[test]
fn pol_015_regex_bounds_and_anchoring() {
    // contract: POL-015 (linear engine, whole-value anchoring, size limit; no backreference or
    // look-around)
    assert!(regex("(a+)+b").unwrap().is_match("aaab"));
    assert!(!regex("ab").unwrap().is_match("xaby"));
    assert!(!regex("(?m)ab").unwrap().is_match("ab\nx"));
    for bad in [r"(a)\1", "(?=x)", r"[\p{L}]{1000}{1000}"] {
        assert!(regex(bad).is_err(), "{bad}");
    }
    // `a)|(b` would read as "starts with a or ends with b" inside the anchoring group.
    assert!(regex("a)|(b").is_err());
    assert!(regex("a)|(?:b").is_err());
}

#[test]
fn glob_is_whole_value_with_escapes() {
    assert!(glob("triage-*").is_match("triage-a"));
    assert!(!glob("triage-*").is_match("x-triage-a"));
    assert!(glob("a?c").is_match("aéc"));
    assert!(glob("*").is_match("line\nbreak"));
    assert!(glob(r"a\*").is_match("a*") && !glob(r"a\*").is_match("ab"));
    assert!(glob("a.b").is_match("a.b") && !glob("a.b").is_match("axb"));
    assert_eq!(
        compile_glob(&n(r"a\")).unwrap_err(),
        MatcherError::TrailingEscape
    );
}

fn pred(text: &str, op: PredicateOp, each: Option<Quantifier>) -> PredicateIr {
    PredicateIr {
        index: 0,
        path: path(text),
        op,
        each,
        source: crate::eval::fixture_tests::src("f.yaml"),
    }
}

#[test]
fn malformed_predicates_are_refused() {
    let num = PredicateOp::Gt(Number::Int(1));
    let mixed = ScalarSet {
        kind: ValueKind::Str,
        items: vec![Scalar::Int(1)],
    };
    let bad = [
        pred("$.a[*]", PredicateOp::Equals(Scalar::Int(1)), None),
        pred(
            "$.a",
            PredicateOp::Equals(Scalar::Int(1)),
            Some(Quantifier::Any),
        ),
        pred("$.a[*]", num, Some(Quantifier::All)),
        pred("$.a[*]", PredicateOp::Present, Some(Quantifier::All)),
        pred("$.a", PredicateOp::In(mixed), None),
        pred(
            "$.a",
            PredicateOp::Between(
                Number::Int(1),
                Number::Dec(fort_core::policy_ir::Decimal4(1)),
            ),
            None,
        ),
    ];
    for p in &bad {
        assert!(check_predicate(p).is_err(), "{p:?}");
    }
    assert!(
        check_predicate(&pred(
            "$.a[*]",
            PredicateOp::Glob(n("x")),
            Some(Quantifier::All)
        ))
        .is_ok()
    );
}
