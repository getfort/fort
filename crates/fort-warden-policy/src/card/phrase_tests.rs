//! The §3.1 phrase table, display paths and values, durations, the 200-character cut and the
//! text's wrapping.

use std::time::Duration;

use fort_core::policy_ir::{
    Decimal4, Number, PredicateOp, Quantifier, Scalar, ScalarSet, StepUpRequirement, ValueKind,
};

use super::card_tests::{key, sre_ir};
use super::phrase::{
    ask_summary, ask_terms, condition, display_decimal, display_path, display_scalar, duration,
};
use super::{AskCard, agent_card, render_text};
use crate::eval::fixture_tests::{n, path};
use crate::schema::jsonpath::parse;

fn strs(items: &[&str]) -> ScalarSet {
    ScalarSet {
        kind: ValueKind::Str,
        items: items.iter().map(|s| Scalar::Str((*s).into())).collect(),
    }
}

#[test]
fn phrase_table_rows() {
    let s = |v: &str| Scalar::Str(v.into());
    let (i, d) = (Number::Int(5), Number::Dec(Decimal4(25_000)));
    let rows = [
        (PredicateOp::Equals(s("prod")), "p is prod"),
        (PredicateOp::NotEquals(Scalar::Bool(true)), "p is not true"),
        (PredicateOp::In(strs(&["a", "b"])), "p is one of: a, b"),
        (PredicateOp::NotIn(strs(&["a"])), "p is none of: a"),
        (
            PredicateOp::Glob(n("triage-*")),
            "p matches the pattern \"triage-*\"",
        ),
        (
            PredicateOp::NotGlob(n("a*")),
            "p does not match the pattern \"a*\"",
        ),
        (
            PredicateOp::Regex(n("(a|b)")),
            "p matches the regular expression \"(a|b)\"",
        ),
        (
            PredicateOp::NotRegex(n("b")),
            "p does not match the regular expression b",
        ),
        (PredicateOp::Gt(i), "p is greater than 5"),
        (PredicateOp::Gte(d), "p is at least 2.5"),
        (PredicateOp::Lt(i), "p is less than 5"),
        (PredicateOp::Lte(d), "p is at most 2.5"),
        (
            PredicateOp::Between(i, d),
            "p is between 5 and 2.5 (inclusive)",
        ),
        (PredicateOp::Present, "p is given"),
        (PredicateOp::Absent, "p is not given"),
    ];
    for (op, want) in rows {
        assert_eq!(condition("p", &op, false), want);
    }
}

#[test]
fn display_paths() {
    let shown = |text: &str, each| display_path(&parse(text).unwrap(), each);
    assert_eq!(shown("$.a", None), "a");
    assert_eq!(shown("$.spec.replicas", None), "spec.replicas");
    assert_eq!(shown("$[\"a b\"]", None), "\"a b\"");
    assert_eq!(shown("$.a[\"b c\"]", None), "a.\"b c\"");
    assert_eq!(shown("$.items[0]", None), "items[0]");
    assert_eq!(
        shown("$.tags[*]", Some(Quantifier::All)),
        "every item of tags"
    );
    assert_eq!(
        shown("$.tags[*]", Some(Quantifier::Any)),
        "some item of tags"
    );
    assert_eq!(
        shown("$.tags[*].name", Some(Quantifier::Any)),
        "some item of tags, its name"
    );
    assert_eq!(display_path(&path("$.o.i"), None), "o.i");
}

#[test]
fn display_values() {
    let s = |v: &str| display_scalar(&Scalar::Str(v.into()), false);
    assert_eq!(s("kube-system"), "kube-system");
    assert_eq!(s("a@b.c/d:e_f"), "a@b.c/d:e_f");
    assert_eq!(s("a+b"), "\"a+b\"");
    assert_eq!(s("two words"), "\"two words\"");
    assert_eq!(s(""), "\"\"");
    assert_eq!(s(&"x".repeat(65)), format!("\"{}\"", "x".repeat(65)));
    assert_eq!(s("quote\"d"), "\"quote\\\"d\"");
    assert_eq!(display_scalar(&Scalar::Int(-3), false), "-3");
    assert_eq!(display_scalar(&Scalar::Bool(false), false), "false");
    for (scaled, want) in [
        (50_000, "5.0"),
        (25_000, "2.5"),
        (125, "0.0125"),
        (0, "0.0"),
        (-5_000, "-0.5"),
    ] {
        assert_eq!(display_decimal(Decimal4(scaled)), want);
    }
    assert_eq!(display_scalar(&Scalar::Int(5), false), "5");
}

#[test]
fn values_cut_in_text_only() {
    let long = "y".repeat(250);
    let op = PredicateOp::Equals(Scalar::Str(long.clone()));
    let full = condition("p", &op, false);
    assert!(full.contains(&long));
    let cut = condition("p", &op, true);
    assert_eq!(cut, format!("p is \"{}…", "y".repeat(199)));
    assert!(ask_summary(&long, true).ends_with('…'));
    assert!(!ask_summary(&long, false).contains('…'));
}

#[test]
fn durations_and_ask_terms() {
    for (secs, want) in [
        (900, "15m"),
        (5400, "1h30m"),
        (45, "45s"),
        (3600, "1h"),
        (3661, "1h1m1s"),
    ] {
        assert_eq!(duration(Duration::from_secs(secs)), want);
    }
    let mut a = AskCard {
        expiry: Duration::from_mins(5),
        run_grant_allowed: false,
        step_up: StepUpRequirement::Oidc,
        summary: None,
        required_approvals: 1,
    };
    assert_eq!(
        ask_terms(&a).join(" "),
        "approval expires after 5m; one approval allows one call; approval needs a browser sign-in"
    );
    a.run_grant_allowed = true;
    a.step_up = StepUpRequirement::Any;
    assert!(ask_terms(&a).join(" ").ends_with(
        "the approver may allow it for the rest of this run; approval by Slack button or browser sign-in"
    ));
}

#[test]
fn text_wraps_within_width() {
    let mut ir = sre_ir();
    let agent = ir
        .projects
        .get_mut("sre")
        .unwrap()
        .agents
        .get_mut("sre-agent")
        .unwrap();
    let rule = &mut agent.tool_access.get_mut("ops").unwrap().rules[0];
    let PredicateOp::In(set) = &mut rule.predicates[0].op else {
        panic!("not an in");
    };
    set.items = (0..80).map(|i| Scalar::Str(format!("ns{i:02}"))).collect();
    let mut card = agent_card(&ir, &key("sre", "sre-agent")).unwrap();
    card.description = "word ".repeat(80).trim_end().to_owned();
    for (asked, width) in [(10, 80), (80, 80), (120, 120), (200, 200), (u16::MAX, 200)] {
        let text = render_text(&card, asked);
        // Free policy text (the description, the server heading) is never wrapped.
        let card_text = text
            .lines()
            .filter(|l| !l.contains("word") && !l.contains(" — "));
        for l in card_text {
            assert!(l.chars().count() <= width, "{width}: `{l}`");
        }
        // Card text is wrapped, not cut.
        assert!(
            (0..80).all(|i| text.contains(&format!("ns{i:02}"))),
            "{width}"
        );
        assert_eq!(text.lines().filter(|l| l.contains("word")).count(), 1);
    }
    let narrow = render_text(&card, 80);
    assert!(narrow.contains("\n                    (reason change_requires_approval;\n"));
}
