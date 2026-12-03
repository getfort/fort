use cedar_policy::{
    Authorizer, Context, Decision, Entities, EntityUid, Policy, PolicySet, Request,
    RestrictedExpression,
};
use proptest::prelude::*;

use super::*;
use crate::engine::tests::fixture;

/// Evaluates `cond` with `context.v = v` and no schema.
fn holds(cond: &str, v: RestrictedExpression) -> bool {
    let text = format!("permit(principal, action, resource) when {{ {cond} }};");
    let mut set = PolicySet::new();
    set.add(Policy::parse(None, text).unwrap()).unwrap();
    let ctx = Context::from_pairs([("v".to_string(), v)]).unwrap();
    let uid = |s: &str| s.parse::<EntityUid>().unwrap();
    let req = Request::new(
        uid("U::\"p\""),
        uid("Action::\"a\""),
        uid("U::\"r\""),
        ctx,
        None,
    )
    .unwrap();
    let resp = Authorizer::new().is_authorized(&req, &set, &Entities::empty());
    assert_eq!(resp.diagnostics().errors().count(), 0, "{cond}");
    resp.decision() == Decision::Allow
}

proptest! {
    #[test]
    fn string_literals_round_trip_through_cedar(s in any::<String>()) {
        let cond = format!("context.v == {}", string_literal(&s));
        prop_assert!(holds(&cond, RestrictedExpression::new_string(s)));
    }
}

#[test]
fn decimals_always_carry_a_fraction() {
    // M0: L-L1 — Cedar rejects `new_decimal("3")`, so every decimal keeps four digits.
    let cases = [
        (30_000, "3.0000"),
        (-5000, "-0.5000"),
        (1, "0.0001"),
        (i64::MAX, "922337203685477.5807"),
        (i64::MIN, "-922337203685477.5808"),
    ];
    for (raw, want) in cases {
        assert_eq!(decimal_text(Decimal4(raw)), want);
    }
    let three = RestrictedExpression::new_decimal(decimal_text(Decimal4(30_000)));
    assert!(holds("context.v == decimal(\"3.0\")", three));
    let bare = Context::from_pairs([("v".to_string(), RestrictedExpression::new_decimal("3"))]);
    assert!(
        bare.is_err(),
        "L-L1: a decimal without a fraction is refused"
    );
}

#[test]
#[allow(clippy::too_many_lines, reason = "one table row per statement")]
fn typed_operators_follow_the_design_tables() {
    let x = "context.args.a_x";
    let int = |i| Scalar::Int(i);
    let set = |items: Vec<Scalar>, kind| ScalarSet { kind, items };
    let d = Decimal4(15_000);
    let cases = [
        (
            scalar_op(&PredicateOp::Equals(int(3)), x),
            "context.args.a_x == 3",
        ),
        (
            scalar_op(&PredicateOp::NotEquals(Scalar::Bool(true)), x),
            "!(context.args.a_x == true)",
        ),
        (
            scalar_op(&PredicateOp::Equals(Scalar::Dec(d)), x),
            "(context.args.a_x.greaterThanOrEqual(decimal(\"1.5000\")) && context.args.a_x.lessThanOrEqual(decimal(\"1.5000\")))",
        ),
        (
            scalar_op(
                &PredicateOp::In(set(vec![int(1), int(2)], ValueKind::Int)),
                x,
            ),
            "[1, 2].contains(context.args.a_x)",
        ),
        (
            scalar_op(&PredicateOp::Gt(Number::Dec(d)), x),
            "context.args.a_x.greaterThan(decimal(\"1.5000\"))",
        ),
        (
            scalar_op(&PredicateOp::Between(Number::Int(-1), Number::Int(9)), x),
            "(context.args.a_x >= -1 && context.args.a_x <= 9)",
        ),
        (
            set_op(&PredicateOp::Equals(int(1)), x, Quantifier::All),
            "[1].containsAll(context.args.a_x)",
        ),
        (
            set_op(&PredicateOp::NotEquals(int(1)), x, Quantifier::Any),
            "![1].containsAll(context.args.a_x)",
        ),
        (
            set_op(
                &PredicateOp::NotIn(set(vec![int(1)], ValueKind::Int)),
                x,
                Quantifier::All,
            ),
            "!context.args.a_x.containsAny([1])",
        ),
    ];
    for (got, want) in cases {
        assert_eq!(got.unwrap(), want);
    }
    let decimal_in = scalar_op(
        &PredicateOp::NotIn(set(
            vec![Scalar::Dec(d), Scalar::Dec(Decimal4(0))],
            ValueKind::Dec,
        )),
        x,
    )
    .unwrap();
    assert!(
        decimal_in.starts_with("!((") && decimal_in.contains(" || "),
        "{decimal_in}"
    );
    assert!(set_op(&PredicateOp::Gt(Number::Int(1)), x, Quantifier::Any).is_err());
}

#[test]
fn empty_lists_and_ruleless_tools_are_handled() {
    let empty = ScalarSet {
        kind: ValueKind::Str,
        items: vec![],
    };
    assert!(scalar_op(&PredicateOp::In(empty.clone()), "x").is_err());
    assert!(set_op(&PredicateOp::NotIn(empty), "x", Quantifier::Any).is_err());

    // A rule whose tools the server does not declare generates no policy.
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
    let before = access.rules.len();
    let mut ghost = access.rules[0].clone();
    ghost.id = "sre/agents/sre-agent#zz-ghost".parse().unwrap();
    ghost.tools = std::collections::BTreeSet::from(["drop_database".parse().unwrap()]);
    access.rules.push(ghost);
    let mut slots = BTreeMap::new();
    for (name, project) in &ir.projects {
        slots.insert(
            name.clone(),
            super::super::slots::project_slots(project).unwrap(),
        );
    }
    let generated = policies(&ir, &slots).unwrap();
    assert_eq!(generated.len(), before);
    assert!(generated.iter().all(|p| !p.id.contains("zz-ghost")));
}
