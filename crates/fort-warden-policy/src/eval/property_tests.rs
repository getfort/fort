//! Property tests of the reference evaluator (design/01 §7.4). Cases: `PROPTEST_CASES`, else
//! 1,000 (the PR profile). The card's nightly profile (10,000) needs a CI job that sets
//! `PROPTEST_CASES=10000`; none exists yet (follow-up).

use std::collections::HashMap;

use fort_core::policy_ir::{
    AgentKey, Decimal4, Number, Outcome, PolicyIr, PredicateOp, Quantifier, RuleId, RuleIr,
    RuleOrigin, Scalar, ScalarSet, ServerName, StepUpRequirement, ValueKind,
};
use proptest::prelude::*;
use serde_json::{Map, Value, json};

use crate::engine::{ToolCallContext, VerdictOutcome};
use crate::eval::evaluate;
use crate::eval::fixture_tests::{agent, ask, built, n, project, rule, server};

pub(crate) const TOOLS: &[&str] = &["t0", "t1", "t2"];

pub(crate) fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|c| c.parse().ok())
        .unwrap_or(1000)
}

fn strs() -> impl Strategy<Value = String> {
    prop::sample::select(vec!["a", "b", "ab", "triage-x", "kube-system"]).prop_map(String::from)
}

fn str_set() -> impl Strategy<Value = ScalarSet> {
    prop::collection::btree_set(strs(), 1..3).prop_map(|s| ScalarSet {
        kind: ValueKind::Str,
        items: s.into_iter().map(Scalar::Str).collect(),
    })
}

fn int() -> impl Strategy<Value = Number> {
    (-3_i64..4).prop_map(Number::Int)
}

fn dec() -> impl Strategy<Value = Number> {
    prop::sample::select(vec![-5000_i64, 0, 2500, 15_000, 20_000])
        .prop_map(|d| Number::Dec(Decimal4(d)))
}

fn numeric(
    path: &'static str,
    num: BoxedStrategy<Number>,
) -> BoxedStrategy<(&'static str, PredicateOp)> {
    let ops = (0_u8..5, num.clone(), num).prop_map(move |(op, a, b)| {
        let op = match op {
            0 => PredicateOp::Gt(a),
            1 => PredicateOp::Gte(a),
            2 => PredicateOp::Lt(a),
            3 => PredicateOp::Lte(a),
            _ => PredicateOp::Between(a.min(b), a.max(b)),
        };
        (path, op)
    });
    ops.boxed()
}

/// A predicate on one of the fixed paths, of the kind that path has (E0504).
fn predicate() -> impl Strategy<Value = (&'static str, PredicateOp)> {
    let text = |path: &'static str| {
        prop_oneof![
            strs().prop_map(|s| PredicateOp::Equals(Scalar::Str(s))),
            strs().prop_map(|s| PredicateOp::NotEquals(Scalar::Str(s))),
            str_set().prop_map(PredicateOp::In),
            str_set().prop_map(PredicateOp::NotIn),
            prop::sample::select(vec!["a*", "?b", "*", "triage-*"])
                .prop_map(|g| PredicateOp::Glob(n(g))),
            prop::sample::select(vec!["a*", "*-x"]).prop_map(|g| PredicateOp::NotGlob(n(g))),
            prop::sample::select(vec!["a.*", "(a|b)"]).prop_map(|r| PredicateOp::Regex(n(r))),
            prop::sample::select(vec!["(?i)KUBE.*", "b"]).prop_map(|r| PredicateOp::NotRegex(n(r))),
        ]
        .prop_map(move |op| (path, op))
    };
    let presence = (
        prop::sample::select(vec!["$.s", "$.i", "$.d", "$.b", "$.o.i"]),
        any::<bool>(),
    )
        .prop_map(|(p, present)| {
            (
                p,
                if present {
                    PredicateOp::Present
                } else {
                    PredicateOp::Absent
                },
            )
        });
    prop_oneof![
        text("$.s"),
        text("$.tags[*]"),
        numeric("$.i", int().boxed()),
        numeric("$.o.i", int().boxed()),
        numeric("$.d", dec().boxed()),
        any::<bool>().prop_map(|b| ("$.b", PredicateOp::Equals(Scalar::Bool(b)))),
        presence,
    ]
}

/// Rules with ids `p/agents/a#rNN` in order; reasons and ask options vary by rule.
pub(crate) fn rules() -> impl Strategy<Value = Vec<RuleIr>> {
    let one = (
        prop::sample::select(vec![Outcome::Allow, Outcome::Ask, Outcome::Deny]),
        prop::sample::subsequence(TOOLS.to_vec(), 1..=3),
        prop::collection::vec(predicate(), 0..3),
        any::<bool>(),
        (1_u64..60, any::<bool>(), any::<bool>()),
    );
    prop::collection::vec(one, 1..7).prop_map(|specs| {
        specs
            .into_iter()
            .enumerate()
            .map(|(i, (outcome, tools, when, flip, (mins, grant, oidc)))| {
                let reason = format!("reason_{i}");
                let mut opts = ask(mins, grant, Some(&format!("summary {i}")));
                if oidc {
                    opts.step_up = StepUpRequirement::Oidc;
                }
                let tools = tools
                    .into_iter()
                    .map(String::from)
                    .collect::<std::collections::BTreeSet<String>>();
                let mut r = rule(
                    &format!("p/agents/a#r{i:02}"),
                    outcome,
                    tools,
                    when,
                    (outcome != Outcome::Allow).then_some(reason.as_str()),
                    (outcome == Outcome::Ask).then_some(opts),
                );
                for p in &mut r.predicates {
                    if flip && p.each.is_some() {
                        p.each = Some(Quantifier::Any);
                    }
                }
                r
            })
            .collect()
    })
}

fn wrong_type() -> impl Strategy<Value = Value> {
    prop::sample::select(vec![
        Value::Null,
        json!("3"),
        json!(1.5),
        json!(true),
        json!([["x"]]),
        json!({"x": 1}),
        json!(1_152_921_504_606_846_976_u64),
    ])
}

/// Arguments over the fixed keys: usually the key's kind, sometimes any other value.
pub(crate) fn arguments() -> impl Strategy<Value = Value> {
    let or_wrong = |good: BoxedStrategy<Value>| prop_oneof![4 => good, 1 => wrong_type()];
    let fields = (
        prop::option::of(or_wrong(strs().prop_map(Value::from).boxed())),
        prop::option::of(or_wrong((-4_i64..5).prop_map(Value::from).boxed())),
        prop::option::of(or_wrong(
            prop::sample::select(vec![
                json!(-0.5),
                json!(0),
                json!(0.25),
                json!(1.5),
                json!(2),
            ])
            .boxed(),
        )),
        prop::option::of(or_wrong(any::<bool>().prop_map(Value::from).boxed())),
        prop::option::of(or_wrong(
            prop::collection::vec(strs().prop_map(Value::from), 0..3)
                .prop_map(Value::from)
                .boxed(),
        )),
        prop::option::of(or_wrong(
            (-4_i64..5).prop_map(|i| json!({ "i": i })).boxed(),
        )),
    );
    fields.prop_map(|(s, i, d, b, tags, o)| {
        let mut m = Map::new();
        for (k, v) in [
            ("s", s),
            ("i", i),
            ("d", d),
            ("b", b),
            ("tags", tags),
            ("o", o),
        ] {
            if let Some(v) = v {
                m.insert(k.into(), v);
            }
        }
        Value::Object(m)
    })
}

pub(crate) fn ir_with(rules: Vec<RuleIr>) -> PolicyIr {
    let a = agent("p", "a", '2', &[], vec![("s", rules)]);
    built(
        vec![project("p", vec![server("p", "s", '1', TOOLS)], vec![a])],
        1,
    )
}

pub(crate) fn decide(ir: &PolicyIr, tool: &str, args: &Value) -> VerdictOutcome {
    let agent = AgentKey {
        project: n("p"),
        agent: n("a"),
    };
    let server: ServerName = n("s");
    let ctx = ToolCallContext {
        agent: &agent,
        server: &server,
        tool,
        arguments: Some(args),
        caller_chain: &[],
    };
    evaluate(ir, &ctx)
}

fn rules_of(ir: &mut PolicyIr) -> &mut Vec<RuleIr> {
    &mut ir
        .projects
        .get_mut("p")
        .unwrap()
        .agents
        .get_mut("a")
        .unwrap()
        .tool_access
        .get_mut("s")
        .unwrap()
        .rules
}

fn is_allow(v: &VerdictOutcome) -> bool {
    matches!(v, VerdictOutcome::Allow { .. })
}

proptest! {
    // Allowed verdicts are skipped by T-POL-016-a, so give it room for those rejects.
    #![proptest_config(ProptestConfig {
        cases: cases(),
        max_global_rejects: cases() * 4,
        ..ProptestConfig::default()
    })]

    /// T-POL-008-a: any matching deny ⇒ Deny; else any ask ⇒ Ask; else any allow ⇒ Allow;
    /// else default deny. Whether a rule matches is decided alone, in an IR of that one rule.
    #[test]
    fn pol_008_precedence(rules in rules(), tool in prop::sample::select(TOOLS.to_vec()), args in arguments()) {
        // contract: POL-008
        let verdict = decide(&ir_with(rules.clone()), tool, &args);
        let mut matched: HashMap<Outcome, Vec<&RuleIr>> = HashMap::new();
        for r in &rules {
            let alone = decide(&ir_with(vec![r.clone()]), tool, &args);
            let hit = match &alone {
                VerdictOutcome::Allow { rules } | VerdictOutcome::Ask { rules, .. }
                | VerdictOutcome::Deny { rules, .. } => rules.contains(&r.id),
                VerdictOutcome::Error { .. } => panic!("error deciding one rule"),
            };
            if hit {
                matched.entry(r.outcome).or_default().push(r);
            }
        }
        let ids = |o| matched.get(&o).map(|rs| rs.iter().map(|r| r.id.clone()).collect::<Vec<RuleId>>());
        let reason = |o| matched[&o][0].reason.clone().unwrap();
        match (ids(Outcome::Deny), ids(Outcome::Ask), ids(Outcome::Allow)) {
            (Some(d), _, _) => prop_assert_eq!(verdict, VerdictOutcome::Deny { rules: d, reason: reason(Outcome::Deny) }),
            (None, Some(a), _) => {
                let VerdictOutcome::Ask { rules, reason: why, options } = verdict else {
                    return Err(TestCaseError::fail("expected ask"));
                };
                prop_assert_eq!(rules, a);
                prop_assert_eq!(why, reason(Outcome::Ask));
                let asks = &matched[&Outcome::Ask];
                let opts = asks.iter().map(|r| r.ask.clone().unwrap());
                prop_assert_eq!(options.expiry, opts.clone().map(|o| o.expiry).min().unwrap());
                prop_assert_eq!(options.allow_run_grant, opts.clone().all(|o| o.allow_run_grant));
                let oidc = opts.clone().any(|o| o.step_up == StepUpRequirement::Oidc);
                prop_assert_eq!(options.step_up == StepUpRequirement::Oidc, oidc);
                prop_assert_eq!(options.summary, asks[0].ask.clone().unwrap().summary);
            }
            (None, None, Some(l)) => prop_assert_eq!(verdict, VerdictOutcome::Allow { rules: l }),
            (None, None, None) => prop_assert_eq!(verdict, VerdictOutcome::Deny { rules: vec![], reason: n("no_matching_rule") }),
        }
    }

    /// T-POL-008-b: rule order, and splitting rules between the agent and rulesets, change
    /// nothing but the ids (relabelled here in order, so reasons and summaries stay the same).
    #[test]
    fn pol_008_order_and_origin_invariant(rules in rules(), tool in prop::sample::select(TOOLS.to_vec()), args in arguments(), seed in any::<u64>(), split in 0_usize..7) {
        // contract: POL-008
        let ir = ir_with(rules.clone());
        let verdict = decide(&ir, tool, &args);
        let mut shuffled = ir.clone();
        let list = rules_of(&mut shuffled);
        let len = list.len();
        for i in 0..len {
            list.swap(i, usize::try_from(seed.rotate_left(u32::try_from(i).unwrap()) % (len as u64)).unwrap());
        }
        prop_assert_eq!(decide(&shuffled, tool, &args), verdict.clone());

        let relabel = |id: &RuleId| -> RuleId {
            let i: usize = id.as_str().rsplit("#r").next().unwrap().parse().unwrap();
            if i < split { id.clone() } else { n(&format!("p/rulesets/set{}#r{i:02}", i / 3)) }
        };
        let moved: Vec<RuleIr> = rules
            .into_iter()
            .map(|mut r| {
                r.id = relabel(&r.id);
                if let Some(name) = r.id.as_str().strip_prefix("p/rulesets/").and_then(|s| s.split('#').next()) {
                    r.origin = RuleOrigin::Ruleset { name: n(name), applies_to_all: false };
                }
                r
            })
            .collect();
        let relabelled = match verdict {
            VerdictOutcome::Allow { rules } => VerdictOutcome::Allow { rules: rules.iter().map(relabel).collect() },
            VerdictOutcome::Ask { rules, reason, options } => VerdictOutcome::Ask { rules: rules.iter().map(relabel).collect(), reason, options },
            VerdictOutcome::Deny { rules, reason } => VerdictOutcome::Deny { rules: rules.iter().map(relabel).collect(), reason },
            e @ VerdictOutcome::Error { .. } => e,
        };
        prop_assert_eq!(decide(&ir_with(moved), tool, &args), relabelled);
    }

    /// T-POL-009-a (property form): the same IR and arguments decide the same, also after an
    /// IR → JSON → IR round trip.
    #[test]
    fn pol_009_pure(rules in rules(), tool in prop::sample::select(TOOLS.to_vec()), args in arguments()) {
        // contract: POL-009
        let ir = ir_with(rules);
        let first = decide(&ir, tool, &args);
        prop_assert_eq!(decide(&ir, tool, &args), first.clone());
        let back: PolicyIr = serde_json::from_str(&serde_json::to_string(&ir).unwrap()).unwrap();
        prop_assert_eq!(decide(&back, tool, &args), first);
    }

    /// T-POL-016-a: replacing an argument value with one its predicates' kind cannot hold
    /// exactly (string ↔ number, 2^60, 1e300, a nested array, …) never turns a non-allow
    /// verdict into allow. `1e300` stands in for the spec's `1e400`, which serde_json (without
    /// `arbitrary_precision`) refuses to parse, as inspect does before the gate. Only a value
    /// already present is replaced, and `o` only by shapes that make `$.o.i` malformed: putting
    /// `{"i": …}` where `o.i` did not exist creates a value `present` rightly sees (POL-016 is
    /// about kinds, and presence has none).
    #[test]
    fn pol_016_unrepresentable_never_allows(rules in rules(), tool in prop::sample::select(TOOLS.to_vec()), args in arguments(), key in 0_usize..7, pick in 0_usize..4) {
        // contract: POL-016
        let ir = ir_with(rules);
        let before = decide(&ir, tool, &args);
        prop_assume!(!is_allow(&before));
        let (name, bad): (&str, Vec<Value>) = match key {
            0 => ("s", vec![json!(1_152_921_504_606_846_976_u64), json!([["a"]]), json!(true), json!(3)]),
            1 => ("i", vec![json!("3"), json!(1e300), json!(1_152_921_504_606_846_976_u64), json!(0.5)]),
            2 => ("d", vec![json!("1.5"), json!(1e300), json!(0.00001), json!([[1]])]),
            3 => ("b", vec![json!("true"), json!(1), json!([[true]]), json!(0)]),
            4 => ("tags", vec![json!("triage-x"), json!(["a", 7]), json!([["a"]]), json!(1e300)]),
            5 => ("o/i", vec![json!("3"), json!(1e300), json!(1_152_921_504_606_846_976_u64), json!([[1]])]),
            _ => ("o", vec![json!("x"), json!([["i"]]), json!(true), json!(1e300)]),
        };
        let mut changed = args.clone();
        let Some(slot) = changed.pointer_mut(&format!("/{name}")) else { return Ok(()) };
        *slot = bad[pick].clone();
        let after = decide(&ir, tool, &changed);
        prop_assert!(!is_allow(&after), "{before:?} became {after:?} with {name} = {}", bad[pick]);
    }
}
