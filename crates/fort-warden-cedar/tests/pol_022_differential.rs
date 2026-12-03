//! T-POL-022-a: the Cedar engine and the reference evaluator return the same `VerdictOutcome`
//! for random rule sets and random calls (design/01 §7.4). A case is one (IR, context) pair, as
//! §7.4 counts them: `PROPTEST_CASES` pairs, else 5,000 (the PR profile), decided as
//! [`CALLS_PER_IR`] calls on each generated IR. The nightly 100,000-pair profile is SPA-319.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod common;

use std::collections::BTreeSet;
use std::sync::OnceLock;
use std::time::Duration;

use common::{agent_key, decide, fixture, n};
use fort_core::policy_ir::{
    AskOptions, Decimal4, JsonPath, Number, Outcome, PathSegment, PolicyIr, PredicateIr,
    PredicateOp, Quantifier, RuleIr, RuleOrigin, Scalar, ScalarSet, SourceRef, StepUpRequirement,
    ValueKind,
};
use fort_warden_cedar::CedarEngine;
use fort_warden_policy::{PolicyEngine, ReferenceEngine};
use proptest::prelude::*;
use proptest::test_runner::Config;
use serde_json::{Map, Value, json};

const TOOLS: &[&str] = &["get_logs", "scale_deployment", "restart_deployment"];
/// Calls also go to a declared tool no rule names and to an undeclared one.
const CALLED: &[&str] = &[
    "get_logs",
    "scale_deployment",
    "restart_deployment",
    "describe_deployment",
    "drop_database",
];

/// Calls decided on each generated IR (a Cedar load costs far more than a decision).
const CALLS_PER_IR: u32 = 8;

/// Generated IRs: `PROPTEST_CASES` (IR, context) pairs, else 5,000, over [`CALLS_PER_IR`].
fn ir_cases() -> u32 {
    let pairs: u32 = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|c| c.parse().ok())
        .unwrap_or(5000);
    pairs.div_ceil(CALLS_PER_IR).max(1)
}

fn path(text: &str, segments: Vec<PathSegment>) -> JsonPath {
    JsonPath {
        text: text.into(),
        segments,
    }
}

fn key(k: &str) -> PathSegment {
    PathSegment::Key(k.into())
}

/// The fixed paths, each with one kind (E0504). `$['a-b']` and `$.a_b` sanitise to the same
/// slot name, so the collision suffix is exercised; `$.a[0]` has an index, `$.items[*].name` a
/// key after `[*]`, and `$.bs[*]` is a `Set<Bool>`.
fn p(name: &str) -> JsonPath {
    match name {
        "s" => path("$.s", vec![key("s")]),
        "i" => path("$.i", vec![key("i")]),
        "d" => path("$.d", vec![key("d")]),
        "b" => path("$.b", vec![key("b")]),
        "o" => path("$.o", vec![key("o")]),
        "oi" => path("$.o.i", vec![key("o"), key("i")]),
        "ab-str" => path("$['a-b']", vec![key("a-b")]),
        "ab-int" => path("$.a_b", vec![key("a_b")]),
        "tags" => path("$.tags[*]", vec![key("tags"), PathSegment::Wildcard]),
        "ns" => path("$.ns[*]", vec![key("ns"), PathSegment::Wildcard]),
        "ds" => path("$.ds[*]", vec![key("ds"), PathSegment::Wildcard]),
        "a0" => path("$.a[0]", vec![key("a"), PathSegment::Index(0)]),
        "items-name" => path(
            "$.items[*].name",
            vec![key("items"), PathSegment::Wildcard, key("name")],
        ),
        "bs" => path("$.bs[*]", vec![key("bs"), PathSegment::Wildcard]),
        other => panic!("unknown path {other}"),
    }
}

fn strs() -> impl Strategy<Value = String> {
    prop::sample::select(vec![
        "a",
        "b",
        "ab",
        "triage-x",
        "kube-system",
        "q\"\\\n\u{e9}",
    ])
    .prop_map(String::from)
}

fn dec() -> impl Strategy<Value = Decimal4> {
    prop::sample::select(vec![-5000_i64, 0, 2500, 15_000, 25_000, 30_000]).prop_map(Decimal4)
}

fn int() -> impl Strategy<Value = i64> {
    -3_i64..4
}

fn set_of(kind: ValueKind) -> BoxedStrategy<ScalarSet> {
    let items: BoxedStrategy<Vec<Scalar>> = match kind {
        ValueKind::Str => prop::collection::vec(strs().prop_map(Scalar::Str), 1..4).boxed(),
        ValueKind::Int => prop::collection::vec(int().prop_map(Scalar::Int), 1..4).boxed(),
        ValueKind::Dec => prop::collection::vec(dec().prop_map(Scalar::Dec), 1..4).boxed(),
        ValueKind::Bool => {
            prop::collection::vec(any::<bool>().prop_map(Scalar::Bool), 1..3).boxed()
        }
    };
    items
        .prop_map(move |v| ScalarSet {
            kind,
            items: v.into_iter().collect::<BTreeSet<_>>().into_iter().collect(),
        })
        .boxed()
}

fn scalar(kind: ValueKind) -> BoxedStrategy<Scalar> {
    match kind {
        ValueKind::Str => strs().prop_map(Scalar::Str).boxed(),
        ValueKind::Int => int().prop_map(Scalar::Int).boxed(),
        ValueKind::Dec => dec().prop_map(Scalar::Dec).boxed(),
        ValueKind::Bool => any::<bool>().prop_map(Scalar::Bool).boxed(),
    }
}

/// `equals`, `not_equals`, `in`, `not_in` of one kind.
fn equality(kind: ValueKind) -> BoxedStrategy<PredicateOp> {
    prop_oneof![
        scalar(kind).prop_map(PredicateOp::Equals),
        scalar(kind).prop_map(PredicateOp::NotEquals),
        set_of(kind).prop_map(PredicateOp::In),
        set_of(kind).prop_map(PredicateOp::NotIn),
    ]
    .boxed()
}

fn numeric(dec_kind: bool) -> BoxedStrategy<PredicateOp> {
    let num: BoxedStrategy<Number> = if dec_kind {
        dec().prop_map(Number::Dec).boxed()
    } else {
        int().prop_map(Number::Int).boxed()
    };
    (0_u8..5, num.clone(), num)
        .prop_map(|(op, a, b)| match op {
            0 => PredicateOp::Gt(a),
            1 => PredicateOp::Gte(a),
            2 => PredicateOp::Lt(a),
            3 => PredicateOp::Lte(a),
            _ => PredicateOp::Between(a.min(b), a.max(b)),
        })
        .boxed()
}

fn pattern() -> BoxedStrategy<PredicateOp> {
    prop_oneof![
        prop::sample::select(vec!["a*", "?b", "*", "triage-*"])
            .prop_map(|g| PredicateOp::Glob(n(g))),
        prop::sample::select(vec!["a*", "*-x"]).prop_map(|g| PredicateOp::NotGlob(n(g))),
        prop::sample::select(vec!["a.*", "(a|b)"]).prop_map(|r| PredicateOp::Regex(n(r))),
        prop::sample::select(vec!["(?i)KUBE.*", "b"]).prop_map(|r| PredicateOp::NotRegex(n(r))),
    ]
    .boxed()
}

fn presence() -> BoxedStrategy<PredicateOp> {
    any::<bool>()
        .prop_map(|b| {
            if b {
                PredicateOp::Present
            } else {
                PredicateOp::Absent
            }
        })
        .boxed()
}

/// (path name, operator); `each` is added by the rule builder.
fn predicate() -> impl Strategy<Value = (&'static str, PredicateOp)> {
    let at =
        |name: &'static str, ops: BoxedStrategy<PredicateOp>| ops.prop_map(move |op| (name, op));
    prop_oneof![
        at(
            "s",
            prop_oneof![equality(ValueKind::Str), pattern(), presence()].boxed()
        ),
        at(
            "i",
            prop_oneof![equality(ValueKind::Int), numeric(false), presence()].boxed()
        ),
        at(
            "d",
            prop_oneof![equality(ValueKind::Dec), numeric(true), presence()].boxed()
        ),
        at(
            "b",
            prop_oneof![equality(ValueKind::Bool), presence()].boxed()
        ),
        at("oi", prop_oneof![numeric(false), presence()].boxed()),
        at("o", presence()),
        at(
            "ab-str",
            prop_oneof![equality(ValueKind::Str), presence()].boxed()
        ),
        at("ab-int", prop_oneof![numeric(false), presence()].boxed()),
        at(
            "tags",
            prop_oneof![equality(ValueKind::Str), pattern()].boxed()
        ),
        at("ns", equality(ValueKind::Int)),
        at("ds", equality(ValueKind::Dec)),
        at(
            "a0",
            prop_oneof![equality(ValueKind::Int), numeric(false), presence()].boxed()
        ),
        at(
            "items-name",
            prop_oneof![equality(ValueKind::Str), pattern()].boxed()
        ),
        at("bs", equality(ValueKind::Bool)),
    ]
}

fn src() -> SourceRef {
    SourceRef {
        file: n("projects/sre/agents/sre-agent.yaml"),
        line: 1,
        column: 1,
    }
}

type RuleSpec = (
    Outcome,
    Vec<&'static str>,
    Vec<((&'static str, PredicateOp), bool)>,
    Target,
    (u64, bool, bool, bool, u8),
);

/// Where a generated rule goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Target {
    /// The first agent's own rule on `ops`.
    AgentOps,
    /// A ruleset on `ops`, shared by both agents.
    SharedOps,
    /// A ruleset on `obs`, the first agent's second server.
    Obs,
}

fn rule_spec() -> impl Strategy<Value = RuleSpec> {
    (
        prop::sample::select(vec![Outcome::Allow, Outcome::Ask, Outcome::Deny]),
        prop::sample::subsequence(TOOLS.to_vec(), 1..=3),
        prop::collection::vec((predicate(), any::<bool>()), 0..4),
        prop::sample::select(vec![Target::AgentOps, Target::SharedOps, Target::Obs]),
        (
            1_u64..60,
            any::<bool>(),
            any::<bool>(),
            any::<bool>(),
            1_u8..=5,
        ),
    )
}

fn build_rule(i: usize, spec: RuleSpec) -> RuleIr {
    let (outcome, tools, preds, target, (mins, grant, summary, oidc, quorum)) = spec;
    let id = match target {
        Target::AgentOps => format!("sre/agents/sre-agent#r{i:02}"),
        Target::SharedOps => format!("sre/rulesets/gen#r{i:02}"),
        Target::Obs => format!("sre/rulesets/obs#r{i:02}"),
    };
    let predicates = preds
        .into_iter()
        .enumerate()
        .map(|(index, ((name, op), all))| {
            let path = p(name);
            let wildcard = path.segments.contains(&PathSegment::Wildcard);
            PredicateIr {
                index: u16::try_from(index).unwrap(),
                path,
                op,
                each: wildcard.then_some(if all {
                    Quantifier::All
                } else {
                    Quantifier::Any
                }),
                source: src(),
            }
        })
        .collect();
    RuleIr {
        id: n(&id),
        outcome,
        tools: tools.iter().map(|t| n(t)).collect(),
        tool_patterns: tools.iter().map(|t| n(t)).collect(),
        predicates,
        reason: (outcome != Outcome::Allow).then(|| n(&format!("reason_{i}"))),
        ask: (outcome == Outcome::Ask).then(|| AskOptions {
            expiry: Duration::from_secs(mins * 60),
            allow_run_grant: grant,
            summary: summary.then(|| format!("summary {i}")),
            step_up: if oidc {
                StepUpRequirement::Oidc
            } else {
                StepUpRequirement::Any
            },
            // Random quorums too (M23a), so the two merges must agree on the largest.
            required_approvals: quorum,
        }),
        description: String::new(),
        origin: match target {
            Target::AgentOps => RuleOrigin::Agent,
            Target::SharedOps => RuleOrigin::Ruleset {
                name: n("gen"),
                applies_to_all: true,
            },
            Target::Obs => RuleOrigin::Ruleset {
                name: n("obs"),
                applies_to_all: false,
            },
        },
        source: src(),
    }
}

/// Example A cut down to the tools the calls name, so each case loads quickly, plus a second
/// server `obs` (same tools) for the first agent and a second agent `sre-agent-2` on `ops`.
fn base() -> PolicyIr {
    let mut ir = fixture("example-a");
    let project = ir.projects.get_mut("sre").unwrap();
    let ops = project.tool_servers.get_mut("ops").unwrap();
    ops.tools.retain(|t, _| CALLED.contains(&t.as_str()));
    let mut obs = ops.clone();
    obs.name = n("obs");
    project.tool_servers.insert(n("obs"), obs);
    let first = project.agents.get_mut("sre-agent").unwrap();
    let mut obs_access = first.tool_access["ops"].clone();
    obs_access.server = n("obs");
    first.tool_access.insert(n("obs"), obs_access);
    let mut second = first.clone();
    second.key.agent = n("sre-agent-2");
    second.runtime.agent = second.key.clone();
    second.tool_access.remove("obs");
    project.agents.insert(n("sre-agent-2"), second);
    ir
}

/// The base IR with generated rules: the first agent's `ops` rules are its own plus the shared
/// ruleset, the second agent's `ops` rules are the shared ruleset, `obs` has the rest; each list
/// is sorted by id as the IR requires.
fn ir_with(specs: Vec<RuleSpec>) -> PolicyIr {
    static BASE: OnceLock<PolicyIr> = OnceLock::new();
    let mut ir = BASE.get_or_init(base).clone();
    let rules: Vec<(Target, RuleIr)> = specs
        .into_iter()
        .enumerate()
        .map(|(i, s)| (s.3, build_rule(i, s)))
        .collect();
    let pick = |want: &[Target]| {
        let mut out: Vec<RuleIr> = rules
            .iter()
            .filter(|(t, _)| want.contains(t))
            .map(|(_, r)| r.clone())
            .collect();
        out.sort_by(|a, b| a.id.cmp(&b.id));
        out
    };
    let agents = &mut ir.projects.get_mut("sre").unwrap().agents;
    let first = agents.get_mut("sre-agent").unwrap();
    first.tool_access.get_mut("ops").unwrap().rules = pick(&[Target::AgentOps, Target::SharedOps]);
    first.tool_access.get_mut("obs").unwrap().rules = pick(&[Target::Obs]);
    let second = agents.get_mut("sre-agent-2").unwrap();
    second.tool_access.get_mut("ops").unwrap().rules = pick(&[Target::SharedOps]);
    ir
}

/// A JSON value of any type, including ones no kind can represent exactly.
fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        strs().prop_map(Value::String),
        (-3_i64..4).prop_map(|i| json!(i)),
        prop::sample::select(vec![2.5_f64, 3.0, 0.25, 1.5, -0.5, 1e21, 1.23456, 0.0])
            .prop_map(|f| json!(f)),
        prop::sample::select(vec![1_u64 << 53, 1 << 60]).prop_map(|u| json!(u)),
        any::<bool>().prop_map(Value::Bool),
    ];
    leaf.prop_recursive(2, 8, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            inner.prop_map(|v| json!({ "i": v })),
        ]
    })
}

/// An array whose elements are mostly `element`, sometimes any value.
fn array_of(element: BoxedStrategy<Value>) -> BoxedStrategy<Value> {
    prop_oneof![
        4 => prop::collection::vec(prop_oneof![4 => element, 1 => value()], 0..4)
            .prop_map(Value::Array),
        1 => value(),
    ]
    .boxed()
}

fn arguments() -> impl Strategy<Value = Option<Value>> {
    let generic = [
        "s", "i", "d", "b", "o", "a-b", "a_b", "tags", "ns", "ds", "a",
    ];
    let named = value().prop_map(|v| json!({ "name": v })).boxed();
    let bools = any::<bool>().prop_map(Value::Bool).boxed();
    let object = (
        prop::collection::vec(prop::option::of(value()), generic.len()),
        prop::option::of(array_of(named)),
        prop::option::of(array_of(bools)),
    )
        .prop_map(move |(vals, items, bs)| {
            let mut m = Map::new();
            for (k, v) in generic.iter().zip(vals) {
                if let Some(v) = v {
                    m.insert((*k).to_string(), v);
                }
            }
            for (k, v) in [("items", items), ("bs", bs)] {
                if let Some(v) = v {
                    m.insert(k.to_string(), v);
                }
            }
            Value::Object(m)
        });
    prop_oneof![
        8 => object.prop_map(Some),
        1 => Just(None),
        1 => Just(Some(json!("not-an-object"))),
    ]
}

proptest! {
    #![proptest_config(Config { cases: ir_cases(), failure_persistence: None, ..Config::default() })]

    #[test]
    fn pol_022_cedar_matches_reference(
        specs in prop::collection::vec(rule_spec(), 1..9),
        calls in prop::collection::vec(
            (
                prop::sample::select(vec!["sre/sre-agent", "sre/sre-agent-2"]),
                prop::sample::select(vec!["ops", "obs"]),
                prop::sample::select(CALLED.to_vec()),
                arguments(),
            ),
            CALLS_PER_IR as usize,
        ),
    ) {
        // contract: POL-022 (T-POL-022-a: differential, Cedar vs the reference evaluator)
        let ir = ir_with(specs);
        let reference = ReferenceEngine.load(&ir).unwrap();
        let cedar = CedarEngine.load(&ir).unwrap();
        for (agent, server, tool, args) in &calls {
            let agent = agent_key(agent);
            let want = decide(&ReferenceEngine, &reference, &agent, server, tool, args.as_ref());
            let got = decide(&CedarEngine, &cedar, &agent, server, tool, args.as_ref());
            prop_assert_eq!(got.outcome, want.outcome, "{} {}/{} args {:?}", agent, server, tool, args);
        }
    }
}
