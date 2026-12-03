//! T-POL-017-b: the reference evaluator is the oracle. `to` is `from` with one random edit (an
//! outcome, the predicates or the tools of one rule, a removed rule or an added one); if `to`
//! decides a random call more permissively than `from`, `diff` reports a widening for the agent.
//! One edit at a time keeps an unrelated widening from hiding a missed one. Cases:
//! `PROPTEST_CASES`, else 1,000 (the PR profile).

use fort_core::policy_ir::RuleIr;
use proptest::prelude::*;

use crate::diff::{ChangeClass, diff};
use crate::engine::VerdictOutcome;
use crate::eval::fixture_tests::n;
use crate::eval::property_tests::{TOOLS, arguments, cases, decide, ir_with, rules};

/// `rules` with one edit taken from `extra`.
fn edit(mut rules: Vec<RuleIr>, extra: RuleIr, pick: usize, kind: u8) -> Vec<RuleIr> {
    let i = pick % rules.len();
    let r = &mut rules[i];
    match kind % 5 {
        0 => (r.outcome, r.reason, r.ask) = (extra.outcome, extra.reason, extra.ask),
        1 => r.predicates = extra.predicates,
        2 => (r.tools, r.tool_patterns) = (extra.tools, extra.tool_patterns),
        3 => drop(rules.remove(i)),
        _ => rules.push(RuleIr {
            id: n("p/agents/a#added"),
            ..extra
        }),
    }
    rules
}

/// Allow 0, ask 1, deny and error 2.
fn strictness(v: &VerdictOutcome) -> u8 {
    match v {
        VerdictOutcome::Allow { .. } => 0,
        VerdictOutcome::Ask { .. } => 1,
        _ => 2,
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), ..ProptestConfig::default() })]

    #[test]
    fn pol_017_reference_oracle(from in rules(), extra in rules(), pick in any::<usize>(), kind in any::<u8>(), tool in prop::sample::select(TOOLS.to_vec()), args in arguments()) {
        // contract: POL-017
        let to = edit(from.clone(), extra[0].clone(), pick, kind);
        let (from, to) = (ir_with(from), ir_with(to));
        let before = decide(&from, tool, &args);
        let after = decide(&to, tool, &args);
        if strictness(&after) < strictness(&before) {
            let report = diff(&from, &to);
            let widened = report.changes.iter().any(|c| {
                c.class == ChangeClass::Widening && c.agent.as_ref().is_some_and(|a| a.as_str() == "a")
            });
            prop_assert!(widened, "{before:?} -> {after:?} not reported: {:#?}", report.changes);
        }
    }
}
