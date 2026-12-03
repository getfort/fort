//! Diff and widening classification: rules (design/01 §3.6, D150–D156). Rules are compared by
//! id within one agent's access to one server; tool sets are the expanded ones, so a glob rule
//! that silently gains a declared tool shows as D154.

use std::collections::BTreeMap;

use fort_core::policy_ir::{
    AgentKey, AskOptions, JsonPath, Outcome, PredicateIr, PredicateOp, Quantifier, RuleId, RuleIr,
    StepUpRequirement,
};

use serde_json::json;

use super::model::{ChangeClass, DiffChange, class, pairs};

/// D150–D156 for one (agent, server).
pub(super) fn diff(key: &AgentKey, from: &[RuleIr], to: &[RuleIr], out: &mut Vec<DiffChange>) {
    for (id, old, new) in pairs(&by_id(from), &by_id(to)) {
        let at = |code: u16, cls: ChangeClass, what: &str| {
            let change = DiffChange::new(code, cls, format!("rule {id}: {what}"))
                .agent(key)
                .rule(id);
            match new.or(old) {
                Some(rule) => change.at(&rule.source),
                None => change,
            }
        };
        match (old, new) {
            (None, Some(rule)) => {
                let widens = rule.outcome != Outcome::Deny;
                out.push(at(150, class(widens), "added").values::<(), _>(None, Some(*rule)));
            }
            (Some(rule), None) => {
                let widens = rule.outcome != Outcome::Allow;
                out.push(at(151, class(widens), "removed").values::<_, ()>(Some(*rule), None));
            }
            (Some(old), Some(new)) => kept(old, new, &at, out),
            (None, None) => {}
        }
    }
}

fn by_id(v: &[RuleIr]) -> BTreeMap<&RuleId, &RuleIr> {
    v.iter().map(|r| (&r.id, r)).collect()
}

/// Deny is the most restrictive outcome, allow the least.
const fn strictness(o: Outcome) -> u8 {
    match o {
        Outcome::Allow => 0,
        Outcome::Ask => 1,
        Outcome::Deny => 2,
    }
}

fn kept(
    a: &RuleIr,
    b: &RuleIr,
    at: &dyn Fn(u16, ChangeClass, &str) -> DiffChange,
    out: &mut Vec<DiffChange>,
) {
    let RuleIr {
        id: _,
        outcome,
        tools,
        predicates,
        ask,
        // Compared in `metadata_changed`.
        tool_patterns: _,
        reason: _,
        description: _,
        origin: _,
        source: _,
    } = b;
    if *outcome != a.outcome {
        // allow → ask with predicates is not provably narrowing: an ask rule matches a call
        // whose argument is malformed where an allow rule does not (POL-016), so a call that
        // fell through to the default deny can now ask.
        let unproven =
            a.outcome == Outcome::Allow && *outcome == Outcome::Ask && !predicates.is_empty();
        let widens = strictness(*outcome) < strictness(a.outcome) || unproven;
        let (old, new) = (
            json!({ "outcome": a.outcome }),
            json!({ "outcome": outcome }),
        );
        out.push(at(152, class(widens), "outcome changed").values(Some(&old), Some(&new)));
    }
    let (old, new) = (shape(&a.predicates), shape(predicates));
    if !same(&old, &new) {
        let widens = match outcome {
            Outcome::Allow => !contains_all(&new, &old),
            Outcome::Deny => !contains_all(&old, &new),
            Outcome::Ask => true,
        };
        let c = at(153, class(widens), "predicates changed");
        out.push(c.values(Some(&a.predicates), Some(predicates)));
    }
    if *tools != a.tools {
        let gained = !tools.is_subset(&a.tools);
        let lost = !a.tools.is_subset(tools);
        let widens = match outcome {
            Outcome::Allow => gained,
            Outcome::Ask => gained || lost,
            Outcome::Deny => lost,
        };
        out.push(at(154, class(widens), "tool set changed").values(Some(&a.tools), Some(tools)));
    }
    if let (Some(o), Some(n)) = (&a.ask, ask)
        && let Some(widens) = ask_widens(o, n)
    {
        out.push(at(155, class(widens), "ask options changed").values(Some(o), Some(n)));
    } else if *outcome == a.outcome && a.ask.is_some() != ask.is_some() {
        // Options appearing or vanishing on an unchanged outcome is not a valid IR: fail closed.
        out.push(at(190, class(true), "ask options added or removed"));
    }
    if metadata_changed(a, b) {
        out.push(at(
            156,
            ChangeClass::Other,
            "reason, summary, description or provenance changed",
        ));
    }
}

/// D155 (design/01 §3.6): `None` when the compared ask options are equal, else whether the
/// change widens: a longer expiry, a run grant allowed, OIDC no longer required, or fewer
/// approvers (two-person approvals, design/03 §3.15).
fn ask_widens(o: &AskOptions, n: &AskOptions) -> Option<bool> {
    if (o.expiry, o.allow_run_grant, o.step_up, o.required_approvals)
        == (n.expiry, n.allow_run_grant, n.step_up, n.required_approvals)
    {
        return None;
    }
    Some(
        n.expiry > o.expiry
            || (n.allow_run_grant && !o.allow_run_grant)
            || (o.step_up == StepUpRequirement::Oidc && n.step_up == StepUpRequirement::Any)
            || n.required_approvals < o.required_approvals,
    )
}

/// D156: reason, ask summary, description, origin, or the patterns as written when the
/// expanded tools are unchanged.
fn metadata_changed(a: &RuleIr, b: &RuleIr) -> bool {
    let summary = |r: &RuleIr| r.ask.as_ref().and_then(|o| o.summary.clone());
    b.reason != a.reason
        || b.description != a.description
        || summary(a) != summary(b)
        || (b.tool_patterns != a.tool_patterns && b.tools == a.tools)
        || b.origin != a.origin
}

type Shape<'a> = (&'a JsonPath, &'a PredicateOp, &'a Option<Quantifier>);

/// A predicate without its `index` and `source` (design/01 §3.6).
fn shape(p: &[PredicateIr]) -> Vec<Shape<'_>> {
    p.iter().map(|p| (&p.path, &p.op, &p.each)).collect()
}

fn same(a: &[Shape<'_>], b: &[Shape<'_>]) -> bool {
    a.len() == b.len() && contains_all(a, b)
}

/// Every item of `small` has its own equal item in `big` (multiset inclusion).
fn contains_all(big: &[Shape<'_>], small: &[Shape<'_>]) -> bool {
    let mut used = vec![false; big.len()];
    small.iter().all(|s| {
        let free = big
            .iter()
            .zip(used.iter_mut())
            .find(|(b, u)| !**u && *b == s);
        free.map(|(_, u)| *u = true).is_some()
    })
}
