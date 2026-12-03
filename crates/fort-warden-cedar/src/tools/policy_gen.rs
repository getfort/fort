//! Cedar policies for tool decisions (design/01 §2.10 "Predicate compilation" and "Outcomes"):
//! one policy per (rule, agent), `permit` for allow and `forbid` + annotation for ask and deny.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use fort_core::policy_ir::{
    AgentKey, AskOptions, Decimal4, Number, Outcome, PolicyIr, PredicateIr, PredicateOp,
    ProjectName, Quantifier, ReasonSlug, RuleId, RuleIr, Scalar, ScalarSet, ValueKind,
};
use fort_warden_policy::PolicyError;
use fort_warden_policy::eval::resolve::has_wildcard;

use super::facts::{fact_id, is_fact};
use super::schema_gen::{NAMESPACE, action_id, agent_id};
use super::slots::ProjectSlots;

/// What a policy id maps back to (design/01 §2.10: through the IR table, not annotations).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuleMeta {
    /// The source rule id, without the `@agent` suffix.
    pub(crate) id: RuleId,
    /// Its outcome.
    pub(crate) outcome: Outcome,
    /// `Some` iff the outcome is not allow.
    pub(crate) reason: Option<ReasonSlug>,
    /// `Some` iff the outcome is ask.
    pub(crate) ask: Option<AskOptions>,
}

/// One generated policy.
#[derive(Clone, Debug)]
pub(crate) struct GeneratedPolicy {
    /// `<rule id>@<project>/<agent>`.
    pub(crate) id: String,
    /// The agent whose partition it belongs to.
    pub(crate) agent: AgentKey,
    /// The rule it compiles.
    pub(crate) rule: RuleMeta,
    /// The Cedar text.
    pub(crate) text: String,
}

/// Every policy of `ir`, in (project, agent, server, rule) order. A rule's tools are those its
/// server declares; a rule left with none can never match and generates nothing.
pub(crate) fn policies(
    ir: &PolicyIr,
    slots: &BTreeMap<ProjectName, ProjectSlots>,
) -> Result<Vec<GeneratedPolicy>, PolicyError> {
    let none = ProjectSlots::default();
    let mut out = Vec::new();
    for (name, project) in &ir.projects {
        let names = &slots.get(name).unwrap_or(&none).names;
        for agent in project.agents.values() {
            for (server, access) in &agent.tool_access {
                let Some(decl) = project.tool_servers.get(server) else {
                    continue;
                };
                for rule in &access.rules {
                    let actions: Vec<String> = rule
                        .tools
                        .iter()
                        .filter(|t| decl.tools.contains_key(*t))
                        .map(|t| action_id(name.as_str(), server.as_str(), t.as_str()))
                        .collect();
                    if actions.is_empty() {
                        continue;
                    }
                    let text = policy_text(&agent.key, rule, &actions, names)
                        .map_err(|m| PolicyError::Validation(format!("{}: {m}", rule.id)))?;
                    out.push(GeneratedPolicy {
                        id: format!("{}@{}", rule.id, agent.key),
                        agent: agent.key.clone(),
                        rule: RuleMeta {
                            id: rule.id.clone(),
                            outcome: rule.outcome,
                            reason: rule.reason.clone(),
                            ask: rule.ask.clone(),
                        },
                        text,
                    });
                }
            }
        }
    }
    Ok(out)
}

/// The `@fort_outcome` value of an outcome.
pub(crate) const fn outcome_name(o: Outcome) -> &'static str {
    match o {
        Outcome::Allow => "allow",
        Outcome::Ask => "ask",
        Outcome::Deny => "deny",
    }
}

fn policy_text(
    agent: &AgentKey,
    rule: &RuleIr,
    actions: &[String],
    names: &BTreeMap<String, String>,
) -> Result<String, String> {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "@id({})",
        string_literal(&format!("{}@{agent}", rule.id))
    );
    let _ = writeln!(out, "@fort_rule({})", string_literal(rule.id.as_str()));
    let _ = writeln!(out, "@fort_outcome(\"{}\")", outcome_name(rule.outcome));
    if let Some(reason) = &rule.reason {
        let _ = writeln!(out, "@fort_reason({})", string_literal(reason.as_str()));
    }
    let effect = if rule.outcome == Outcome::Allow {
        "permit"
    } else {
        "forbid"
    };
    let actions: Vec<String> = actions
        .iter()
        .map(|a| format!("{NAMESPACE}::Action::{}", string_literal(a)))
        .collect();
    let _ = write!(
        out,
        "{effect} (\n  principal == {NAMESPACE}::Agent::{},\n  action in [{}],\n  resource\n)",
        string_literal(&agent_id(agent)),
        actions.join(", ")
    );
    let deny_side = rule.outcome != Outcome::Allow;
    let mut conds = Vec::with_capacity(rule.predicates.len());
    for p in &rule.predicates {
        conds.push(predicate(rule, p, deny_side, names)?);
    }
    if !conds.is_empty() {
        let _ = write!(out, " when {{ {} }}", conds.join(" && "));
    }
    out.push(';');
    Ok(out)
}

/// One predicate as a Cedar condition, per the allow-side or deny/ask-side column.
fn predicate(
    rule: &RuleIr,
    p: &PredicateIr,
    deny_side: bool,
    names: &BTreeMap<String, String>,
) -> Result<String, String> {
    if is_fact(&p.op) {
        return Ok(format!(
            "context.facts.contains({})",
            string_literal(&fact_id(rule, p.index))
        ));
    }
    let slot = names
        .get(&p.path.text)
        .ok_or_else(|| format!("no slot for {}", p.path.text))?;
    let quoted = string_literal(slot);
    let present = format!("context.present.contains({quoted})");
    let invalid = format!("context.invalid.contains({quoted})");
    match (&p.op, deny_side) {
        (PredicateOp::Present, false) => return Ok(present),
        (PredicateOp::Present, true) => return Ok(format!("({present} || {invalid})")),
        (PredicateOp::Absent, false) => return Ok(format!("(!{present} && !{invalid})")),
        (PredicateOp::Absent, true) => return Ok(format!("!{present}")),
        _ => {}
    }
    let x = format!("context.args.{slot}");
    let body = if has_wildcard(&p.path) {
        set_op(&p.op, &x, p.each.ok_or("[*] path without each")?)?
    } else {
        scalar_op(&p.op, &x)?
    };
    let typed = format!("(context.args has {slot} && {body})");
    Ok(if deny_side {
        format!("({invalid} || {typed})")
    } else {
        typed
    })
}

/// A typed operator on a scalar slot `x`. Decimal equality is `>= && <=`, so it never depends
/// on extension-value equality.
fn scalar_op(op: &PredicateOp, x: &str) -> Result<String, String> {
    let dec_eq = |d: Decimal4| {
        let d = decimal_literal(d);
        format!("({x}.greaterThanOrEqual({d}) && {x}.lessThanOrEqual({d}))")
    };
    let eq = |s: &Scalar| match s {
        Scalar::Dec(d) => dec_eq(*d),
        other => format!("{x} == {}", literal(other)),
    };
    let one_of = |set: &ScalarSet| -> Result<String, String> {
        if set.items.is_empty() {
            return Err("empty in/not_in list".into());
        }
        Ok(if set.kind == ValueKind::Dec {
            let eqs: Vec<String> = set.items.iter().map(eq).collect();
            format!("({})", eqs.join(" || "))
        } else {
            format!("{}.contains({x})", set_literal(set)?)
        })
    };
    Ok(match op {
        PredicateOp::Equals(s) => eq(s),
        PredicateOp::NotEquals(s) => format!("!({})", eq(s)),
        PredicateOp::In(set) => one_of(set)?,
        PredicateOp::NotIn(set) => format!("!({})", one_of(set)?),
        PredicateOp::Gt(n) => compare(x, *n, ">", "greaterThan"),
        PredicateOp::Gte(n) => compare(x, *n, ">=", "greaterThanOrEqual"),
        PredicateOp::Lt(n) => compare(x, *n, "<", "lessThan"),
        PredicateOp::Lte(n) => compare(x, *n, "<=", "lessThanOrEqual"),
        PredicateOp::Between(lo, hi) => format!(
            "({} && {})",
            compare(x, *lo, ">=", "greaterThanOrEqual"),
            compare(x, *hi, "<=", "lessThanOrEqual")
        ),
        _ => return Err("operator has no scalar form".into()),
    })
}

fn compare(x: &str, n: Number, op: &str, method: &str) -> String {
    match n {
        Number::Int(i) => format!("{x} {op} {i}"),
        Number::Dec(d) => format!("{x}.{method}({})", decimal_literal(d)),
    }
}

/// A typed operator on a `[*]` slot `X` (design/01 §2.10 set table).
fn set_op(op: &PredicateOp, x: &str, each: Quantifier) -> Result<String, String> {
    let any = each == Quantifier::Any;
    Ok(match op {
        PredicateOp::Equals(v) if any => format!("{x}.contains({})", literal(v)),
        PredicateOp::Equals(v) => format!("[{}].containsAll({x})", literal(v)),
        PredicateOp::NotEquals(v) if any => format!("![{}].containsAll({x})", literal(v)),
        PredicateOp::NotEquals(v) => format!("!{x}.contains({})", literal(v)),
        PredicateOp::In(l) if any => format!("{x}.containsAny({})", set_literal(l)?),
        PredicateOp::In(l) => format!("{}.containsAll({x})", set_literal(l)?),
        PredicateOp::NotIn(l) if any => format!("!{}.containsAll({x})", set_literal(l)?),
        PredicateOp::NotIn(l) => format!("!{x}.containsAny({})", set_literal(l)?),
        _ => return Err("operator has no [*] form (E0507)".into()),
    })
}

fn set_literal(set: &ScalarSet) -> Result<String, String> {
    if set.items.is_empty() {
        return Err("empty in/not_in list".into());
    }
    let items: Vec<String> = set.items.iter().map(literal).collect();
    Ok(format!("[{}]", items.join(", ")))
}

/// A scalar as a Cedar literal.
pub(crate) fn literal(s: &Scalar) -> String {
    match s {
        Scalar::Str(v) => string_literal(v),
        Scalar::Int(i) => i.to_string(),
        Scalar::Dec(d) => decimal_literal(*d),
        Scalar::Bool(b) => b.to_string(),
    }
}

fn decimal_literal(d: Decimal4) -> String {
    format!("decimal(\"{}\")", decimal_text(d))
}

/// A `Decimal4` as Cedar decimal text, always with four fractional digits (`3` → `3.0000`):
/// Cedar's `decimal` and `new_decimal` reject a value without a fraction (M0: L-L1).
pub(crate) fn decimal_text(d: Decimal4) -> String {
    let v = i128::from(d.0);
    let sign = if v < 0 { "-" } else { "" };
    let abs = v.unsigned_abs();
    format!("{sign}{}.{:04}", abs / 10_000, abs % 10_000)
}

/// A Cedar string literal: Rust's `escape_default` (`\"`, `\\`, `\n`, `\u{…}`), which Cedar
/// reads back unchanged.
pub(crate) fn string_literal(s: &str) -> String {
    format!("\"{}\"", s.escape_default())
}

#[cfg(test)]
#[path = "policy_gen_tests.rs"]
mod tests;
