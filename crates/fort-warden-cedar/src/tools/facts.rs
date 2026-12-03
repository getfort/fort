//! Facts (design/01 §2.10): glob and regex predicates are evaluated in Rust and passed to Cedar
//! as ids in `context.facts`, with the side rule (POL-016) applied when the fact is computed.

use std::collections::BTreeMap;

use fort_core::policy_ir::{JsonPath, Outcome, PredicateOp, Quantifier, RuleIr};
use fort_warden_policy::eval::resolve::{Resolved, has_wildcard, resolve};
use fort_warden_policy::eval::{MatcherError, compile_glob, compile_regex};
use fort_warden_policy::{EngineFailure, PolicyError};
use regex::Regex;
use serde_json::Value;

/// One glob or regex predicate of one rule.
#[derive(Clone, Debug)]
pub(crate) struct Fact {
    /// `<rule id>.p<index>`.
    pub(crate) id: String,
    path: JsonPath,
    /// `false` for `not_glob` / `not_regex`.
    positive: bool,
    each: Option<Quantifier>,
    /// The rule is a deny or ask rule.
    deny_side: bool,
    matcher: Regex,
}

/// Compiled matchers by operand, shared across a load.
pub(crate) type Matchers = BTreeMap<String, Regex>;

/// True for the operators evaluated as facts.
pub(crate) fn is_fact(op: &PredicateOp) -> bool {
    matches!(
        op,
        PredicateOp::Glob(_)
            | PredicateOp::NotGlob(_)
            | PredicateOp::Regex(_)
            | PredicateOp::NotRegex(_)
    )
}

/// The fact id of predicate `index` of `rule`.
pub(crate) fn fact_id(rule: &RuleIr, index: u16) -> String {
    format!("{}.p{index}", rule.id)
}

/// The facts of `rule`, in predicate order.
pub(crate) fn facts_for(rule: &RuleIr, matchers: &mut Matchers) -> Result<Vec<Fact>, PolicyError> {
    let mut out = Vec::new();
    for p in &rule.predicates {
        let (key, positive) = match &p.op {
            PredicateOp::Glob(g) => (format!("g:{}", g.as_str()), true),
            PredicateOp::NotGlob(g) => (format!("g:{}", g.as_str()), false),
            PredicateOp::Regex(r) => (format!("r:{}", r.as_str()), true),
            PredicateOp::NotRegex(r) => (format!("r:{}", r.as_str()), false),
            _ => continue,
        };
        let matcher = if let Some(m) = matchers.get(&key) {
            m.clone()
        } else {
            let m = compile(&p.op)
                .map_err(|e| PolicyError::Validation(format!("{}.p{}: {e}", rule.id, p.index)))?;
            matchers.insert(key, m.clone());
            m
        };
        out.push(Fact {
            id: fact_id(rule, p.index),
            path: p.path.clone(),
            positive,
            each: p.each,
            deny_side: rule.outcome != Outcome::Allow,
            matcher,
        });
    }
    Ok(out)
}

fn compile(op: &PredicateOp) -> Result<Regex, MatcherError> {
    match op {
        PredicateOp::Glob(g) | PredicateOp::NotGlob(g) => compile_glob(g),
        PredicateOp::Regex(r) | PredicateOp::NotRegex(r) => compile_regex(r),
        _ => Err(MatcherError::Regex("not a glob or regex operator".into())),
    }
}

impl Fact {
    /// Whether the fact holds for `args` (the reference evaluator's `holds` for these
    /// operators): `Missing` is false; `Malformed` or a non-string value is `deny_side`,
    /// decided before the `not_` negation; a `[*]` path is quantified by `each`.
    pub(crate) fn holds(&self, args: &Value) -> Result<bool, EngineFailure> {
        let values = match resolve(&self.path, args) {
            Resolved::Missing => return Ok(false),
            Resolved::Malformed => return Ok(self.deny_side),
            Resolved::Present(values) => values,
        };
        let mut texts = Vec::with_capacity(values.len());
        for v in values {
            match v {
                Value::String(s) => texts.push(s.as_str()),
                _ => return Ok(self.deny_side),
            }
        }
        let test = |s: &str| self.matcher.is_match(s) == self.positive;
        if !has_wildcard(&self.path) {
            return match texts.as_slice() {
                [one] => Ok(test(one)),
                _ => Err(EngineFailure::Internal),
            };
        }
        match self.each.ok_or(EngineFailure::Internal)? {
            Quantifier::Any => Ok(texts.into_iter().any(test)),
            Quantifier::All => Ok(texts.into_iter().all(test)),
        }
    }
}

#[cfg(test)]
#[path = "facts_tests.rs"]
mod tests;
