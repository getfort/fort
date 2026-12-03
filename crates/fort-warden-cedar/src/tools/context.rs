//! The Cedar context of one call (design/01 §2.10 "Context construction per call").

use cedar_policy::{Context, RestrictedExpression};
use fort_core::policy_ir::Scalar;
use fort_warden_policy::EngineFailure;
use fort_warden_policy::eval::convert::convert;
use fort_warden_policy::eval::resolve::{Resolved, resolve};
use serde_json::Value;

use super::facts::Fact;
use super::policy_gen::decimal_text;
use super::slots::Slot;

/// Builds `{args, present, invalid, facts}` for `args`:
/// - `present` ∋ slot iff the path resolves to `Present` (any value, null included);
/// - `invalid` ∋ slot iff it is `Malformed`, or the slot has a kind and a value does not
///   convert to it exactly;
/// - `args.<slot>` is set iff present and every value converts (a set for `[*]`);
/// - `facts` ∋ id iff the fact holds (side rule applied, POL-016).
pub(crate) fn build(
    slots: &[Slot],
    facts: &[Fact],
    args: &Value,
) -> Result<Context, EngineFailure> {
    let mut record = Vec::new();
    let mut present = Vec::new();
    let mut invalid = Vec::new();
    for slot in slots {
        let values = match resolve(&slot.path, args) {
            Resolved::Missing => continue,
            Resolved::Malformed => {
                invalid.push(slot.name.clone());
                continue;
            }
            Resolved::Present(values) => values,
        };
        present.push(slot.name.clone());
        let Some(kind) = slot.kind else {
            continue;
        };
        let converted: Option<Vec<Scalar>> = values.iter().map(|v| convert(v, kind)).collect();
        let Some(converted) = converted else {
            invalid.push(slot.name.clone());
            continue;
        };
        let value = if slot.set {
            RestrictedExpression::new_set(converted.iter().map(expression))
        } else {
            match converted.as_slice() {
                [one] => expression(one),
                _ => return Err(EngineFailure::Internal),
            }
        };
        record.push((slot.name.clone(), value));
    }
    let mut held = Vec::new();
    for fact in facts {
        if fact.holds(args)? {
            held.push(fact.id.clone());
        }
    }
    let strings = |items: Vec<String>| {
        RestrictedExpression::new_set(items.into_iter().map(RestrictedExpression::new_string))
    };
    let args = RestrictedExpression::new_record(record).map_err(|_| EngineFailure::Request)?;
    Context::from_pairs([
        ("args".to_string(), args),
        ("present".to_string(), strings(present)),
        ("invalid".to_string(), strings(invalid)),
        ("facts".to_string(), strings(held)),
    ])
    .map_err(|_| EngineFailure::Request)
}

/// A converted value as a Cedar value; decimals keep four fractional digits (L-L1).
fn expression(s: &Scalar) -> RestrictedExpression {
    match s {
        Scalar::Str(v) => RestrictedExpression::new_string(v.clone()),
        Scalar::Int(i) => RestrictedExpression::new_long(*i),
        Scalar::Dec(d) => RestrictedExpression::new_decimal(decimal_text(*d)),
        Scalar::Bool(b) => RestrictedExpression::new_bool(*b),
    }
}

#[cfg(test)]
#[path = "context_tests.rs"]
mod tests;
