//! Argument conversion rules (design/01 §2.10 value-conversion table, POL-016): a JSON value
//! converts to the kind a predicate requires exactly, or not at all. Never approximated.

use fort_core::policy_ir::{Decimal4, Number, PredicateOp, Scalar, ValueKind};
use serde_json::Value;

/// The largest integer a double holds exactly; also the `Int` bound (MCP-007).
const MAX_SAFE_INT: i64 = (1 << 53) - 1;

/// Converts `value` to `kind`, or `None` when it is not exactly representable in it. Strings
/// are never parsed as numbers; numbers are read through their ECMAScript text (the text JCS
/// writes, MCP-003), so `3.0` is the integer `3` and `1e21` is no number kind.
pub fn convert(value: &Value, kind: ValueKind) -> Option<Scalar> {
    match (kind, value) {
        (ValueKind::Str, Value::String(s)) => Some(Scalar::Str(s.clone())),
        (ValueKind::Bool, Value::Bool(b)) => Some(Scalar::Bool(*b)),
        (ValueKind::Int, Value::Number(n)) => parse_int(&number_repr(n)?).map(Scalar::Int),
        (ValueKind::Dec, Value::Number(n)) => parse_dec(&number_repr(n)?).map(Scalar::Dec),
        _ => None,
    }
}

/// The ECMAScript `Number::toString` text of `n` read as a double: what RFC 8785 writes.
pub fn number_repr(n: &serde_json::Number) -> Option<String> {
    serde_jcs::to_string(n).ok()
}

/// `^-?(0|[1-9][0-9]*)$` with |v| ≤ 2^53 − 1.
fn parse_int(text: &str) -> Option<i64> {
    let digits = text.strip_prefix('-').unwrap_or(text);
    if !canonical_digits(digits, usize::MAX) {
        return None;
    }
    let v: i64 = text.parse().ok()?;
    (-MAX_SAFE_INT..=MAX_SAFE_INT).contains(&v).then_some(v)
}

/// `^-?(0|[1-9][0-9]{0,14})(\.[0-9]{1,4})?$` within the decimal range, scaled by 10 000.
fn parse_dec(text: &str) -> Option<Decimal4> {
    let (negative, body) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (int_part, frac_part) = match body.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (body, None),
    };
    if !canonical_digits(int_part, 15) {
        return None;
    }
    let mut scaled = i128::from(int_part.parse::<i64>().ok()?) * 10_000;
    if let Some(frac) = frac_part {
        if frac.is_empty() || frac.len() > 4 || !frac.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let pad = 4 - u32::try_from(frac.len()).ok()?;
        scaled += i128::from(frac.parse::<i64>().ok()?) * 10_i128.pow(pad);
    }
    if negative {
        scaled = -scaled;
    }
    // Cedar's decimal range is symmetric here: |v| ≤ 922337203685477.5807.
    let bound = i128::from(i64::MAX);
    if !(-bound..=bound).contains(&scaled) {
        return None;
    }
    i64::try_from(scaled).ok().map(Decimal4)
}

/// `0` or a non-zero digit followed by digits, at most `max` digits in all.
fn canonical_digits(s: &str, max: usize) -> bool {
    let well_formed = match s.as_bytes() {
        [b'0'] => true,
        [b'1'..=b'9', rest @ ..] => rest.iter().all(u8::is_ascii_digit),
        _ => false,
    };
    well_formed && s.len() <= max
}

/// The value kind a predicate requires; `None` for `present`/`absent`, which need none.
pub fn required_kind(op: &PredicateOp) -> Option<ValueKind> {
    match op {
        PredicateOp::Equals(s) | PredicateOp::NotEquals(s) => Some(scalar_kind(s)),
        PredicateOp::In(set) | PredicateOp::NotIn(set) => Some(set.kind),
        PredicateOp::Glob(_)
        | PredicateOp::NotGlob(_)
        | PredicateOp::Regex(_)
        | PredicateOp::NotRegex(_) => Some(ValueKind::Str),
        PredicateOp::Gt(n)
        | PredicateOp::Gte(n)
        | PredicateOp::Lt(n)
        | PredicateOp::Lte(n)
        | PredicateOp::Between(n, _) => Some(number_kind(*n)),
        PredicateOp::Present | PredicateOp::Absent => None,
    }
}

/// The kind of a scalar operand.
pub const fn scalar_kind(s: &Scalar) -> ValueKind {
    match s {
        Scalar::Str(_) => ValueKind::Str,
        Scalar::Int(_) => ValueKind::Int,
        Scalar::Dec(_) => ValueKind::Dec,
        Scalar::Bool(_) => ValueKind::Bool,
    }
}

/// The kind of a numeric operand.
pub const fn number_kind(n: Number) -> ValueKind {
    match n {
        Number::Int(_) => ValueKind::Int,
        Number::Dec(_) => ValueKind::Dec,
    }
}

#[cfg(test)]
#[path = "convert_tests.rs"]
mod tests;
