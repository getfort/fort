//! A rule predicate (design/01 §2.4.7): one JSON path, exactly one operator, and `each` for a
//! `[*]` path. Regex and glob syntax is checked when they are compiled (M02c, POL-015); here
//! only their length.

use fort_core::policy_ir::{
    Decimal4, GlobPattern, JsonPath, Number, PathSegment, PredicateOp, Quantifier, RegexSource,
    Scalar, ScalarSet, ValueKind,
};

use super::common::{Ctx, Fields, all};
use super::jsonpath;
use super::reserved::Place;
use crate::diag::DiagCode;
use crate::yaml::{Span, Spanned, Value};

/// One predicate.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Predicate {
    /// What it reads.
    pub(crate) path: Spanned<JsonPath>,
    /// How it compares.
    pub(crate) op: PredicateOp,
    /// `Some` iff the path has `[*]`; the default (`all` in allow rules, else `any`) filled.
    pub(crate) each: Option<Quantifier>,
    /// The whole predicate.
    pub(crate) span: Span,
}

/// The operator keys.
const OPS: &[&str] = &[
    "equals",
    "not_equals",
    "in",
    "not_in",
    "glob",
    "not_glob",
    "regex",
    "not_regex",
    "gt",
    "gte",
    "lt",
    "lte",
    "between",
    "present",
    "absent",
];

/// Shapes a predicate of a rule; `allow` picks the default `each`.
pub(crate) fn predicate(cx: &mut Ctx<'_>, v: &Spanned<Value>, allow: bool) -> Option<Predicate> {
    let mut known = vec!["arg", "each"];
    known.extend_from_slice(OPS);
    let f = cx.fields(v, "when", Place::Mapping, &known)?;
    let (path, op) = (json_path(cx, &f), operator(cx, &f));
    let each = f.get("each").map(|e| {
        let q = cx.one_of(
            e,
            "each",
            &[("any", Quantifier::Any), ("all", Quantifier::All)],
        );
        (q, e.span)
    });
    let (path, op) = (path?, op?);
    let wildcard = path.value.segments.contains(&PathSegment::Wildcard);
    if let (false, Some((_, span))) = (wildcard, each) {
        cx.error(
            span,
            DiagCode::E0507,
            "`each` is only allowed on a path with `[*]`",
        );
        return None;
    }
    let element_wise = !matches!(
        op,
        PredicateOp::Gt(_)
            | PredicateOp::Gte(_)
            | PredicateOp::Lt(_)
            | PredicateOp::Lte(_)
            | PredicateOp::Between(..)
            | PredicateOp::Present
            | PredicateOp::Absent
    );
    if wildcard && !element_wise {
        let message = "numeric operators, `present` and `absent` are not allowed on a `[*]` path";
        cx.error(path.span, DiagCode::E0507, message);
        return None;
    }
    let each = match each {
        Some((q, _)) => Some(q?),
        None if wildcard => Some(if allow {
            Quantifier::All
        } else {
            Quantifier::Any
        }),
        None => None,
    };
    Some(Predicate {
        path,
        op,
        each,
        span: v.span,
    })
}

/// `arg`: a JSON path (E0501).
fn json_path(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<Spanned<JsonPath>> {
    let a = f.req(cx, "arg")?;
    let text = cx.string(a, "arg")?;
    match jsonpath::parse(text) {
        Ok(path) => Some(Spanned {
            value: path,
            span: a.span,
        }),
        Err(why) => {
            cx.error(a.span, DiagCode::E0501, format!("invalid JSON path: {why}"));
            None
        }
    }
}

/// Exactly one operator key and its operand (E0503).
fn operator(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<PredicateOp> {
    let ops: Vec<(&str, &Spanned<Value>)> =
        OPS.iter().filter_map(|k| Some((*k, f.get(k)?))).collect();
    let [(key, operand)] = ops.as_slice() else {
        let message = format!("a predicate has exactly one operator, found {}", ops.len());
        cx.error(f.span, DiagCode::E0503, message);
        return None;
    };
    operand_of(cx, key, operand)
}

/// The operand of operator `key`.
fn operand_of(cx: &mut Ctx<'_>, key: &str, v: &Spanned<Value>) -> Option<PredicateOp> {
    Some(match key {
        "equals" => PredicateOp::Equals(scalar(cx, v, key)?),
        "not_equals" => PredicateOp::NotEquals(scalar(cx, v, key)?),
        "in" => PredicateOp::In(scalar_set(cx, v, key)?),
        "not_in" => PredicateOp::NotIn(scalar_set(cx, v, key)?),
        "glob" => PredicateOp::Glob(pattern(cx, v, key, GlobPattern::new)?),
        "not_glob" => PredicateOp::NotGlob(pattern(cx, v, key, GlobPattern::new)?),
        "regex" => PredicateOp::Regex(pattern(cx, v, key, RegexSource::new)?),
        "not_regex" => PredicateOp::NotRegex(pattern(cx, v, key, RegexSource::new)?),
        "gt" => PredicateOp::Gt(number(cx, v, key)?),
        "gte" => PredicateOp::Gte(number(cx, v, key)?),
        "lt" => PredicateOp::Lt(number(cx, v, key)?),
        "lte" => PredicateOp::Lte(number(cx, v, key)?),
        "between" => between(cx, v)?,
        _ => {
            if v.value != Value::Bool(true) {
                cx.error(v.span, DiagCode::E0204, format!("`{key}` takes `true`"));
                return None;
            }
            if key == "present" {
                PredicateOp::Present
            } else {
                PredicateOp::Absent
            }
        }
    })
}

/// A scalar operand: a string of at most 4096 bytes, an integer, a decimal or a boolean.
fn scalar(cx: &mut Ctx<'_>, v: &Spanned<Value>, key: &str) -> Option<Scalar> {
    match &v.value {
        Value::String(s) if s.len() > 4096 => {
            cx.error(
                v.span,
                DiagCode::E0205,
                format!("a `{key}` string is at most 4096 bytes"),
            );
            None
        }
        Value::String(s) => Some(Scalar::Str(s.clone())),
        Value::Int(n) => Some(Scalar::Int(*n)),
        Value::Float(x) => Some(Scalar::Dec(decimal(cx, v, *x)?)),
        Value::Bool(b) => Some(Scalar::Bool(*b)),
        Value::Seq(_) | Value::Map(_) => {
            operand_type(cx, v, key, "a string, number or boolean");
            None
        }
    }
}

fn kind_of(s: &Scalar) -> ValueKind {
    match s {
        Scalar::Str(_) => ValueKind::Str,
        Scalar::Int(_) => ValueKind::Int,
        Scalar::Dec(_) => ValueKind::Dec,
        Scalar::Bool(_) => ValueKind::Bool,
    }
}

/// An `in` / `not_in` list: 1–256 scalars of one kind, sorted and deduplicated.
fn scalar_set(cx: &mut Ctx<'_>, v: &Spanned<Value>, key: &str) -> Option<ScalarSet> {
    if !matches!(v.value, Value::Seq(_)) {
        operand_type(cx, v, key, "a list");
        return None;
    }
    let items = cx.seq(v, key, 1, 256);
    let mut items = all(items, |item| scalar(cx, item, key))?;
    let kind = kind_of(items.first()?);
    if items.iter().any(|s| kind_of(s) != kind) {
        let message = format!(
            "`{key}` items must all be strings, all integers, all decimals or all booleans"
        );
        cx.error(v.span, DiagCode::E0503, message);
        return None;
    }
    items.sort();
    items.dedup();
    Some(ScalarSet { kind, items })
}

/// A glob or regex source of at most 512 bytes (E0502, POL-015).
fn pattern<T>(
    cx: &mut Ctx<'_>,
    v: &Spanned<Value>,
    key: &str,
    make: impl FnOnce(String) -> Result<T, fort_core::InvalidValue>,
) -> Option<T> {
    let Value::String(s) = &v.value else {
        operand_type(cx, v, key, "a string");
        return None;
    };
    match make(s.clone()) {
        Ok(p) => Some(p),
        Err(e) => {
            cx.error_for(
                v.span,
                DiagCode::E0502,
                "POL-015",
                format!("invalid `{key}`: {}", e.why),
            );
            None
        }
    }
}

/// A numeric operand: written as an integer it is an integer, with `.` or an exponent a decimal.
fn number(cx: &mut Ctx<'_>, v: &Spanned<Value>, key: &str) -> Option<Number> {
    match v.value {
        Value::Int(n) => Some(Number::Int(n)),
        Value::Float(x) => Some(Number::Dec(decimal(cx, v, x)?)),
        _ => {
            operand_type(cx, v, key, "a number");
            None
        }
    }
}

/// `between: [lo, hi]`: two numbers of one kind, `lo <= hi`.
fn between(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<PredicateOp> {
    let Value::Seq(items) = &v.value else {
        operand_type(cx, v, "between", "a list [lo, hi]");
        return None;
    };
    let [lo, hi] = items.as_slice() else {
        cx.error(
            v.span,
            DiagCode::E0204,
            "`between` takes exactly two numbers [lo, hi]",
        );
        return None;
    };
    let (lo, hi) = (number(cx, lo, "between"), number(cx, hi, "between"));
    let (lo, hi) = (lo?, hi?);
    match (lo, hi) {
        (Number::Int(a), Number::Int(b)) if a <= b => Some(PredicateOp::Between(lo, hi)),
        (Number::Dec(a), Number::Dec(b)) if a <= b => Some(PredicateOp::Between(lo, hi)),
        (Number::Int(_), Number::Int(_)) | (Number::Dec(_), Number::Dec(_)) => {
            cx.error(v.span, DiagCode::E0204, "`between` needs lo <= hi");
            None
        }
        _ => {
            let message = "`between` bounds must both be integers or both decimals (write `5.0`)";
            cx.error(v.span, DiagCode::E0503, message);
            None
        }
    }
}

/// E0503: an operand of the wrong type for its operator ("operator/kind mismatch").
fn operand_type(cx: &mut Ctx<'_>, v: &Spanned<Value>, key: &str, want: &str) {
    let kind = v.value.kind();
    let article = if kind.starts_with('i') { "an" } else { "a" };
    let message = format!("`{key}` takes {want}, not {article} {kind}");
    cx.error(v.span, DiagCode::E0503, message);
}

/// A decimal operand, exact from its source text: at most 4 fractional digits and
/// |v| <= 922337203685477.5807 (E0205).
fn decimal(cx: &mut Ctx<'_>, v: &Spanned<Value>, x: f64) -> Option<Decimal4> {
    let d = exact_decimal(cx, v, x);
    if d.is_none() {
        let message =
            "a decimal has at most 4 fractional digits and magnitude at most 922337203685477.5807";
        cx.error(v.span, DiagCode::E0205, message);
    }
    d
}

/// The decimal written at `v`, which parsed as `x`. The parsed double may already be rounded
/// (`0.99999999999999999999` is 1.0), so the value comes from the source text; a text that
/// cannot be read back to `x` is refused.
pub(crate) fn exact_decimal(cx: &Ctx<'_>, v: &Spanned<Value>, x: f64) -> Option<Decimal4> {
    let text = cx.literal(v.span)?;
    let same = text
        .parse::<f64>()
        .is_ok_and(|y| y.to_bits() == x.to_bits());
    if same { decimal4(&text) } else { None }
}

/// A YAML 1.2 float literal × 10 000, exactly: `[-+]? digits [. digits] [e [-+] digits]`.
/// `None` when it has more than 4 fractional digits (after the exponent) or overflows `i64`.
pub(crate) fn decimal4(text: &str) -> Option<Decimal4> {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let (mantissa, exp) = match rest.split_once(['e', 'E']) {
        // A range check, not `abs()`, which overflows on `i32::MIN`.
        Some((m, e)) => (m, e.parse::<i32>().ok().filter(|e| (-64..=64).contains(e))?),
        None => (rest, 0),
    };
    let (int, frac) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits_ok = |s: &str| s.bytes().all(|c| c.is_ascii_digit());
    if !digits_ok(int) || !digits_ok(frac) || int.len() + frac.len() == 0 {
        return None;
    }
    // value = digits × 10^(exp − |frac|), so value × 10^4 = digits × 10^shift.
    let shift = exp + 4 - i32::try_from(frac.len()).ok()?;
    let all = format!("{int}{frac}");
    let digits = all.trim_start_matches('0');
    let scaled: i64 = if digits.is_empty() {
        0
    } else if shift >= 0 {
        let zeros = usize::try_from(shift).ok()?;
        if digits.len() + zeros > 19 {
            return None;
        }
        format!("{digits}{}", "0".repeat(zeros)).parse().ok()?
    } else {
        let cut = usize::try_from(shift.unsigned_abs()).ok()?;
        let (keep, dropped) = digits.split_at_checked(digits.len().checked_sub(cut)?)?;
        if dropped.bytes().any(|c| c != b'0') {
            return None;
        }
        if keep.is_empty() {
            0
        } else {
            keep.parse().ok()?
        }
    };
    Some(Decimal4(if negative {
        scaled.checked_neg()?
    } else {
        scaled
    }))
}
