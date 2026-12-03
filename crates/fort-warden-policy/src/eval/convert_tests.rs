use fort_core::policy_ir::{Decimal4, Scalar, ValueKind};
use serde_json::{Value, json};

use super::*;

fn num(text: &str) -> Value {
    serde_json::from_str(text).unwrap()
}

#[test]
fn pol_016_conversion_table() {
    // contract: POL-016 (design/01 §2.10 conversion table: exact or not at all)
    use ValueKind::{Bool, Dec, Int, Str};
    let cases: Vec<(Value, ValueKind, Option<Scalar>)> = vec![
        (json!("3"), Int, None),
        (json!("x"), Str, Some(Scalar::Str("x".into()))),
        (json!(3), Str, None),
        (json!(true), Bool, Some(Scalar::Bool(true))),
        (json!(1), Bool, None),
        (Value::Null, Str, None),
        (json!([1]), Int, None),
        (json!({}), Str, None),
        (num("3"), Int, Some(Scalar::Int(3))),
        (num("3.0"), Int, Some(Scalar::Int(3))),
        (num("-0.0"), Int, Some(Scalar::Int(0))),
        (num("3.5"), Int, None),
        (
            num("9007199254740991"),
            Int,
            Some(Scalar::Int(9_007_199_254_740_991)),
        ),
        (
            num("-9007199254740991"),
            Int,
            Some(Scalar::Int(-9_007_199_254_740_991)),
        ),
        (num("9007199254740992"), Int, None),
        (num("1152921504606846976"), Int, None),
        (num("1e21"), Int, None),
        (num("1e21"), Dec, None),
        (num("1e300"), Dec, None),
        (num("3"), Dec, Some(Scalar::Dec(Decimal4(30_000)))),
        (num("2.5"), Dec, Some(Scalar::Dec(Decimal4(25_000)))),
        (num("-0.0001"), Dec, Some(Scalar::Dec(Decimal4(-1)))),
        (num("0.00001"), Dec, None),
        (num("1e-7"), Dec, None),
        (
            num("123456789012345.5"),
            Dec,
            Some(Scalar::Dec(Decimal4(1_234_567_890_123_455_000))),
        ),
        (
            num("922337203685477"),
            Dec,
            Some(Scalar::Dec(Decimal4(9_223_372_036_854_770_000))),
        ),
        (num("999999999999999"), Dec, None),
        (num("1234567890123456"), Dec, None),
        (json!("2.5"), Dec, None),
        (
            num("922337203685477.5"),
            Dec,
            Some(Scalar::Dec(Decimal4(9_223_372_036_854_775_000))),
        ),
    ];
    for (value, kind, want) in cases {
        assert_eq!(convert(&value, kind), want, "{value} as {kind:?}");
    }
}

#[test]
fn number_text_is_the_jcs_text() {
    for (text, repr) in [
        ("3.0", "3"),
        ("1e21", "1e+21"),
        ("0.1", "0.1"),
        ("-0", "0"),
        ("1E2", "100"),
    ] {
        let Value::Number(n) = num(text) else {
            panic!()
        };
        assert_eq!(number_repr(&n).as_deref(), Some(repr), "{text}");
    }
}

#[test]
fn kinds_of_operators() {
    use fort_core::policy_ir::{Number, PredicateOp};
    assert_eq!(required_kind(&PredicateOp::Present), None);
    assert_eq!(
        required_kind(&PredicateOp::Gt(Number::Dec(Decimal4(1)))),
        Some(ValueKind::Dec)
    );
    assert_eq!(
        required_kind(&PredicateOp::Equals(Scalar::Bool(true))),
        Some(ValueKind::Bool)
    );
    assert_eq!(
        required_kind(&PredicateOp::Glob("a".parse().unwrap())),
        Some(ValueKind::Str)
    );
}
