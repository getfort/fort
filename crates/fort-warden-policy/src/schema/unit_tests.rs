//! Unit tests of the pure value parsers: JSON paths, decimals and durations.

use std::time::Duration;

use fort_core::policy_ir::{Decimal4, PathSegment, RepoPath};

use super::common::{Ctx, DocKind};
use super::jsonpath;
use super::predicate::{decimal4, exact_decimal};
use super::values::{cpus, duration, host};
use crate::diag::DiagCode;
use crate::yaml::{self, Spanned, Value};

#[test]
fn jsonpath_accepts_the_grammar() {
    use PathSegment::{Index, Key, Wildcard};
    let ok = |text: &str| jsonpath::parse(text).unwrap().segments;
    assert_eq!(ok("$.a"), [Key("a".into())]);
    assert_eq!(ok("$._a-b_1"), [Key("_a-b_1".into())]);
    assert_eq!(ok("$.a[0][1023]"), [Key("a".into()), Index(0), Index(1023)]);
    assert_eq!(ok("$.tags[*]"), [Key("tags".into()), Wildcard]);
    assert_eq!(ok(r#"$["a b"]"#), [Key("a b".into())]);
    assert_eq!(ok(r"$['it\'s']"), [Key("it's".into())]);
    assert_eq!(ok(r#"$["\u00e9\n\"\\\/"]"#), [Key("é\n\"\\/".into())]);
    assert_eq!(ok(r#"$["\ud83d\ude00"]"#), [Key("😀".into())]);
    assert_eq!(ok(&format!("${}", ".a".repeat(16))).len(), 16);
}

#[test]
fn jsonpath_refuses_what_the_grammar_does_not_allow() {
    // contract: E0501 cases of design/01 §2.4.7
    for bad in [
        "$",
        "a",
        "$.",
        "$.1a",
        "$..a",
        "$[01]",
        "$[1024]",
        "$[-1]",
        "$[*][*]",
        "$.a[*].b[*]",
        "$[\"a]",
        "$[\"\\x\"]",
        "$[\"\\ud83d\"]",
        "$[\"\\ude00\"]",
        "$[\"a\u{1}\"]",
        "$['a\"']x",
        "$[a]",
        "$.a.b c",
    ] {
        assert!(jsonpath::parse(bad).is_err(), "{bad} should be refused");
    }
    assert!(jsonpath::parse(&format!("${}", ".a".repeat(17))).is_err());
}

#[test]
fn decimal4_is_exact_from_the_source_text() {
    let cases: &[(&str, Option<i64>)] = &[
        ("0.1", Some(1000)),
        ("5.0", Some(50_000)),
        ("-1.5", Some(-15_000)),
        ("+.5", Some(5000)),
        ("1.", Some(10_000)),
        ("0.0001", Some(1)),
        ("-0.0", Some(0)),
        ("1.50000", Some(15_000)),
        ("1.5e3", Some(15_000_000)),
        ("25e-2", Some(2500)),
        ("1E-4", Some(1)),
        ("922337203685477.5807", Some(i64::MAX)),
        ("-922337203685477.5807", Some(-i64::MAX)),
        ("922337203685477.5808", None),
        ("0.00001", None),
        ("1e-5", None),
        ("0.99999999999999999999", None),
        ("1e300", None),
        ("1e99999999999", None),
        (".", None),
        ("1.2.3", None),
        // Exponents at the i32 limits are refused, never overflowed (`i32::MIN.abs()` panicked).
        ("1e-2147483648", None),
        ("1e2147483647", None),
        ("1e-2147483649", None),
        ("0e-2147483648", None),
    ];
    for &(text, want) in cases {
        assert_eq!(decimal4(text).map(|d| d.0), want, "{text}");
    }
    assert_eq!(decimal4("2.25"), Some(Decimal4(22_500)));
}

/// Runs `f` on the value of `v: <text>` with a context over that source.
fn with_value<T>(
    text: &str,
    f: impl FnOnce(&mut Ctx<'_>, &Spanned<Value>) -> T,
) -> (T, Vec<DiagCode>) {
    let file = RepoPath::new("projects/p/agents/a.yaml").unwrap();
    let source = format!("v: {text}\n");
    let value = yaml::parse(&file, &source)
        .unwrap()
        .value
        .get("v")
        .unwrap()
        .clone();
    let mut cx = Ctx::new(&file, DocKind::Agent, &source);
    let out = f(&mut cx, &value);
    (out, cx.diags.iter().map(|d| d.code).collect())
}

#[test]
fn duration_takes_one_unit_within_range() {
    let range = (Duration::from_mins(1), Duration::from_hours(24));
    let parse = |text: &str| {
        with_value(text, |cx, v| {
            duration(cx, v, "expiry", range, DiagCode::E0506)
        })
    };
    assert_eq!(parse("90s").0, Some(Duration::from_secs(90)));
    assert_eq!(parse("24h").0, Some(Duration::from_hours(24)));
    assert_eq!(parse("15m").0, Some(Duration::from_mins(15)));
    for bad in ["0m", "015m", "1h30m", "1d", "m", "1.5h", "1234567s", "\"\""] {
        assert_eq!(parse(bad).1, [DiagCode::E0204], "{bad}");
    }
    assert_eq!(parse("59s").1, [DiagCode::E0506]);
    assert_eq!(parse("1441m").1, [DiagCode::E0506]);
    assert_eq!(parse("15").1, [DiagCode::E0203]);
}

#[test]
fn cpus_have_at_most_three_decimals() {
    let parse = |text: &str| with_value(text, |cx, v| cpus(cx, v, (100, 64_000)));
    assert_eq!(parse("1").0, Some(1000));
    assert_eq!(parse("0.1").0, Some(100));
    assert_eq!(parse("2.125").0, Some(2125));
    assert_eq!(parse("1.0000000001").1, [DiagCode::E0204]);
    assert_eq!(parse("0.1234").1, [DiagCode::E0204]);
    assert_eq!(parse("0.05").1, [DiagCode::E0205]);
    assert_eq!(parse("65").1, [DiagCode::E0205]);
    assert_eq!(parse("-1").1, [DiagCode::E0205]);
    assert_eq!(parse("\"1\"").1, [DiagCode::E0203]);
}

#[test]
fn host_patterns_follow_openshell_wildcards() {
    let parse = |text: &str| {
        with_value(text, |cx, v| {
            host(cx, v, "host").map(|h| h.value.to_string())
        })
    };
    for ok in [
        "api.example.com",
        "\"*.example.com\"",
        "\"**.example.com\"",
        "\"api-*.example.com\"",
        "\"a.*.example.com\"",
        "10.20.3.4",
        "\"::1\"",
    ] {
        assert!(parse(ok).0.is_some(), "{ok}");
    }
    // One trailing dot is stripped.
    assert_eq!(
        parse("api.example.com.").0.as_deref(),
        Some("api.example.com")
    );
    for bad in [
        "\"*.com\"",
        "\"a.**.example.com\"",
        "\"***.example.com\"",
        "\"a.b*.example.com\"",
        "API.example.com",
        "\"127.1\"",
        "\"10.*.*.*\"",
        "\"::ffff:127.0.0.1\"",
    ] {
        assert_eq!(parse(bad).1, [DiagCode::E0204], "{bad}");
    }
}

#[test]
fn decimals_are_read_at_character_columns() {
    // Spans count Unicode scalar values, so multi-byte text before the number must not shift it.
    for text in ["[\"é\", 1.5]", "[\"😀😀\", 1.5]", "{ \"ключ\": 1.5 }"] {
        let (d, codes) = with_value(text, |cx, v| {
            let item = match &v.value {
                Value::Seq(items) => items.get(1).cloned(),
                Value::Map(entries) => entries.first().map(|(_, v)| v.clone()),
                _ => None,
            }
            .unwrap();
            let Value::Float(x) = item.value else {
                panic!("{text}")
            };
            exact_decimal(cx, &item, x)
        });
        assert_eq!(d, Some(Decimal4(15_000)), "{text}");
        assert!(codes.is_empty());
    }
}
