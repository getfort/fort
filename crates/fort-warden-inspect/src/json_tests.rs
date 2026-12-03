use std::fmt::Write as _;

use proptest::prelude::*;

use super::{JsonValue, parse};
use crate::error::ParseError;
use crate::limits::ParseLimits;

fn ok(text: &str) -> JsonValue {
    parse(text.as_bytes(), &ParseLimits::default()).unwrap()
}

fn err(bytes: &[u8]) -> ParseError {
    parse(bytes, &ParseLimits::default()).unwrap_err()
}

fn num(text: &str) -> f64 {
    match ok(text) {
        JsonValue::Number(n) => n,
        other => panic!("{other:?}"),
    }
}

/// The design/02 §13.1 V1 body.
const V1: &str = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"restart_deployment","arguments":{"namespace":"payments","deployment":"api","env":"staging"}}}"#;

/// A tools/call body with `args` as its arguments (design/02 §13.1's rejections).
fn call(args: &str) -> String {
    format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"get_order","arguments":{args}}}}}"#
    )
}

// contract: MCP-006
#[test]
fn mcp_006_rejects_invalid_utf8() {
    assert_eq!(err(b"{\"a\":\"\xff\"}"), ParseError::Utf8);
    assert_eq!(err(b"[1,\xc3]"), ParseError::Utf8);
    // Overlong and surrogate encodings are not UTF-8 either.
    assert_eq!(err(b"\"\xc0\xaf\""), ParseError::Utf8);
    assert_eq!(err(b"\"\xed\xa0\x80\""), ParseError::Utf8);
}

// contract: MCP-006
#[test]
fn mcp_006_rejects_bom() {
    // R5.
    let body = [b"\xEF\xBB\xBF".as_slice(), V1.as_bytes()].concat();
    assert_eq!(err(&body), ParseError::Bom);
    assert!(matches!(ok(V1), JsonValue::Object(_)));
}

// contract: MCP-006
#[test]
fn mcp_006_rejects_trailing_data() {
    // R6.
    assert_eq!(
        err(format!("{V1}{{}}").as_bytes()),
        ParseError::TrailingData
    );
    assert_eq!(err(b"1 2"), ParseError::TrailingData);
    assert_eq!(err(b"{}\x00"), ParseError::TrailingData);
    assert!(matches!(
        ok(&format!(" \t\r\n{V1} \t\r\n")),
        JsonValue::Object(_)
    ));
}

// contract: MCP-006
#[test]
fn mcp_006_rejects_duplicate_keys_after_unescaping() {
    // R2.
    let r2 = call(r#"{"env":"staging","env":"production"}"#);
    assert_eq!(err(r2.as_bytes()), ParseError::DuplicateKey);
    assert_eq!(err(br#"{"a":1,"\u0061":2}"#), ParseError::DuplicateKey);
    assert_eq!(err(br#"[{"x":{"k":1,"k":1}}]"#), ParseError::DuplicateKey);
    // The same key in sibling objects is fine.
    assert_eq!(
        ok(r#"[{"k":1},{"k":2}]"#),
        JsonValue::Array(vec![
            JsonValue::Object(vec![("k".into(), JsonValue::Number(1.0))]),
            JsonValue::Object(vec![("k".into(), JsonValue::Number(2.0))]),
        ])
    );
}

// contract: MCP-006 (keys equal under case folding are duplicates: owner decision on #102, SPA-329)
#[test]
fn mcp_006_rejects_keys_equal_ignoring_case() {
    for body in [
        r#"{"env":"staging","ENV":"production"}"#,
        r#"{"k":1,"\u212a":2}"#,
        r#"{"s":1,"\u017f":2}"#,
        r#"{"\u03c3":1,"\u03c2":2}"#,
        r#"{"\u00df":1,"\u1e9e":2}"#,
        r#"{"\u03c9":1,"\u2126":2}"#,
        // Simple folds no case mapping links (CaseFolding.txt status S).
        r#"{"\ufb05":1,"\ufb06":2}"#,
        r#"{"\u1fd3":1,"\u0390":2}"#,
        r#"{"\u1fe3":1,"\u03b0":2}"#,
        r#"{"Env":1,"x":{},"eNV":2}"#,
    ] {
        assert_eq!(err(body.as_bytes()), ParseError::DuplicateKey, "{body}");
    }
    let r2 = call(r#"{"env":"staging","Env":"production"}"#);
    assert_eq!(err(r2.as_bytes()), ParseError::DuplicateKey);
    // Different letters, and full-folding-only pairs, stay distinct.
    for body in [
        r#"{"env":1,"enw":2}"#,
        r#"{"\u00df":1,"ss":2}"#,
        r#"{"a":{"A":1}}"#,
    ] {
        assert!(
            parse(body.as_bytes(), &ParseLimits::default()).is_ok(),
            "{body}"
        );
    }
}

// contract: MCP-006 (a key holding U+0000 is refused: owner decision on #102, SPA-329)
#[test]
fn mcp_006_rejects_nul_in_keys() {
    assert_eq!(err(br#"{"a\u0000":1,"a":2}"#), ParseError::DuplicateKey);
    assert_eq!(err(br#"{"\u0000":1}"#), ParseError::DuplicateKey);
    // NUL in a value is plain data.
    assert_eq!(
        ok(r#"{"a":"\u0000"}"#),
        JsonValue::Object(vec![("a".into(), JsonValue::String("\0".into()))])
    );
}

#[test]
fn case_fold_is_closed_under_case_mappings() {
    // Every character shares its form with its single-character upper- and lowercase mappings,
    // which is how Unicode simple case folding orbits are built.
    for c in (0..=u32::from(char::MAX)).filter_map(char::from_u32) {
        let lower = super::single(c.to_lowercase());
        let upper = super::single(c.to_uppercase());
        for other in [lower, upper].into_iter().flatten() {
            assert_eq!(
                super::fold_char(c),
                super::fold_char(other),
                "U+{:04X} and U+{:04X}",
                u32::from(c),
                u32::from(other)
            );
        }
    }
}

// contract: MCP-006
#[test]
fn mcp_006_rejects_lone_surrogates() {
    // R4.
    let r4 = call(r#"{"s":"\ud800"}"#);
    assert_eq!(err(r4.as_bytes()), ParseError::LoneSurrogate);
    for s in [
        r#""\udc00""#,
        r#""\ud800\u0041""#,
        r#""\ud800x""#,
        r#""\ud83d\ud83d""#,
    ] {
        assert_eq!(err(s.as_bytes()), ParseError::LoneSurrogate, "{s}");
    }
    assert_eq!(ok(r#""\ud83d\ude00""#), JsonValue::String("😀".into()));
    assert_eq!(ok(r#""\u00e9\n\/""#), JsonValue::String("é\n/".into()));
}

fn nested(open: &str, close: &str, depth: usize) -> String {
    format!("{}0{}", open.repeat(depth), close.repeat(depth))
}

// contract: MCP-006
#[test]
fn mcp_006_depth_limit() {
    // R9: the root is depth 1, so 64 nested arrays pass and 65 do not.
    assert!(matches!(ok(&nested("[", "]", 64)), JsonValue::Array(_)));
    assert_eq!(
        err(nested("[", "]", 65).as_bytes()),
        ParseError::DepthExceeded
    );
    assert_eq!(
        err(format!("{}{}", "[".repeat(65), "]".repeat(65)).as_bytes()),
        ParseError::DepthExceeded
    );
    assert!(matches!(
        ok(&nested(r#"{"a":"#, "}", 64)),
        JsonValue::Object(_)
    ));
    assert_eq!(
        err(nested(r#"{"a":"#, "}", 65).as_bytes()),
        ParseError::DepthExceeded
    );
    // Parsing does not recurse: a deep limit parses as deep as it allows. (Dropping the value
    // does recurse; `[gate.limits]` caps `max_depth` at 128, design/02 §9.)
    let deep = ParseLimits {
        max_depth: 2_000,
        ..ParseLimits::default()
    };
    assert!(parse(nested("[", "]", 2_000).as_bytes(), &deep).is_ok());
    assert_eq!(
        parse(nested("[", "]", 2_001).as_bytes(), &deep),
        Err(ParseError::DepthExceeded)
    );
}

fn zeros(n: usize) -> String {
    format!("[{}]", vec!["0"; n].join(","))
}

// contract: MCP-006
#[test]
fn mcp_006_value_limit() {
    // The array is one value, so 99,999 zeros make 100,000.
    assert!(matches!(ok(&zeros(99_999)), JsonValue::Array(_)));
    assert_eq!(err(zeros(100_000).as_bytes()), ParseError::TooManyMembers);
    // Keys are not values.
    let tight = ParseLimits {
        max_members: 2,
        ..ParseLimits::default()
    };
    assert!(parse(br#"{"a":1}"#, &tight).is_ok());
    assert_eq!(
        parse(br#"{"a":1,"b":2}"#, &tight),
        Err(ParseError::TooManyMembers)
    );
}

// contract: MCP-006
#[test]
fn mcp_006_string_limit() {
    let mib = 1_048_576;
    let a = |n: usize| "a".repeat(n);
    assert!(matches!(
        ok(&format!(r#""{}""#, a(mib))),
        JsonValue::String(_)
    ));
    assert_eq!(
        err(format!(r#""{}""#, a(mib + 1)).as_bytes()),
        ParseError::StringTooLong
    );
    assert!(matches!(
        ok(&format!(r#"{{"{}":1}}"#, a(mib))),
        JsonValue::Object(_)
    ));
    assert_eq!(
        err(format!(r#"{{"{}":1}}"#, a(mib + 1)).as_bytes()),
        ParseError::StringTooLong
    );
    // The limit is on the decoded string: `\n` is one byte.
    assert!(matches!(
        ok(&format!(r#""{}""#, r"\n".repeat(mib))),
        JsonValue::String(_)
    ));
    assert_eq!(
        err(format!(r#""{}""#, r"\n".repeat(mib + 1)).as_bytes()),
        ParseError::StringTooLong
    );
}

// contract: MCP-006
#[test]
fn mcp_006_syntax_errors_carry_offset() {
    let cases: [(&[u8], usize); 12] = [
        (b"", 0),
        (b"   ", 3),
        (br#"{"a" 1}"#, 5),
        (b"[01]", 2),
        (b"[1,]", 3),
        (br#"{"a":1,}"#, 7),
        (b"[1 2]", 3),
        (b"-", 1),
        (b"1.", 2),
        (b"tru", 0),
        (br#""\x""#, 2),
        (b"\"a\x01\"", 2),
    ];
    for (body, offset) in cases {
        assert_eq!(
            err(body),
            ParseError::Syntax { offset },
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    assert_eq!(err(b"NaN"), ParseError::Syntax { offset: 0 });
    assert_eq!(err(b"[Infinity]"), ParseError::Syntax { offset: 1 });
}

// contract: MCP-006
#[test]
fn mcp_006_keeps_member_order() {
    let JsonValue::Object(members) = ok(r#"{"b":1,"a":[true,false,null],"c":{}}"#) else {
        panic!("not an object");
    };
    let keys: Vec<&str> = members.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(keys, ["b", "a", "c"]);
    assert_eq!(
        members[1].1,
        JsonValue::Array(vec![
            JsonValue::Bool(true),
            JsonValue::Bool(false),
            JsonValue::Null
        ])
    );
}

// contract: MCP-007
#[test]
fn mcp_007_vectors_r1_r3() {
    for args in [r#"{"order_id":9007199254740993}"#, r#"{"big":1E21}"#] {
        let e = err(call(args).as_bytes());
        assert_eq!(e, ParseError::NumberOutOfRange, "{args}");
        assert_eq!(e.reason_code().as_str(), "arc_deny_mcp_number_range");
    }
}

// contract: MCP-007
#[test]
fn mcp_007_largest_safe_integer() {
    // V11.
    assert!(matches!(
        ok(&call(r#"{"order_id":9007199254740991}"#)),
        JsonValue::Object(_)
    ));
    assert_eq!(
        num("9007199254740991").to_bits(),
        9_007_199_254_740_991_f64.to_bits()
    );
    assert_eq!(
        num("-9007199254740991").to_bits(),
        (-9_007_199_254_740_991_f64).to_bits()
    );
    assert_eq!(err(b"9007199254740992"), ParseError::NumberOutOfRange);
    assert_eq!(err(b"-9007199254740992"), ParseError::NumberOutOfRange);
}

// contract: MCP-007
#[test]
fn mcp_007_exact_bound_for_decimals() {
    // Each of these rounds to a double within range, but its exact value is above 2^53 − 1.
    for text in [
        "9007199254740991.4",
        "9007199254740991.0000000000001",
        "90071992547409911e-1",
        "9.007199254740992e15",
        "0.0000009007199254740992e22",
        "-9007199254740991.5",
    ] {
        assert_eq!(err(text.as_bytes()), ParseError::NumberOutOfRange, "{text}");
    }
    for text in [
        "9007199254740991.0",
        "90071992547409910e-1",
        "900719925474099.1e1",
        "9007199254740990.9",
        "0e999999999999999999999",
    ] {
        assert!(
            parse(text.as_bytes(), &ParseLimits::default()).is_ok(),
            "{text}"
        );
    }
}

// contract: MCP-007
#[test]
fn mcp_007_overflow_is_non_finite() {
    for text in ["1e400", "-1e400", "1e999999999999999999999"] {
        let e = err(text.as_bytes());
        assert_eq!(e, ParseError::NonFiniteNumber, "{text}");
        assert_eq!(e.reason_code().as_str(), "arc_deny_mcp_number_range");
    }
}

// contract: MCP-007
#[test]
fn mcp_007_negative_zero_and_underflow() {
    for text in ["-0", "-0.0", "-0e5", "1e-400", "-1e-400"] {
        assert_eq!(num(text).to_bits(), 0, "{text} is +0");
    }
    assert_eq!(num("1e-7").to_bits(), 1e-7_f64.to_bits());
    assert_eq!(num("2.5E3").to_bits(), 2500_f64.to_bits());
}

/// Any number as a double, normalised like ours: integers and floats alike, `-0` as `0`.
fn norm(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::Number(n) => n
            .as_f64()
            .and_then(|f| serde_json::Number::from_f64(f + 0.0))
            .map_or(Value::Null, Value::Number),
        Value::Array(a) => Value::Array(a.iter().map(norm).collect()),
        Value::Object(m) => Value::Object(m.iter().map(|(k, v)| (k.clone(), norm(v))).collect()),
        other => other.clone(),
    }
}

fn to_serde(v: &JsonValue) -> serde_json::Value {
    use serde_json::Value;
    match v {
        JsonValue::Null => Value::Null,
        JsonValue::Bool(b) => Value::Bool(*b),
        JsonValue::Number(n) => serde_json::Number::from_f64(*n).map_or(Value::Null, Value::Number),
        JsonValue::String(s) => Value::String(s.clone()),
        JsonValue::Array(a) => Value::Array(a.iter().map(to_serde).collect()),
        JsonValue::Object(m) => {
            Value::Object(m.iter().map(|(k, v)| (k.clone(), to_serde(v))).collect())
        }
    }
}

/// What `parse` accepts, `serde_json` accepts too, with an equal value.
fn differential(text: &str) -> Result<(), TestCaseError> {
    let Ok(ours) = parse(text.as_bytes(), &ParseLimits::default()) else {
        return Ok(());
    };
    let theirs = serde_json::from_str::<serde_json::Value>(text)
        .map_err(|e| TestCaseError::fail(format!("serde_json refused what parse accepted: {e}")))?;
    prop_assert_eq!(norm(&to_serde(&ours)), norm(&theirs));
    Ok(())
}

/// Numbers every `serde_json` build parses exactly, with or without its `float_roundtrip`
/// feature (fort-core enables it, so the workspace build has it): at most 15 significant digits
/// and a power of ten within ±22 (Clinger's fast path), plus integers within ±2^53.
fn arb_number() -> impl Strategy<Value = String> {
    prop_oneof![
        (-9_007_199_254_740_991_i64..=9_007_199_254_740_991).prop_map(|i| i.to_string()),
        (-99_999_999_i64..=99_999_999, 0..=7_usize, -5..=5_i32).prop_map(|(m, scale, e)| {
            let digits = format!("{:08}", m.unsigned_abs());
            let (int, frac) = digits.split_at(8 - scale);
            let sign = if m < 0 { "-" } else { "" };
            let frac = if frac.is_empty() {
                String::new()
            } else {
                format!(".{frac}")
            };
            let exp = if e == 0 {
                String::new()
            } else {
                format!("e{e}")
            };
            let int = int.trim_start_matches('0');
            let int = if int.is_empty() { "0" } else { int };
            format!("{sign}{int}{frac}{exp}")
        }),
    ]
}

/// A string literal, written plainly or with every character as `\u` escapes.
fn arb_string() -> impl Strategy<Value = String> {
    ("\\PC{0,6}", any::<bool>()).prop_map(|(s, escape)| {
        if escape {
            let mut units = String::new();
            for u in s.encode_utf16() {
                write!(units, "\\u{u:04x}").unwrap();
            }
            format!("\"{units}\"")
        } else {
            serde_json::to_string(&s).unwrap_or_default()
        }
    })
}

fn arb_json() -> impl Strategy<Value = String> {
    let ws = prop_oneof![Just(""), Just(" "), Just("\n\t "), Just("\r")];
    let leaf = prop_oneof![
        Just("null".to_owned()),
        Just("true".to_owned()),
        Just("false".to_owned()),
        arb_number(),
        arb_string(),
    ];
    leaf.prop_recursive(4, 48, 6, move |inner| {
        prop_oneof![
            (prop::collection::vec(inner.clone(), 0..6), ws.clone())
                .prop_map(|(items, w)| format!("[{w}{}{w}]", items.join(&format!("{w},{w}")))),
            (
                prop::collection::vec((arb_string(), inner), 0..6),
                ws.clone()
            )
                .prop_map(|(members, w)| {
                    let body: Vec<String> = members
                        .iter()
                        .map(|(k, v)| format!("{k}{w}:{w}{v}"))
                        .collect();
                    format!("{{{w}{}{w}}}", body.join(","))
                }),
        ]
    })
}

/// Tokens for the soup: the constructs the strict rules cover.
const TOKENS: &[&str] = &[
    "{",
    "}",
    "[",
    "]",
    ",",
    ":",
    " ",
    "\"a\"",
    "\"\\u0061\"",
    "\"\\ud83d\\ude00\"",
    "\"\\ud800\"",
    "\"x\\ny\"",
    "1",
    "-0",
    "0.5",
    "1e2",
    "01",
    "9007199254740993",
    "1E21",
    "true",
    "null",
    "\u{feff}",
];

/// Token soup: mostly invalid JSON.
fn arb_tokens() -> impl Strategy<Value = String> {
    prop::collection::vec(prop::sample::select(TOKENS), 0..24).prop_map(|t| t.concat())
}

// contract: MCP-006 (differential against serde_json: where both parse, the values are equal,
// and everything `parse` accepts serde_json accepts)
proptest! {
    #[test]
    fn mcp_006_differential_serde_json(text in arb_json(), soup in arb_tokens()) {
        differential(&text)?;
        differential(&soup)?;
        // Generated documents are valid JSON; only duplicate keys may make `parse` refuse one.
        let ours = parse(text.as_bytes(), &ParseLimits::default());
        prop_assert!(
            matches!(ours, Ok(_) | Err(ParseError::DuplicateKey)),
            "{:?} for {}", ours, text
        );
    }
}
