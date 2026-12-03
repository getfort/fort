use serde_json::{Value, json};

use super::*;
use crate::eval::fixture_tests::path;

/// `Resolved` with owned values, for comparison.
#[derive(Debug, PartialEq)]
enum Want {
    Missing,
    Present(Vec<Value>),
    Malformed,
}

fn present(values: &[Value]) -> Want {
    Want::Present(values.to_vec())
}

fn owned(r: Resolved<'_>) -> Want {
    match r {
        Resolved::Missing => Want::Missing,
        Resolved::Present(v) => Want::Present(v.into_iter().cloned().collect()),
        Resolved::Malformed => Want::Malformed,
    }
}

#[test]
fn pol_016_resolution_table() {
    // contract: POL-016 (design/01 §2.10 resolve: Missing, Present, Malformed)
    let args = json!({
        "a": {"b": 1, "n": null},
        "s": "text",
        "list": [{"k": "x"}, {"k": "y"}],
        "holes": [{"k": "x"}, {}],
        "empty": [],
        "nul": null
    });
    let cases: Vec<(&str, Want)> = vec![
        ("$.a.b", present(&[json!(1)])),
        ("$.a.n", present(&[Value::Null])),
        ("$.a.zz", Want::Missing),
        ("$.zz.b", Want::Missing),
        ("$.nul.b", Want::Missing),
        ("$.nul[0]", Want::Missing),
        ("$.nul[*]", Want::Missing),
        ("$.s.b", Want::Malformed),
        ("$.s[0]", Want::Malformed),
        ("$.a[*]", Want::Malformed),
        ("$.list[1].k", present(&[json!("y")])),
        ("$.list[2].k", Want::Missing),
        ("$.list[*].k", present(&[json!("x"), json!("y")])),
        ("$.holes[*].k", Want::Malformed),
        ("$.empty[*].k", present(&[])),
        ("$.list[*].k.deeper", Want::Malformed),
    ];
    for (text, want) in cases {
        assert_eq!(owned(resolve(&path(text), &args)), want, "{text}");
    }
}

#[test]
fn wildcard_detection() {
    assert!(has_wildcard(&path("$.tags[*]")));
    assert!(!has_wildcard(&path("$.tags[0]")));
}
