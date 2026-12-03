use std::collections::BTreeMap;

use prost_types::Value;

use super::*;

fn config(fields: &[(&str, Kind)]) -> Struct {
    Struct {
        fields: fields
            .iter()
            .map(|(k, v)| {
                (
                    (*k).to_owned(),
                    Value {
                        kind: Some(v.clone()),
                    },
                )
            })
            .collect::<BTreeMap<_, _>>(),
    }
}

fn valid() -> Vec<(&'static str, Kind)> {
    vec![
        (
            "agent_id",
            Kind::StringValue("01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".into()),
        ),
        ("generation", Kind::NumberValue(3.0)),
        ("bundle_hash", Kind::StringValue("ab".repeat(32))),
        ("kind", Kind::StringValue("mcp".into())),
    ]
}

#[test]
fn entry_config_four_keys() {
    let e = parse(Some(&config(&valid()))).unwrap();
    assert_eq!(e.generation.get(), 3);
    assert_eq!(e.kind, EntryKind::Mcp);
    assert_eq!(parse(None), Err(EntryError::Missing("agent_id")));
    // The largest generation (2^53 − 1) and a JSON-number spelling of 3 (`3.0`).
    let mut big = valid();
    big[1].1 = Kind::NumberValue(9_007_199_254_740_991.0);
    assert!(parse(Some(&config(&big))).is_ok());
    for bad in [f64::NAN, f64::INFINITY, -1.0, 0.5] {
        let mut v = valid();
        v[1].1 = Kind::NumberValue(bad);
        assert_eq!(
            parse(Some(&config(&v))),
            Err(EntryError::Value("generation")),
            "{bad}"
        );
    }
    // Errors never echo the value.
    let mut v = valid();
    v[0].1 = Kind::StringValue("secret-looking-value".into());
    let msg = parse(Some(&config(&v))).unwrap_err().to_string();
    assert!(!msg.contains("secret-looking-value"), "{msg}");
}
