use prost_types::value::Kind;
use serde_json::json;

use super::*;

fn obj(v: &Value) -> Obj<'_> {
    Obj(v.as_object().unwrap())
}

fn num(n: f64) -> prost_types::Value {
    prost_types::Value {
        kind: Some(Kind::NumberValue(n)),
    }
}

#[test]
fn to_json_refuses_nan_infinity_and_kindless_values() {
    for v in [
        num(f64::NAN),
        num(f64::INFINITY),
        prost_types::Value { kind: None },
    ] {
        let s = prost_types::Struct {
            fields: [("x".to_owned(), v)].into(),
        };
        assert!(to_json(&s).is_err());
    }
    let s = prost_types::Struct {
        fields: [("version".to_owned(), num(2.0))].into(),
    };
    assert_eq!(to_json(&s).unwrap()["version"], json!(2.0));
}

#[test]
fn camel_first_snake_fallback_and_both_refused() {
    let v = json!({"workspaceScope": {"workspace": "a"}, "request_id": "r", "policyHash": "h"});
    let o = obj(&v);
    assert_eq!(
        o.obj("workspaceScope").unwrap().unwrap().str("workspace"),
        Ok("a")
    );
    assert_eq!(o.str("requestId"), Ok("r"));
    assert_eq!(o.str("policyHash"), Ok("h"));
    let both = json!({"requestId": "a", "request_id": "b"});
    assert_eq!(obj(&both).str("requestId"), Err(Bad("duplicate_field")));
}

#[test]
fn defaults_for_absent_and_null_and_type_errors() {
    let v = json!({"n": null, "s": 1, "b": "x"});
    let o = obj(&v);
    assert_eq!(o.str("n"), Ok(""));
    assert_eq!(o.str("missing"), Ok(""));
    assert_eq!(o.bool("missing"), Ok(false));
    assert_eq!(o.u64("missing"), Ok(0));
    assert!(o.list("missing").unwrap().is_empty());
    assert!(o.str_map("missing").unwrap().is_empty());
    assert!(!o.has("n").unwrap());
    assert_eq!(o.str("s"), Err(Bad("field_type")));
    assert_eq!(o.bool("b"), Err(Bad("field_type")));
}

#[test]
fn numbers_as_protojson_writes_them() {
    let v = json!({"a": "18446744073709551615", "b": 2.0, "c": 2.5, "d": -1, "e": "x", "f": 4_294_967_296_u64});
    let o = obj(&v);
    assert_eq!(o.u64("a"), Ok(u64::MAX));
    assert_eq!(o.u32("b"), Ok(2));
    assert_eq!(o.u64("c"), Err(Bad("number")));
    assert_eq!(o.u64("d"), Err(Bad("number")));
    assert_eq!(o.u64("e"), Err(Bad("number")));
    assert_eq!(o.u32("f"), Err(Bad("number")));
}

#[test]
fn string_maps_hold_only_strings() {
    let v = json!({"labels": {"k": "v"}, "bad": {"k": 1}});
    let o = obj(&v);
    assert_eq!(
        o.str_map("labels").unwrap().get("k").map(String::as_str),
        Some("v")
    );
    assert_eq!(o.str_map("bad"), Err(Bad("field_type")));
}
