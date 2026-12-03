use fort_core::policy_ir::{JsonPath, PathSegment, ValueKind};
use serde_json::{Value, json};

use super::*;

fn slot(name: &str, key: &str, kind: Option<ValueKind>, set: bool) -> Slot {
    let mut segments = vec![PathSegment::Key(key.into())];
    if set {
        segments.push(PathSegment::Wildcard);
    }
    Slot {
        name: name.into(),
        path: JsonPath {
            text: format!("$.{key}"),
            segments,
        },
        kind,
        set,
    }
}

fn built(args: &Value) -> Value {
    let slots = [
        slot("a_i", "i", Some(ValueKind::Int), false),
        slot("a_d", "d", Some(ValueKind::Dec), false),
        slot("a_o", "o", None, false),
        slot("a_tags_all", "tags", Some(ValueKind::Str), true),
    ];
    build(&slots, &[], args).unwrap().to_json_value().unwrap()
}

#[test]
fn present_invalid_and_args_follow_the_design() {
    // contract: POL-016 (a value that does not convert is `invalid`, never an `args` value)
    let c = built(&json!({"i": 3.0, "d": 1.5, "o": null, "tags": ["a", "b"]}));
    assert_eq!(c["args"]["a_i"], json!(3));
    assert_eq!(c["args"]["a_d"]["__extn"]["arg"], json!("1.5000"));
    assert_eq!(c["args"]["a_tags_all"], json!(["a", "b"]));
    assert_eq!(c["present"], json!(["a_d", "a_i", "a_o", "a_tags_all"]));
    assert_eq!(c["invalid"], json!([]));

    let c = built(&json!({"i": "3", "d": 1e21, "o": {"x": 1}, "tags": ["a", 7]}));
    assert_eq!(c["args"], json!({}));
    assert_eq!(c["present"], json!(["a_d", "a_i", "a_o", "a_tags_all"]));
    assert_eq!(c["invalid"], json!(["a_d", "a_i", "a_tags_all"]));

    let c = built(&json!({"i": null, "tags": "not-an-array"}));
    assert_eq!(c["present"], json!(["a_i"]), "null is present");
    assert_eq!(
        c["invalid"],
        json!(["a_i", "a_tags_all"]),
        "null fails Int; malformed tags"
    );
    assert_eq!(c["facts"], json!([]));

    let c = built(&json!({}));
    assert_eq!((&c["present"], &c["invalid"]), (&json!([]), &json!([])));
}
