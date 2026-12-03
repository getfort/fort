use super::{CanonicalCall, GrantHash, ServerRef};

#[test]
fn canonical_call_round_trips_as_text() {
    let jcs = br#"{"arguments":{"ns":"payments"},"server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"},"tool":"get_logs"}"#;
    let call = CanonicalCall::from_jcs(jcs.to_vec()).unwrap();
    let json = serde_json::to_string(&call).unwrap();
    let back: CanonicalCall = serde_json::from_str(&json).unwrap();
    assert_eq!(back, call);
    assert_eq!(back.as_bytes(), jcs);
    assert_eq!(back.as_str().as_bytes(), jcs);
}

// contract: MCP-003 (one byte form per call: what is stored is exactly what is hashed)
#[test]
fn canonical_call_rejects_non_canonical_json() {
    for bad in [
        r#"{"a":1,"a":2}"#,          // duplicate key (last would win)
        r#"{"a": 1}"#,               // whitespace
        " {\"a\":1}",                // leading whitespace
        "{\"a\":1}\n",               // trailing newline
        r#"{"b":1,"a":2}"#,          // unsorted keys
        r#"{"a":"\u0041"}"#,         // escape JCS does not use
        r#"{"a":1.0}"#,              // JCS writes 1
        r#"{"a":1e2}"#,              // JCS writes 100
        r#"[{"a":1}]"#,              // not an object
        "{}{}",                      // trailing data
        r#"{"a":9007199254740992}"#, // not exact in a double
        r#"{"a":[-9007199254740992]}"#,
        r#"{"a":1e+21}"#, // beyond 2^53 - 1, so never from the gate (MCP-007)
        r#"{"a":-1e+300}"#,
    ] {
        assert!(
            CanonicalCall::from_jcs(bad.into()).is_err(),
            "{bad} accepted"
        );
        let json = serde_json::to_string(bad).unwrap();
        assert!(
            serde_json::from_str::<CanonicalCall>(&json).is_err(),
            "{bad} deserialised"
        );
    }
}

#[test]
fn canonical_call_accepts_jcs_edge_forms() {
    // Keys sort by UTF-16 code units: U+10000 (D800 DC00) before U+E000.
    for good in [
        "{}",
        r#"{"a":"\u001f\n\"\\é/"}"#,
        "{\"\u{10000}\":1,\"\u{e000}\":2}",
        r#"{"a":-1.5,"b":[true,null,0]}"#,
        // Parses exactly only with serde_json's `float_roundtrip`, which fort-core enables.
        r#"{"a":3.0261999441573203e-52}"#,
        r#"{"a":9007199254740991,"b":-9007199254740991}"#,
    ] {
        assert!(
            CanonicalCall::from_jcs(good.into()).is_ok(),
            "{good} refused"
        );
    }
}

#[test]
fn canonical_call_rejects_non_utf8() {
    assert!(CanonicalCall::from_jcs(vec![0xff, 0xfe]).is_err());
}

#[test]
fn canonical_call_debug_hides_arguments() {
    let call = CanonicalCall::from_jcs(br#"{"arguments":{"token":"s3cret"}}"#.to_vec()).unwrap();
    assert_eq!(format!("{call:?}"), "CanonicalCall(32 bytes)");
}

#[test]
fn grant_hash_is_lowercase_hex() {
    let h = GrantHash::from_bytes([0xab; 32]);
    let json = serde_json::to_string(&h).unwrap();
    assert_eq!(json, format!("\"{}\"", "ab".repeat(32)));
    assert_eq!(serde_json::from_str::<GrantHash>(&json).unwrap(), h);
    assert!(serde_json::from_str::<GrantHash>(&json.to_uppercase()).is_err());
    assert!("ab".parse::<GrantHash>().is_err());
}

#[test]
fn server_ref_rejects_unknown_fields() {
    let r: ServerRef = serde_json::from_str(
        r#"{"scheme":"http","host":"host.openshell.internal","port":7450,"path":"/tools/ops/mcp"}"#,
    )
    .unwrap();
    assert_eq!(r.port, 7450);
    assert!(
        serde_json::from_str::<ServerRef>(
            r#"{"scheme":"http","host":"h","port":1,"path":"/","extra":1}"#
        )
        .is_err()
    );
}

#[test]
fn canonical_call_must_be_a_json_object() {
    assert!(CanonicalCall::from_jcs(b"[1,2]".to_vec()).is_err());
    assert!(CanonicalCall::from_jcs(b"not json".to_vec()).is_err());
    assert!(serde_json::from_str::<CanonicalCall>("\"not json\"").is_err());
}

// The gate refuses bodies nested deeper than 64 (design/02 §5.2), so a canonical call is at most
// that deep; serde_json's own limit (128) refuses anything far deeper, which fails closed.
#[test]
fn canonical_call_depth_margin() {
    let nested = |depth: usize| format!(r#"{{"a":{}0{}}}"#, "[".repeat(depth), "]".repeat(depth));
    assert!(CanonicalCall::from_jcs(nested(64).into()).is_ok());
    assert!(CanonicalCall::from_jcs(nested(200).into()).is_err());
}

// SPA-549: every build turns on serde_json's `preserve_order` (root Cargo.toml), so ordinary JSON
// keeps insertion order whatever is built alongside; canonical bytes come only from serde_jcs.
#[test]
fn json_objects_keep_insertion_order_and_jcs_sorts() {
    let built = serde_json::json!({"b": 1, "a": {"d": 1, "c": 2}});
    let keys: Vec<&str> = built
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["b", "a"]);
    assert_eq!(built.to_string(), r#"{"b":1,"a":{"d":1,"c":2}}"#);
    let text = r#"{"z":1,"y":{"x":2,"w":3}}"#;
    let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed.to_string(), text);
    let jcs = |v: &serde_json::Value| serde_jcs::to_string(v).unwrap();
    assert_eq!(jcs(&built), r#"{"a":{"c":2,"d":1},"b":1}"#);
    assert_eq!(jcs(&parsed), r#"{"y":{"w":3,"x":2},"z":1}"#);
}
