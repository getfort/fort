use fort_core::{AgentId, Generation};
use sha2::{Digest, Sha256};

use super::*;

#[test]
fn arc_003_inspect_depends_on_no_async_runtime_or_io_crate() {
    // contract: ARC-003 (allow-list of normal dependencies; check-deps denies tokio/sqlx too)
    let manifest =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")).unwrap();
    let deps: Vec<&str> = manifest
        .split("[dependencies]")
        .nth(1)
        .unwrap()
        .lines()
        .take_while(|l| !l.starts_with('['))
        .filter_map(|l| l.split(['.', ' ', '=']).next().filter(|n| !n.is_empty()))
        .collect();
    assert_eq!(
        deps,
        ["fort-core", "serde_jcs", "serde_json", "sha2", "thiserror"]
    );
}

#[test]
fn skeleton_parse_and_canonicalise_fail_closed() {
    let headers = [("content-type".to_owned(), "application/json".to_owned())];
    let req = HttpView {
        method: "POST",
        headers: &headers,
        body: b"{}",
    };
    // M03b filled `parse_mcp`: `{}` is no JSON-RPC message.
    assert_eq!(
        parse_mcp(&req, &ParseLimits::default()),
        Err(ParseError::NotJsonRpc)
    );
    let server = ServerRef {
        scheme: "http".into(),
        host: "h".into(),
        port: 7450,
        path: "/tools/s/mcp".into(),
    };
    let call = McpToolCall {
        name: "t".into(),
        arguments: JsonValue::Object(Vec::new()),
    };
    // M03c filled `canonical_call`.
    assert_eq!(
        canonical_call(&server, &call).unwrap().as_str(),
        r#"{"arguments":{},"server":{"host":"h","path":"/tools/s/mcp","port":7450,"scheme":"http"},"tool":"t"}"#
    );
    assert_eq!(ParseLimits::default().max_body_bytes, 1_048_576);
}

#[test]
fn grant_and_call_hashes_follow_the_fixed_preimage() {
    let agent: AgentId = "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap();
    let call =
        CanonicalCall::from_jcs(br#"{"arguments":{},"server":{},"tool":"t"}"#.to_vec()).unwrap();
    let mut pre = b"fort/grant/v1\x0001JBB3X7K2M9Q4R8S6T0V1W2Y3\x00".to_vec();
    pre.extend_from_slice(&7u64.to_be_bytes());
    pre.extend_from_slice(call.as_bytes());
    let expected: [u8; 32] = Sha256::digest(&pre).into();
    let g7 = grant_hash(&agent, Generation::new(7).unwrap(), &call);
    assert_eq!(g7.as_bytes(), &expected);
    assert_ne!(g7, grant_hash(&agent, Generation::new(8).unwrap(), &call));
    let other: AgentId = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap();
    assert_ne!(g7, grant_hash(&other, Generation::new(7).unwrap(), &call));
    let pre = [b"fort/call/v1\x00".as_slice(), call.as_bytes()].concat();
    let expected: [u8; 32] = Sha256::digest(&pre).into();
    assert_eq!(call_hash(&call).as_bytes(), &expected);
}

#[test]
fn json_value_debug_hides_values() {
    let v = JsonValue::Object(vec![("k".into(), JsonValue::String("secret".into()))]);
    assert_eq!(format!("{v:?}"), "Object(1 members)");
    let call = McpToolCall {
        name: "t".into(),
        arguments: v,
    };
    assert!(!format!("{call:?}").contains("secret"));
}
