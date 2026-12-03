use std::fmt::Write as _;

use fort_core::{AgentId, Generation};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

use super::*;
use crate::grant::{call_hash, grant_hash};
use crate::json;
use crate::limits::ParseLimits;

/// A vector file of this repository, read at test time.
fn vectors(path: &str) -> Value {
    let full = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(full).unwrap()).unwrap()
}

fn server_of(v: &Value) -> ServerRef {
    ServerRef {
        scheme: v["scheme"].as_str().unwrap().into(),
        host: v["host"].as_str().unwrap().into(),
        port: u16::try_from(v["port"].as_u64().unwrap()).unwrap(),
        path: v["path"].as_str().unwrap().into(),
    }
}

/// The `tools/call` in a vector body: `params.name` and `params.arguments` (absent → `{}`).
fn call_of(body: &str) -> McpToolCall {
    let JsonValue::Object(top) = json::parse(body.as_bytes(), &ParseLimits::default()).unwrap()
    else {
        panic!("not an object");
    };
    let member =
        |m: &[(String, JsonValue)], k: &str| m.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let Some(JsonValue::Object(params)) = member(&top, "params") else {
        panic!("no params");
    };
    let Some(JsonValue::String(name)) = member(&params, "name") else {
        panic!("no name");
    };
    let arguments = member(&params, "arguments").unwrap_or(JsonValue::Object(Vec::new()));
    McpToolCall { name, arguments }
}

fn grant_vectors() -> Value {
    vectors("xtask/vectors/canonical/grant_v1.json")
}

// contract: MCP-003 (JCS of {server, tool, arguments}, byte for byte; id and _meta excluded)
// contract: MCP-010 (`cargo xtask vectors` runs this on every CI platform)
#[test]
fn mcp_003_vectors() {
    let doc = grant_vectors();
    let server = server_of(&doc["common"]["server"]);
    let accept = doc["accept"].as_array().unwrap();
    assert_eq!(accept.len(), 12);
    let canonical =
        |v: &Value| canonical_call(&server, &call_of(v["body"].as_str().unwrap())).unwrap();
    for v in accept {
        let c = canonical(v);
        assert_eq!(c.as_str(), v["canonical"], "{}", v["id"]);
        if let Some(hex) = v["canonical_hex"].as_str() {
            let got: String = c.as_bytes().iter().fold(String::new(), |mut s, b| {
                write!(s, "{b:02x}").unwrap();
                s
            });
            assert_eq!(got, hex, "{}", v["id"]);
        }
    }
    // A new id, `params._meta` and whitespace or key order change nothing (V2, V2a, V3).
    let v1 = canonical(&accept[0]);
    for v in &accept[1..4] {
        assert_eq!(canonical(v), v1, "{}", v["id"]);
    }
    // The ledger's `call` vector (design/04 §7.1).
    let ledger = vectors("crates/fort-ledger/tests/vectors/led_001.json");
    let call = McpToolCall {
        name: "delete_namespace".into(),
        arguments: JsonValue::Object(vec![("namespace".into(), JsonValue::String("prod".into()))]),
    };
    let c = canonical_call(&server, &call).unwrap();
    assert_eq!(c.as_str(), ledger["call"]["jcs"]);
    assert_eq!(c.as_bytes().len(), 156);
    assert_eq!(call_hash(&c).to_string(), ledger["call"]["call_hash"]);
}

// contract: MCP-004 (design/02 §13.1 grant hashes, under the vector's agent and generation)
// contract: MCP-010 (`cargo xtask vectors` runs this on every CI platform)
#[test]
fn mcp_004_vectors() {
    let doc = grant_vectors();
    let common = &doc["common"];
    let server = server_of(&common["server"]);
    for v in doc["accept"].as_array().unwrap() {
        let agent: AgentId = v["agent_id"]
            .as_str()
            .unwrap_or(common["agent_id"].as_str().unwrap())
            .parse()
            .unwrap();
        let generation = v["generation"]
            .as_u64()
            .unwrap_or(common["generation"].as_u64().unwrap());
        let c = canonical_call(&server, &call_of(v["body"].as_str().unwrap())).unwrap();
        let hash = grant_hash(&agent, Generation::new(generation).unwrap(), &c);
        assert_eq!(hash.to_string(), v["grant_hash"], "{}", v["id"]);
    }
}

fn agent_ids() -> impl Strategy<Value = AgentId> {
    "[0-7][0-9A-HJKMNP-TV-Z]{25}".prop_map(|s| s.parse().unwrap())
}

// contract: MCP-004 (a grant for one agent or generation never matches another; fixed preimage)
proptest! {
    #[test]
    fn mcp_004_grant_hash_domain_separation(
        a in agent_ids(),
        b in agent_ids(),
        ga in 1..=Generation::MAX.get(),
        gb in 1..=Generation::MAX.get(),
        tool in "[a-z_]{1,12}",
    ) {
        let server = server_of(&grant_vectors()["common"]["server"]);
        let call = McpToolCall { name: tool, arguments: JsonValue::Object(Vec::new()) };
        let c = canonical_call(&server, &call).unwrap();
        let (gen_a, gen_b) = (Generation::new(ga).unwrap(), Generation::new(gb).unwrap());
        let (ha, hb) = (grant_hash(&a, gen_a, &c), grant_hash(&b, gen_b, &c));
        prop_assert_eq!(ha == hb, a == b && ga == gb);
        let mut pre = b"fort/grant/v1\0".to_vec();
        pre.extend_from_slice(a.to_string().as_bytes());
        pre.push(0);
        pre.extend_from_slice(&ga.to_be_bytes());
        pre.extend_from_slice(c.as_bytes());
        let want: [u8; 32] = Sha256::digest(&pre).into();
        prop_assert_eq!(ha.as_bytes(), &want);
    }
}

// contract: MCP-002 (the server comes from the request target, never from the body)
#[test]
fn mcp_002_server_from_target() {
    let base = ServerRef {
        scheme: "http".into(),
        host: "host.openshell.internal".into(),
        port: 7450,
        path: "/tools/ops/mcp".into(),
    };
    let call = call_of(
        r#"{"params":{"name":"t","arguments":{"server":{"host":"evil","port":1,"path":"/","scheme":"https"}}}}"#,
    );
    let c = canonical_call(&base, &call).unwrap();
    // The body's `server` stays an argument; the canonical server is the target's.
    assert!(
        c.as_str()
            .starts_with(r#"{"arguments":{"server":{"host":"evil""#),
        "{}",
        c.as_str()
    );
    assert!(c.as_str().contains(r#""server":{"host":"host.openshell.internal","path":"/tools/ops/mcp","port":7450,"scheme":"http"}"#));
    let agent: AgentId = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap();
    let generation = Generation::new(3).unwrap();
    let others = [
        ServerRef {
            host: "other.internal".into(),
            ..base.clone()
        },
        ServerRef {
            port: 7451,
            ..base.clone()
        },
        ServerRef {
            path: "/tools/db/mcp".into(),
            ..base.clone()
        },
        ServerRef {
            scheme: "https".into(),
            ..base.clone()
        },
    ];
    for other in &others {
        let o = canonical_call(other, &call).unwrap();
        assert_ne!(o, c, "{other:?}");
        assert_ne!(
            grant_hash(&agent, generation, &o),
            grant_hash(&agent, generation, &c)
        );
    }
    // Host and scheme are case-insensitive in a target.
    let upper = ServerRef {
        host: "HOST.OpenShell.Internal".into(),
        scheme: "HTTP".into(),
        ..base.clone()
    };
    assert_eq!(canonical_call(&upper, &call).unwrap(), c);
}

// contract: MCP-007 (R1, R3: numbers above 2^53 − 1 never reach canonicalisation; and the other
// JSON-level rejections of design/02 §13.1)
// contract: MCP-010 (`cargo xtask vectors` runs this on every CI platform)
#[test]
fn mcp_007_reject_vectors() {
    let doc = grant_vectors();
    for v in doc["reject"].as_array().unwrap() {
        let hex = v["body_hex"].as_str().unwrap();
        let body: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let err = json::parse(&body, &ParseLimits::default()).unwrap_err();
        assert_eq!(
            format!("{err:?}"),
            v["error"].as_str().unwrap(),
            "{}",
            v["id"]
        );
    }
}

#[test]
fn canonical_refuses_unrepresentable_numbers() {
    let server = server_of(&grant_vectors()["common"]["server"]);
    let with = |n: f64| McpToolCall {
        name: "t".into(),
        arguments: JsonValue::Object(vec![("n".into(), JsonValue::Number(n))]),
    };
    assert_eq!(
        canonical_call(&server, &with(f64::NAN)),
        Err(ParseError::NonFiniteNumber)
    );
    assert_eq!(
        canonical_call(&server, &with(1e300)),
        Err(ParseError::NumberOutOfRange)
    );
    assert!(canonical_call(&server, &with(9_007_199_254_740_991.0)).is_ok());
}

/// Bounded JSON values: integers and doubles within ±2^53, strings, and nested arrays and
/// objects with unique lowercase keys (so no key pair collides even ignoring case).
fn arb_value() -> impl Strategy<Value = JsonValue> {
    let leaf = prop_oneof![
        Just(JsonValue::Null),
        any::<bool>().prop_map(JsonValue::Bool),
        any::<i32>().prop_map(|i| JsonValue::Number(f64::from(i))),
        (-1e15..1e15_f64).prop_map(JsonValue::Number),
        "\\PC{0,8}".prop_map(JsonValue::String),
    ];
    leaf.prop_recursive(3, 32, 5, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..5).prop_map(JsonValue::Array),
            prop::collection::btree_map("[a-z0-9_]{0,6}", inner, 0..5)
                .prop_map(|m| JsonValue::Object(m.into_iter().collect())),
        ]
    })
}

/// `v` with every object's members in key order (arrays keep theirs).
fn sorted(v: &JsonValue) -> JsonValue {
    match v {
        JsonValue::Array(items) => JsonValue::Array(items.iter().map(sorted).collect()),
        JsonValue::Object(members) => {
            let mut m: Vec<(String, JsonValue)> = members
                .iter()
                .map(|(k, v)| (k.clone(), sorted(v)))
                .collect();
            m.sort_by(|a, b| a.0.cmp(&b.0));
            JsonValue::Object(m)
        }
        other => other.clone(),
    }
}

/// `v` with every object's members in reverse order.
fn reversed(v: &JsonValue) -> JsonValue {
    match v {
        JsonValue::Array(items) => JsonValue::Array(items.iter().map(reversed).collect()),
        JsonValue::Object(members) => JsonValue::Object(
            members
                .iter()
                .rev()
                .map(|(k, v)| (k.clone(), reversed(v)))
                .collect(),
        ),
        other => other.clone(),
    }
}

// contract: MCP-003 (canonicalisation: one byte form per call, whatever the member order; the
// bytes parse back to the same arguments, array order and values kept; and are stable)
proptest! {
    #[test]
    fn mcp_003_canonical_properties(
        args in prop::collection::btree_map("[a-z0-9_]{0,6}", arb_value(), 0..6),
        tool in "[a-z_.]{1,12}",
    ) {
        let server = server_of(&grant_vectors()["common"]["server"]);
        let arguments = JsonValue::Object(args.into_iter().collect());
        let call = McpToolCall { name: tool.clone(), arguments: arguments.clone() };
        let c = canonical_call(&server, &call).unwrap();
        // Member order does not matter.
        let flipped = McpToolCall { name: tool.clone(), arguments: reversed(&arguments) };
        prop_assert_eq!(canonical_call(&server, &flipped).unwrap(), c.clone());
        // The bytes are strict JSON holding the same tool and arguments.
        let parsed = parse_back(&c);
        prop_assert_eq!(&parsed.name, &tool);
        prop_assert_eq!(sorted(&parsed.arguments), sorted(&arguments));
        // Canonicalising the parsed form gives the same bytes again.
        prop_assert_eq!(canonical_call(&server, &parsed).unwrap(), c);
    }
}

/// The `tool` and `arguments` of canonical bytes, through the strict parser.
fn parse_back(c: &CanonicalCall) -> McpToolCall {
    let JsonValue::Object(top) = json::parse(c.as_bytes(), &ParseLimits::default()).unwrap() else {
        panic!("canonical bytes are not an object");
    };
    let mut name = None;
    let mut arguments = None;
    for (k, v) in top {
        match (k.as_str(), v) {
            ("tool", JsonValue::String(t)) => name = Some(t),
            ("arguments", a) => arguments = Some(a),
            _ => {}
        }
    }
    McpToolCall {
        name: name.unwrap(),
        arguments: arguments.unwrap(),
    }
}
