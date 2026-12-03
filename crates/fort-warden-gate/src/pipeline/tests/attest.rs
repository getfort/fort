use fort_core::attest::{AttestError, AttestKey, AttestKeys, JsonRpcIds, Verified};
use fort_core::gate::{GateDecision, HttpMethod, ToolCallGate};
use fort_core::policy_ir::Sha256Digest;
use fort_core::{AgentId, DecisionId, Generation, ReasonCode, SandboxId, TimestampMs};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::support::{World, call, last_decision, post, restart};
use crate::attest::Stamp;
use crate::test_support::{agent, generation, sandbox};

// contract: ENF-005
// contract: TLH-001
#[tokio::test]
async fn enf_005_attest_on_allow_only() {
    let w = World::new().await;
    // An allow carries a stamp the relay verifies, bound to this decision, sandbox and agent.
    let r = post(1, &call("list_deployments", "{}"));
    let GateDecision::Allow { stamp: Some(stamp) } = w.gate.evaluate(r.clone()).await else {
        panic!("not a stamped allow");
    };
    let Ok(Verified::Allow(claims)) = w.verify(&r, &stamp) else {
        panic!("not an allow stamp");
    };
    let (_, decided) = last_decision(&w);
    assert_eq!(claims.did, decided.decision_id);
    assert_eq!(claims.sid, sandbox(1));
    assert_eq!((claims.aid, claims.generation), (agent(), generation(1)));
    // The stamp is bound to the request: another body is a mismatch at the relay.
    let mut other = r.clone();
    other.body = call("list_deployments", r#"{"a":1}"#).into_bytes();
    assert_eq!(w.verify(&other, &stamp), Err(AttestError::Mismatch));
    // A deny and an ask carry none: neither is an allow.
    let delete = post(
        1,
        &call("delete_pod", r#"{"name":"a","namespace":"checkout"}"#),
    );
    let denied = w.gate.evaluate(delete).await;
    assert!(matches!(denied, GateDecision::Deny { .. }), "{denied:?}");
    let asked = w.gate.evaluate(post(1, &restart("api"))).await;
    assert!(matches!(asked, GateDecision::Ask { .. }), "{asked:?}");
}

/// The design/02 §7.3 body, whose SHA-256 is every vector's `bh`.
const VECTOR_BODY: &str = r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"restart_deployment","arguments":{"namespace":"payments","deployment":"api","env":"staging"}}}"#;

/// A 32-byte key from its hex text.
fn key(hex: &str) -> [u8; 32] {
    let byte = |i: usize| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    std::array::from_fn(byte)
}

// contract: ENF-005
// contract: ENF-024
#[test]
fn attest_interop_vectors_gate_side() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../xtask/vectors/attest/sign.json"
    );
    let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let keys = &file["keys"];
    let mut checked = 0;
    for case in file["cases"].as_array().unwrap() {
        let c = &case["claims"];
        let vd = c["vd"].as_str().unwrap();
        // The gate signs allows and deny stamps from a request; the other cases are claims the
        // gate cannot make, which `fort-core` covers.
        let over = case["name"] == "over_2048_bytes";
        if case["key"] != "K" || !(case["expect"]["header"].is_string() || over) {
            continue;
        }
        let mut r = post(1, VECTOR_BODY);
        let bh = Sha256Digest::from_bytes(Sha256::digest(VECTOR_BODY).into());
        assert_eq!(bh.to_string(), c["bh"].as_str().unwrap());
        r.sandbox_id = SandboxId::new(c["sid"].as_str().unwrap()).unwrap();
        r.target.method = HttpMethod::from_wire(c["m"].as_str().unwrap());
        r.target.path = c["p"].as_str().unwrap().into();
        r.target.query = c["q"].as_str().unwrap().into();
        let keys = AttestKeys {
            current: AttestKey::new(key(keys["K"].as_str().unwrap()).into()),
            previous: None,
        };
        let stamp = Stamp {
            keys: &keys,
            now: TimestampMs::from_millis(c["ts"].as_i64().unwrap() * 1000),
            did: c["did"].as_str().unwrap().parse::<DecisionId>().unwrap(),
            r: &r,
        };
        let who = c["aid"].as_str().map(|a| {
            let g = Generation::new(c["gen"].as_u64().unwrap()).unwrap();
            (a.parse::<AgentId>().unwrap(), g)
        });
        let made = if vd == "allow" {
            let (a, g) = who.unwrap();
            stamp.allow(a, g)
        } else {
            let rc: ReasonCode = c["rc"].as_str().unwrap().parse().unwrap();
            let ids: JsonRpcIds = serde_json::from_value(c["ids"].clone()).unwrap();
            stamp.deny(who, rc, ids)
        };
        match case["expect"]["header"].as_str() {
            Some(want) => assert_eq!(made.unwrap().header_value, want, "{}", case["name"]),
            None => assert!(made.is_err(), "{}", case["name"]),
        }
        checked += 1;
    }
    assert!(checked >= 6, "only {checked} vectors apply");
}
