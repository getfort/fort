//! The interop vectors in `xtask/vectors/attest/` (made by `gen.py`, independent of this codec),
//! which the gate (M04c) and the relay (M12c) run too.

use serde_json::Value;
use zeroize::Zeroizing;

use super::{AttestKey, AttestKeys, Claims, Freshness, RequestView, Verified, sign, verify};
use crate::policy_ir::Sha256Digest;
use crate::time::TimestampMs;

/// One vector file, read at test time.
fn doc(name: &str) -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../xtask/vectors/attest/");
    let text = std::fs::read_to_string(format!("{path}{name}")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn key(doc: &Value, name: &str) -> AttestKey {
    let hex = doc["keys"][name].as_str().unwrap();
    let mut secret = [0u8; 32];
    for (i, b) in secret.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    AttestKey::new(Zeroizing::new(secret))
}

/// The cases tagged with `contract`; there is at least one.
fn tagged<'a>(doc: &'a Value, contract: &str) -> Vec<&'a Value> {
    let cases: Vec<&Value> = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| {
            c["contracts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|t| t == contract)
        })
        .collect();
    assert!(!cases.is_empty(), "no {contract} vectors");
    cases
}

/// What `verify` gave, in the vectors' words: `allow`, `handshake_denial` or the error's name.
fn outcome(got: &Result<Verified, super::AttestError>, case: &Value) -> String {
    match got {
        Ok(Verified::Allow(_)) => "allow".into(),
        Ok(Verified::HandshakeDenial(stamp)) => {
            let want = &case["stamp"];
            assert_eq!(stamp.rc.as_str(), want["rc"], "{}", case["name"]);
            assert_eq!(
                serde_json::to_value(&stamp.ids).unwrap(),
                want["ids"],
                "{}",
                case["name"]
            );
            "handshake_denial".into()
        }
        Err(e) => format!("{e:?}"),
    }
}

fn run_verify(contract: &str) {
    let doc = doc("verify.json");
    for case in tagged(&doc, contract) {
        let keys = AttestKeys {
            current: key(&doc, "K"),
            previous: case["previous"].as_str().map(|p| key(&doc, p)),
        };
        let r = &case["request"];
        let body: Sha256Digest = serde_json::from_value(r["body_sha256"].clone()).unwrap();
        let req = RequestView {
            method: r["method"].as_str().unwrap(),
            path: r["path"].as_str().unwrap(),
            query: r["query"].as_str().unwrap(),
            body_sha256: body,
        };
        let now = TimestampMs::from_millis(case["now_ms"].as_i64().unwrap());
        let header = case["header"].as_str().unwrap();
        let got = verify(&keys, header, &req, now, Freshness::default());
        assert_eq!(outcome(&got, case), case["expect"], "{}", case["name"]);
    }
}

fn run_sign(contract: &str) {
    let doc = doc("sign.json");
    for case in tagged(&doc, contract) {
        let k = key(&doc, case["key"].as_str().unwrap());
        // Claims the type cannot hold (an unknown `vd`) are refused before `sign` sees them.
        let got = match serde_json::from_value::<Claims>(case["claims"].clone()) {
            Ok(claims) => sign(&k, &claims).map_err(|e| format!("{e:?}")),
            Err(_) => Err("Malformed".to_owned()),
        };
        let want = &case["expect"];
        match (&got, want["header"].as_str()) {
            (Ok(a), Some(header)) => assert_eq!(a.header_value, header, "{}", case["name"]),
            (Err(e), None) => assert_eq!(e, &want["error"], "{}", case["name"]),
            _ => panic!("{}: got {got:?}, want {want}", case["name"]),
        }
    }
}

// contract: TLH-001 (tamper, swaps, stale and future stamps, wrong kid and malformed headers are
// refused; the −30 s and +5 s window edges pass)
#[test]
fn tlh_001_vectors() {
    run_verify("TLH-001");
    run_sign("TLH-001");
}

// contract: ENF-024 (deny stamps: one id, a batch, `null`, no agent; the shape errors are
// `Malformed` in both `sign` and `verify`)
#[test]
fn enf_024_attest_vectors() {
    run_verify("ENF-024");
    run_sign("ENF-024");
}

// contract: ENF-005 (verdict rules in the vectors: `ask` is refused, `rc`/`ids` only on a stamp)
#[test]
fn enf_005_attest_vectors() {
    run_verify("ENF-005");
    run_sign("ENF-005");
}
