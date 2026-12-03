//! `sign` refuses claims that its JCS encoding would change (design/02 §7.1): RFC 8785 writes
//! every number as a double, so an integer beyond ±2^53 would be rounded and an integral float
//! would read back as an integer.

use super::{VECTOR_NOW, deny_claims, vector_claims, vector_key, vector_keys, vector_request};
use crate::attest::{AttestError, Claims, Freshness, JsonRpcIds, RpcId, Verified, sign, verify};

/// 2^53: a double holds every integer up to it exactly, but not 2^53 + 1.
const EXACT: i64 = 9_007_199_254_740_992;

fn signs(claims: &Claims) -> Result<String, AttestError> {
    sign(&vector_key(), claims).map(|a| a.header_value)
}

// contract: ENF-024 (a deny stamp carries the exact request ids, or is not signed)
#[test]
fn enf_024_sign_refuses_rounded_integers() {
    let refused = [
        deny_claims(JsonRpcIds::One(RpcId::Int(EXACT + 1))),
        deny_claims(JsonRpcIds::Batch(vec![
            RpcId::Int(1),
            RpcId::Int(-(EXACT + 1)),
        ])),
        deny_claims(JsonRpcIds::One(RpcId::Int(i64::MAX))),
        {
            let mut c = vector_claims();
            c.ts = EXACT + 1;
            c
        },
    ];
    for claims in &refused {
        assert_eq!(signs(claims), Err(AttestError::Malformed), "{claims:?}");
    }

    // 2^53 is exact as a double: it signs, and verify hands back that very id.
    let claims = deny_claims(JsonRpcIds::One(RpcId::Int(EXACT)));
    let header = signs(&claims).unwrap();
    let got = verify(
        &vector_keys(),
        &header,
        &vector_request(&claims),
        VECTOR_NOW,
        Freshness::default(),
    )
    .unwrap();
    let Verified::HandshakeDenial(stamp) = got else {
        panic!("{got:?}");
    };
    assert_eq!(stamp.ids, JsonRpcIds::One(RpcId::Int(EXACT)));
}

#[test]
fn sign_refuses_numbers_jcs_rounds() {
    let with_x = |n: serde_json::Value| {
        let mut c = vector_claims();
        c.x = Some(serde_json::Map::from_iter([(
            "a2a".to_owned(),
            serde_json::json!({ "n": n }),
        )]));
        c
    };
    for n in [
        serde_json::json!(9_007_199_254_740_993_u64),
        serde_json::json!(1.0),
        serde_json::json!(-0.0),
    ] {
        assert_eq!(
            signs(&with_x(n.clone())),
            Err(AttestError::Malformed),
            "{n}"
        );
    }
    // A float JCS writes exactly still signs: the check refuses changes, not floats.
    assert!(signs(&with_x(serde_json::json!(1.5))).is_ok());
}
