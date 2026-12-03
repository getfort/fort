use std::time::Duration;

use zeroize::Zeroizing;

use super::{
    AllowClaims, AttestError, AttestKey, AttestKeys, ClaimVerdict, Claims, DenyStamp, Freshness,
    JsonRpcIds, RequestView, RpcId, Verified, check_claims, sign, verify,
};
use crate::reason::{ReasonCode, codes};
use crate::time::TimestampMs;

fn vector_key() -> AttestKey {
    let mut secret = [0u8; 32];
    for (i, b) in secret.iter_mut().enumerate() {
        *b = u8::try_from(i).unwrap();
    }
    AttestKey::new(Zeroizing::new(secret))
}

/// The design/02 §7.3 claims.
fn vector_claims() -> Claims {
    serde_json::from_str(
        r#"{"aid":"01JB8Z5Q3W4X6Y7Z8A9BCDEFGH","bh":"aef0ac23bdb1cfcc3091d6132210885212f2ae1b98337bd473f41183cc103f12","did":"01JBA0000000000000000000AT","gen":3,"kid":"ccf3e4034b96b7d8","m":"POST","p":"/tools/ops/mcp","q":"","sid":"5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90","ts":1792656000,"v":1,"vd":"allow"}"#,
    )
    .unwrap()
}

#[test]
fn attest_kid_matches_design_vector() {
    assert_eq!(vector_key().kid(), "ccf3e4034b96b7d8");
}

#[test]
fn attest_key_debug_hides_secret() {
    assert_eq!(
        format!("{:?}", vector_key()),
        r#"AttestKey { kid: "ccf3e4034b96b7d8", secret: "[redacted]" }"#
    );
    // The codec reads the secret it was given.
    assert_eq!(vector_key().secret()[31], 31);
    assert_eq!(AttestKey::new(Zeroizing::new([9; 32])).secret(), &[9; 32]);
}

#[test]
fn attest_keys_lookup_by_kid() {
    let previous_kid = AttestKey::new(Zeroizing::new([7; 32])).kid().to_owned();
    let keys = AttestKeys {
        current: vector_key(),
        previous: Some(AttestKey::new(Zeroizing::new([7; 32]))),
    };
    assert_eq!(
        keys.by_kid("ccf3e4034b96b7d8").unwrap().kid(),
        "ccf3e4034b96b7d8"
    );
    assert_eq!(keys.by_kid(&previous_kid).unwrap().kid(), previous_kid);
    assert!(keys.by_kid("0000000000000000").is_none());
    let alone = AttestKeys {
        current: vector_key(),
        previous: None,
    };
    assert!(alone.by_kid(&previous_kid).is_none());
}

#[test]
fn attest_claims_round_trip_and_reject_unknown() {
    let claims = vector_claims();
    assert_eq!(claims.vd, ClaimVerdict::Allow);
    assert_eq!(claims.x, None);
    let json = serde_json::to_string(&claims).unwrap();
    assert!(!json.contains("\"x\""));
    assert_eq!(serde_json::from_str::<Claims>(&json).unwrap(), claims);
    let extra = json.replacen('{', r#"{"zz":1,"#, 1);
    assert!(serde_json::from_str::<Claims>(&extra).is_err());
}

fn vector_keys() -> AttestKeys {
    AttestKeys {
        current: vector_key(),
        previous: None,
    }
}

#[test]
fn attest_design_vector() {
    // design/02 §7.3, byte for byte, and back.
    let claims = vector_claims();
    let header = sign(&vector_key(), &claims).unwrap().header_value;
    assert_eq!(header, VECTOR_HEADER);
    let got = verify(
        &vector_keys(),
        &header,
        &vector_request(&claims),
        VECTOR_NOW,
        Freshness::default(),
    );
    assert!(matches!(got, Ok(Verified::Allow(_))), "{got:?}");
}

// contract: ENF-005 (what `sign` stamps, `verify` accepts as the same allow or deny stamp)
#[test]
fn enf_005_attest_roundtrip() {
    let keys = vector_keys();
    let round_trip = |c: &Claims| {
        let header = sign(&keys.current, c).unwrap().header_value;
        verify(
            &keys,
            &header,
            &vector_request(c),
            VECTOR_NOW,
            Freshness::default(),
        )
    };
    let mut allow = vector_claims();
    allow.x = Some(serde_json::Map::from_iter([(
        "a2a".to_owned(),
        serde_json::json!({"depth": 1}),
    )]));
    let Ok(Verified::Allow(a)) = round_trip(&allow) else {
        panic!("allow did not round-trip");
    };
    assert_eq!(
        (a.did, a.aid, a.x),
        (allow.did, allow.aid.unwrap(), allow.x.clone())
    );
    let stamp = deny_claims(JsonRpcIds::Batch(vec![
        RpcId::Int(1),
        RpcId::Str("b".into()),
    ]));
    let Ok(Verified::HandshakeDenial(d)) = round_trip(&stamp) else {
        panic!("stamp did not round-trip");
    };
    assert_eq!((d.rc, d.ids), (stamp.rc.unwrap(), stamp.ids.unwrap()));
}

// contract: ENF-005 (`rc` only with deny, deny only with `rc` and `ids`; `ask` is never signed)
#[test]
fn enf_005_deny_claims_need_rc() {
    let key = vector_key();
    let mut no_rc = deny_claims(JsonRpcIds::Null);
    no_rc.rc = None;
    let mut no_ids = deny_claims(JsonRpcIds::Null);
    no_ids.ids = None;
    let mut allow_rc = vector_claims();
    allow_rc.rc = Some(codes::STOP_AGENT);
    for c in [no_rc, no_ids, allow_rc] {
        assert_eq!(sign(&key, &c), Err(AttestError::Malformed), "{c:?}");
    }
    let mut ask = vector_claims();
    ask.vd = ClaimVerdict::Ask;
    assert_eq!(sign(&key, &ask), Err(AttestError::VerdictNotAllow));
    assert!(sign(&key, &deny_claims(JsonRpcIds::Null)).is_ok());
}

#[test]
fn claims_debug_hides_query() {
    let mut claims = vector_claims();
    claims.q = "token=s3cret".into();
    let shown = format!("{claims:?}");
    assert!(!shown.contains("s3cret"), "{shown}");
    assert!(
        shown.starts_with("Claims { v: 1, kid: \"ccf3e4034b96b7d8\", "),
        "{shown}"
    );
    assert!(shown.contains(", q_len: 12, "), "{shown}");
    assert!(
        shown.ends_with(", vd: Allow, rc: None, ids: None, x_keys: None }"),
        "{shown}"
    );
}

fn vector_request(claims: &Claims) -> RequestView<'static> {
    RequestView {
        method: "POST",
        path: "/tools/ops/mcp",
        query: "",
        body_sha256: claims.bh,
    }
}

/// `ts` of the design/02 §7.3 claims, in milliseconds.
const VECTOR_NOW: TimestampMs = TimestampMs::from_millis(1_792_656_000_000);

// design/02 §7.2 steps 5–7 on decoded, authenticated claims.
#[test]
fn check_claims_accepts_the_vector() {
    let claims = vector_claims();
    let req = vector_request(&claims);
    let got = check_claims(&claims, &req, VECTOR_NOW, Freshness::default()).unwrap();
    let Verified::Allow(allow) = &got else {
        panic!("{got:?}");
    };
    assert_eq!(
        *allow,
        AllowClaims {
            did: claims.did,
            ts: claims.ts,
            sid: claims.sid.clone(),
            aid: claims.aid.unwrap(),
            generation: claims.generation.unwrap(),
            x: None,
        }
    );
    assert_eq!((got.did(), got.ts()), (&claims.did, 1_792_656_000));
}

// contract: TLH-001 (only an allow or a well-formed deny stamp verifies; `ask` never does)
#[test]
fn check_claims_rejects_ask_and_a_bare_deny() {
    let mut claims = vector_claims();
    claims.vd = ClaimVerdict::Ask;
    let check = |c: &Claims| check_claims(c, &vector_request(c), VECTOR_NOW, Freshness::default());
    assert_eq!(check(&claims), Err(AttestError::VerdictNotAllow));
    // A deny without `rc` and `ids` is not a deny stamp.
    claims.vd = ClaimVerdict::Deny;
    assert_eq!(check(&claims), Err(AttestError::Malformed));
}

#[test]
fn check_claims_rejects_a_request_mismatch() {
    let claims = vector_claims();
    let base = vector_request(&claims);
    let mut other_body = *claims.bh.as_bytes();
    other_body[0] ^= 1;
    let cases = [
        RequestView {
            method: "GET",
            ..base
        },
        RequestView {
            path: "/tools/db/mcp",
            ..base
        },
        RequestView {
            query: "a=1",
            ..base
        },
        RequestView {
            body_sha256: crate::policy_ir::Sha256Digest::from_bytes(other_body),
            ..base
        },
    ];
    for req in cases {
        assert_eq!(
            check_claims(&claims, &req, VECTOR_NOW, Freshness::default()),
            Err(AttestError::Mismatch),
            "{req:?}"
        );
    }
}

#[test]
fn check_claims_rejects_stale_claims() {
    let claims = vector_claims();
    let req = vector_request(&claims);
    let at = |secs: i64| TimestampMs::from_millis((claims.ts + secs) * 1000);
    let check = |now| check_claims(&claims, &req, now, Freshness::default());
    // `now − 30 s ≤ ts ≤ now + 5 s`, in whole seconds of `now`.
    assert!(check(at(30)).is_ok());
    assert!(check(TimestampMs::from_millis((claims.ts + 30) * 1000 + 999)).is_ok());
    assert_eq!(check(at(31)), Err(AttestError::Stale));
    assert!(check(at(-5)).is_ok());
    assert_eq!(check(at(-6)), Err(AttestError::Stale));
}

#[test]
fn freshness_window_edges_and_extremes() {
    let window = Freshness::default();
    let now = TimestampMs::from_millis(-1);
    // −1 ms is second −1 (div_euclid), not second 0.
    assert!(window.accepts(-31, now));
    assert!(!window.accepts(-32, now));
    assert!(window.accepts(4, now));
    assert!(!window.accepts(5, now));
    for ts in [i64::MIN, i64::MAX] {
        assert!(!window.accepts(ts, TimestampMs::EPOCH), "{ts}");
    }
    let wide = Freshness {
        max_past: Duration::MAX,
        max_future: Duration::MAX,
    };
    assert!(wide.accepts(0, TimestampMs::from_millis(i64::MAX)));
    assert!(wide.accepts(i64::MIN, TimestampMs::EPOCH));
    assert!(wide.accepts(i64::MAX, TimestampMs::from_millis(i64::MIN)));
}

/// A header for `claims` with a valid MAC (design/02 §7.1), built without `sign`, which
/// refuses `ask` and malformed claims.
fn header_for(key: &AttestKey, claims: &Claims) -> String {
    use base64::Engine as _;
    use hmac::{KeyInit, Mac};
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let claims_b64 = b64.encode(serde_jcs::to_vec(claims).unwrap());
    let mut mac = hmac::Hmac::<sha2::Sha256>::new_from_slice(key.secret()).unwrap();
    mac.update(b"fort/attest/v1.");
    mac.update(claims_b64.as_bytes());
    format!(
        "v1.{claims_b64}.{}",
        b64.encode(mac.finalize().into_bytes())
    )
}

/// The design/02 §7.3 header.
const VECTOR_HEADER: &str = "v1.eyJhaWQiOiIwMUpCOFo1UTNXNFg2WTdaOEE5QkNERUZHSCIsImJoIjoiYWVmMGFjMjNiZGIxY2ZjYzMwOTFkNjEzMjIxMDg4NTIxMmYyYWUxYjk4MzM3YmQ0NzNmNDExODNjYzEwM2YxMiIsImRpZCI6IjAxSkJBMDAwMDAwMDAwMDAwMDAwMDAwMEFUIiwiZ2VuIjozLCJraWQiOiJjY2YzZTQwMzRiOTZiN2Q4IiwibSI6IlBPU1QiLCJwIjoiL3Rvb2xzL29wcy9tY3AiLCJxIjoiIiwic2lkIjoiNWYwYzJhOWUtNmIxZC00YzNlLTlhN2YtMmQ4ZTFiNGM2YTkwIiwidHMiOjE3OTI2NTYwMDAsInYiOjEsInZkIjoiYWxsb3cifQ.JAkw4pq_WkRBxbFStwBlDM9a0RAv_GOfcpkYTCdiUJE";

// A correctly MACed `ask` header never verifies, and neither does a `deny` without the stamp's
// fields (design/02 §7.2 steps 2 and 7), in `check_claims` and in `verify` itself.
// contract: TLH-001
#[test]
fn verify_never_accepts_a_reserved_verdict() {
    assert_eq!(header_for(&vector_key(), &vector_claims()), VECTOR_HEADER);
    let keys = AttestKeys {
        current: vector_key(),
        previous: None,
    };
    for (vd, want) in [
        (ClaimVerdict::Ask, AttestError::VerdictNotAllow),
        (ClaimVerdict::Deny, AttestError::Malformed),
    ] {
        let mut claims = vector_claims();
        claims.vd = vd;
        let header = header_for(&keys.current, &claims);
        assert_eq!(
            check_claims(
                &claims,
                &vector_request(&claims),
                VECTOR_NOW,
                Freshness::default()
            ),
            Err(want)
        );
        let got = verify(
            &keys,
            &header,
            &vector_request(&claims),
            VECTOR_NOW,
            Freshness::default(),
        );
        assert_eq!(got, Err(want), "{vd:?}");
    }
}

/// A deny stamp for the design/02 §7.3 request: `rc` and `ids`, and the vector's `aid`/`gen`.
fn deny_claims(ids: JsonRpcIds) -> Claims {
    let mut c = vector_claims();
    c.vd = ClaimVerdict::Deny;
    c.rc = Some(codes::STOP_AGENT);
    c.ids = Some(ids);
    c
}

// contract: ENF-024 (`"ids": null` is `Some(Null)`, distinct from absent; `aid`/`gen` may be absent)
#[test]
fn enf_024_claims_shape() {
    let base = r#"{"bh":"aef0ac23bdb1cfcc3091d6132210885212f2ae1b98337bd473f41183cc103f12","did":"01JBA0000000000000000000AT","kid":"ccf3e4034b96b7d8","m":"POST","p":"/tools/ops/mcp","q":"","rc":"arc_stop_agent","sid":"5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90","ts":1792656000,"v":1,"vd":"deny""#;
    let parse = |tail: &str| serde_json::from_str::<Claims>(&format!("{base}{tail}}}")).unwrap();
    let null = parse(r#","ids":null"#);
    assert_eq!(null.ids, Some(JsonRpcIds::Null));
    assert_eq!((null.aid, null.generation), (None, None));
    assert_eq!(null.check_shape(), Ok(()));
    assert_eq!(parse("").ids, None);
    assert_eq!(
        parse(r#","ids":7"#).ids,
        Some(JsonRpcIds::One(RpcId::Int(7)))
    );
    assert_eq!(
        parse(r#","ids":["a",2]"#).ids,
        Some(JsonRpcIds::Batch(vec![
            RpcId::Str("a".into()),
            RpcId::Int(2)
        ]))
    );
    // Serialisation keeps the distinction: `null` is written, an absent claim is not.
    let json = serde_json::to_string(&null).unwrap();
    assert!(
        json.contains(r#""ids":null"#) && !json.contains("\"aid\""),
        "{json}"
    );
    assert_eq!(serde_json::from_str::<Claims>(&json).unwrap(), null);
    assert!(
        !serde_json::to_string(&vector_claims())
            .unwrap()
            .contains("ids")
    );
    // A fractional id or an object is no `RpcId`.
    for bad in [r#","ids":1.5"#, r#","ids":{"a":1}"#] {
        assert!(
            serde_json::from_str::<Claims>(&format!("{base}{bad}}}")).is_err(),
            "{bad}"
        );
    }
}

// contract: ENF-005 (rc and ids only with deny, deny only with both, allow only with aid and gen)
// contract: ENF-024 (codec half: the claims-shape rules are `Malformed`)
#[test]
fn enf_024_shape_rules() {
    let ok = deny_claims(JsonRpcIds::One(RpcId::Int(7)));
    assert_eq!(ok.check_shape(), Ok(()));
    assert_eq!(vector_claims().check_shape(), Ok(()));
    let mut bad: Vec<(&str, Claims)> = Vec::new();
    let mut push = |what, f: &dyn Fn(&mut Claims)| {
        let mut c = ok.clone();
        f(&mut c);
        bad.push((what, c));
    };
    push("deny without rc", &|c| c.rc = None);
    push("deny without ids", &|c| c.ids = None);
    push("deny with an empty batch", &|c| {
        c.ids = Some(JsonRpcIds::Batch(Vec::new()));
    });
    push("deny with an ask code", &|c| {
        c.rc = Some(ReasonCode::new("arc_ask_01jbb3x7k2m9q4r8s6t0v1w2y3").unwrap());
    });
    push("deny with x", &|c| c.x = Some(serde_json::Map::new()));
    push("deny with aid but no gen", &|c| c.generation = None);
    push("deny with gen but no aid", &|c| c.aid = None);
    push("allow with rc and ids", &|c| c.vd = ClaimVerdict::Allow);
    push("allow with rc", &|c| {
        c.vd = ClaimVerdict::Allow;
        c.ids = None;
    });
    push("allow with ids", &|c| {
        c.vd = ClaimVerdict::Allow;
        c.rc = None;
    });
    push("allow without aid and gen", &|c| {
        c.vd = ClaimVerdict::Allow;
        c.rc = None;
        c.ids = None;
        c.aid = None;
        c.generation = None;
    });
    push("version 2", &|c| c.v = 2);
    for (what, c) in &bad {
        assert_eq!(c.check_shape(), Err(AttestError::Malformed), "{what}");
        let req = vector_request(c);
        assert_eq!(
            check_claims(c, &req, VECTOR_NOW, Freshness::default()),
            Err(AttestError::Malformed),
            "{what}"
        );
    }
    // An unknown verdict never decodes.
    let json = serde_json::to_string(&ok)
        .unwrap()
        .replace("\"deny\"", "\"block\"");
    assert!(serde_json::from_str::<Claims>(&json).is_err());
}

// contract: ENF-024 (a well-formed stamp verifies as a handshake denial, never as an allow)
#[test]
fn check_claims_returns_a_deny_stamp() {
    for ids in [
        JsonRpcIds::One(RpcId::Str("init-1".into())),
        JsonRpcIds::Batch(vec![RpcId::Int(1), RpcId::Int(2)]),
        JsonRpcIds::Null,
    ] {
        let mut claims = deny_claims(ids.clone());
        // A sandbox the gate does not know: no agent, no generation.
        claims.aid = None;
        claims.generation = None;
        let req = vector_request(&claims);
        let got = check_claims(&claims, &req, VECTOR_NOW, Freshness::default());
        assert_eq!(
            got,
            Ok(Verified::HandshakeDenial(DenyStamp {
                did: claims.did,
                ts: claims.ts,
                sid: claims.sid.clone(),
                rc: codes::STOP_AGENT,
                ids,
            }))
        );
    }
    // Freshness and the request binding apply to stamps as to allows.
    let claims = deny_claims(JsonRpcIds::Null);
    let other = RequestView {
        path: "/tools/db/mcp",
        ..vector_request(&claims)
    };
    let check = |req: &RequestView<'_>, now| check_claims(&claims, req, now, Freshness::default());
    assert_eq!(check(&other, VECTOR_NOW), Err(AttestError::Mismatch));
    let late = TimestampMs::from_millis((claims.ts + 31) * 1000);
    assert_eq!(
        check(&vector_request(&claims), late),
        Err(AttestError::Stale)
    );
}

#[test]
fn allow_claims_debug_hides_extensions() {
    let mut x = serde_json::Map::new();
    x.insert("a2a".into(), serde_json::json!({"token": "s3cret"}));
    let mut claims = vector_claims();
    claims.x = Some(x);
    let Ok(Verified::Allow(allow)) = check_claims(
        &claims,
        &vector_request(&claims),
        VECTOR_NOW,
        Freshness::default(),
    ) else {
        panic!("not an allow");
    };
    let shown = format!("{allow:?}");
    assert!(
        !shown.contains("s3cret") && shown.ends_with("x_keys: Some(1) }"),
        "{shown}"
    );
}

// sign refuses claims its JCS encoding would change (ENF-024).
#[path = "attest_round_trip_tests.rs"]
mod round_trip;
