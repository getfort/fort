use fort_openshell::interceptor::InstanceRole::{self, Audit, Validate};
use fort_testkit::gateway::{MockGateway, Phase, principal};
use fort_testkit::supervisor::{Claims, TokenMinter};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};

use crate::support::{Harness, KID, NOW, PINNED, Script};

const IAT: i64 = NOW.as_millis() / 1000;
const NONE_HEADER: &str =
    "eyJhbGciOiJub25lIiwidHlwIjoib3BlbnNoZWxsLWV4dCtqd3QiLCJraWQiOiJkZmRkNTNlYWEzNWNmYzkxIn0";

/// A valid token for `role`, with `sets` changed.
fn bent(gw: &MockGateway, role: InstanceRole, sets: &[(&str, Value)]) -> Claims {
    let mut c = Claims::interceptor(NOW, &role.audience(&gw.cfg));
    for (k, v) in sets {
        c.set(k, v.clone());
    }
    c
}

/// Tokens each refused for one check, on `role`'s socket.
fn refused(gw: &MockGateway, role: InstanceRole) -> Vec<(&'static str, Option<String>)> {
    let other = match role {
        Validate => Audit,
        Audit => Validate,
    };
    let sign = |c: &Claims| Some(gw.sign(c).unwrap());
    let claims = |sets: &[(&str, Value)]| sign(&bent(gw, role, sets));
    let body = bent(gw, role, &[]).body;
    let encode = |alg: Algorithm, key: &EncodingKey, typ: &str| {
        let mut h = Header::new(alg);
        h.typ = Some(typ.into());
        h.kid = Some(KID.into());
        Some(jsonwebtoken::encode(&h, &body, key).unwrap())
    };
    let hs = EncodingKey::from_secret(b"not-the-key");
    let forger = TokenMinter::new(KID).unwrap();
    let forgery = forger
        .sign(&bent(gw, role, &[]).header(&forger), &body)
        .unwrap();
    // `{"alg":"none","typ":"openshell-ext+jwt","kid":KID}` over a valid token's claims.
    let none = {
        let valid = gw.sign(&bent(gw, role, &[])).unwrap();
        let claims = valid.split('.').nth(1).unwrap().to_owned();
        format!("{NONE_HEADER}.{claims}.")
    };
    let mut no_sandbox = bent(gw, role, &[("sandbox_id", json!("s1"))]);
    no_sandbox.set("sub", json!("x"));
    vec![
        ("missing", None),
        ("malformed", Some(none)),
        ("alg", encode(Algorithm::HS256, &hs, "openshell-ext+jwt")),
        (
            "typ",
            sign(&Claims {
                typ: Some("JWT".into()),
                ..bent(gw, role, &[])
            }),
        ),
        (
            "kid",
            sign(&Claims {
                kid: Some("other".into()),
                ..bent(gw, role, &[])
            }),
        ),
        ("signature", Some(forgery)),
        ("iss", claims(&[("iss", json!("openshell-gateway:other"))])),
        ("aud", claims(&[("aud", json!(other.audience(&gw.cfg)))])),
        (
            "caller_kind",
            claims(&[("caller_kind", json!("supervisor"))]),
        ),
        ("sandbox_id", sign(&no_sandbox)),
        (
            "exp",
            claims(&[("iat", json!(IAT - 600)), ("exp", json!(IAT - 31))]),
        ),
        (
            "iat",
            claims(&[("iat", json!(IAT + 31)), ("exp", json!(IAT + 300))]),
        ),
        ("lifetime", claims(&[("exp", json!(IAT + 3601))])),
    ]
}

// contract: ICP-005 (I26: every call carries an extension JWT that verifies under the pinned
// key, with this socket's audience, from the gateway, within its lifetime; otherwise
// UNAUTHENTICATED and the guard is never called)
#[tokio::test]
async fn icp_005_jwt_refusals() {
    let (h, guard) = Harness::scripted(Script::Allow).await;
    let gw = &h.gw;
    let op = principal::operator(PINNED);
    for role in [Validate, Audit] {
        let phase = match role {
            Validate => Phase::Validate(json!({})),
            Audit => Phase::PostCommit(json!({})),
        };
        let e = gw.evaluation(role, "DeleteSandbox", op.clone(), phase);
        for (check, token) in refused(gw, role) {
            let err = gw.evaluate_raw(role, token.clone(), &e).await.unwrap_err();
            assert_eq!(err.code, "Unauthenticated", "{role:?} {check}");
            let message = format!("fort: extension_jwt_invalid ({check})");
            assert_eq!(err.message, message, "{role:?}");
            // Describe and the snapshot are refused the same way.
            let describe = gw.client(role).describe(token.as_deref(), None).await;
            assert_eq!(describe.unwrap_err().code, "Unauthenticated", "{check}");
        }
        // Leeway edges pass: expired 29 s ago, issued 30 s ahead.
        for sets in [
            [("iat", json!(IAT - 600)), ("exp", json!(IAT - 29))],
            [("iat", json!(IAT + 30)), ("exp", json!(IAT + 330))],
        ] {
            let token = gw.sign(&bent(gw, role, &sets)).unwrap();
            let v = gw.evaluate_raw(role, Some(token), &e).await.unwrap();
            assert!(v.allowed || role == Validate, "{role:?}");
        }
    }
    assert_eq!(h.gw.shell.handles.stats().auth_refused, 52);
    // Only the leeway-edge calls passed: two validate checks reached the guard, two audit
    // events were queued.
    assert_eq!(guard.checks().len(), 2);
    assert_eq!(h.gw.shell.handles.stats().audit_queued, 2);
}
