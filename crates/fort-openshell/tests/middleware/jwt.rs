use std::time::Duration;

use fort_core::TimestampMs;
use fort_core::gate::GateDecision;
use fort_core::reason::codes;
use fort_openshell::middleware::JwksOutcome;
use fort_testkit::supervisor::{Claims, TempDir, TokenMinter, entry, tool_call};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Value, json};

use crate::support::{AGENT, BUNDLE, Harness, NOW, Options, SANDBOX};
use fort_testkit::fake_jwks::{FakeJwksServer, Mode, jwks_body, x_of};

fn options() -> Options {
    Options {
        decision: GateDecision::deny(codes::DENY_HEADER_ABUSE),
        ..Options::default()
    }
}

const IAT: i64 = NOW.as_millis() / 1000;

/// A supervisor token for the test sandbox with claims `sets` changed.
fn bent(sets: &[(&str, Value)]) -> Claims {
    let mut c = Claims::supervisor(SANDBOX, NOW);
    for (k, v) in sets {
        c.set(k, v.clone());
    }
    c
}

/// Supervisor tokens each refused for one reason.
fn refused_claims() -> Vec<(&'static str, Claims)> {
    let mut no_sandbox = bent(&[]);
    no_sandbox.body.remove("sandbox_id");
    vec![
        (
            "expired",
            bent(&[("iat", json!(IAT - 1000)), ("exp", json!(IAT - 31))]),
        ),
        ("wrong aud", bent(&[("aud", json!("urn:other"))])),
        (
            "aud as array",
            bent(&[(
                "aud",
                json!(["urn:openshell:extension:middleware:fort-mcp"]),
            )]),
        ),
        (
            "wrong iss",
            bent(&[("iss", json!("openshell-gateway:other"))]),
        ),
        ("lifetime over 1 h", bent(&[("exp", json!(IAT + 3601))])),
        (
            "issued ahead",
            bent(&[("iat", json!(IAT + 31)), ("exp", json!(IAT + 600))]),
        ),
        (
            "bad sub",
            bent(&[("sub", json!("spiffe://openshell/sandbox/other"))]),
        ),
        (
            "unknown caller kind",
            bent(&[("caller_kind", json!("admin"))]),
        ),
        ("gateway kind on Evaluate", Claims::gateway(NOW)),
        ("no sandbox_id", no_sandbox),
        (
            "wrong typ",
            Claims {
                typ: Some("JWT".into()),
                ..bent(&[])
            },
        ),
        (
            "no typ",
            Claims {
                typ: None,
                ..bent(&[])
            },
        ),
        (
            "unknown kid",
            Claims {
                kid: Some("0000000000000000".into()),
                ..bent(&[])
            },
        ),
    ]
}

// contract: ENF-014 (EvaluateHttpRequest needs a valid extension JWT: EdDSA, typ, known kid, iss,
// aud, unexpired, lifetime <= 1 h, caller_kind supervisor, sub naming the sandbox; each refusal
// is UNAUTHENTICATED and never echoes the token)
#[tokio::test]
async fn enf_014_jwt_matrix() {
    let mut h = Harness::start(options()).await;
    let e = tool_call(SANDBOX, entry(AGENT, 3, BUNDLE));
    let refused = refused_claims();
    for (what, claims) in &refused {
        let token = h.sup.token(claims).unwrap();
        let err = h.sup.client.evaluate(Some(&token), &e).await.unwrap_err();
        assert_eq!(err.code, "Unauthenticated", "{what}");
        assert!(!err.message.contains(&token), "{what}");
    }
    // The 30 s leeway edges pass: expired 29 s ago, issued 30 s ahead.
    for claims in [
        bent(&[("iat", json!(IAT - 600)), ("exp", json!(IAT - 29))]),
        bent(&[("iat", json!(IAT + 30)), ("exp", json!(IAT + 600))]),
    ] {
        let token = h.sup.token(&claims).unwrap();
        assert!(h.sup.client.evaluate(Some(&token), &e).await.is_ok());
    }
    h.shutdown.cancel();
}

// contract: ENF-014 (no token, garbage, HS256 and a forged signature are refused; ValidateConfig
// takes only the gateway)
#[tokio::test]
async fn enf_014_jwt_forgeries() {
    let mut h = Harness::start(options()).await;
    let e = tool_call(SANDBOX, entry(AGENT, 3, BUNDLE));
    let base = bent(&[]);
    let mut hs = Header::new(Algorithm::HS256);
    hs.typ = Some("openshell-ext+jwt".into());
    hs.kid = Some(h.sup.minter().kid().into());
    let hs256 = jsonwebtoken::encode(&hs, &base.body, &EncodingKey::from_secret(b"k")).unwrap();
    let other_key = TokenMinter::new(h.sup.minter().kid()).unwrap();
    let forged = other_key
        .sign(&base.header(&other_key), &base.body)
        .unwrap();
    for token in [
        None,
        Some("a.b.c"),
        Some(hs256.as_str()),
        Some(forged.as_str()),
    ] {
        let err = h.sup.client.evaluate(token, &e).await.unwrap_err();
        assert_eq!(err.code, "Unauthenticated", "{token:?}");
    }
    let sup = h.sup.token(&base).unwrap();
    let config = entry(AGENT, 3, BUNDLE);
    let err = h
        .sup
        .client
        .validate(Some(&sup), "fort-mcp", &config)
        .await
        .unwrap_err();
    assert_eq!(err.code, "Unauthenticated");
    h.shutdown.cancel();
}

fn at(secs: i64) -> TimestampMs {
    TimestampMs::from_millis(NOW.as_millis() + secs * 1000)
}

// contract: ENF-014 (a rotated key keeps verifying for the overlap, also across an unchanged
// reload, and not after it)
#[tokio::test]
async fn enf_014_key_rotation_overlap() {
    let mut h = Harness::start(options()).await;
    let e = tool_call(SANDBOX, entry(AGENT, 3, BUNDLE));
    let next = TokenMinter::new("1111111111111111").unwrap();
    next.write_files(h.dir.path()).unwrap();
    h.reload.reload().unwrap();
    h.clock.advance(Duration::from_mins(30));
    h.reload.reload().unwrap();
    let old = h
        .sup
        .token(&Claims::supervisor(SANDBOX, at(30 * 60)))
        .unwrap();
    assert!(h.sup.client.evaluate(Some(&old), &e).await.is_ok());
    let claims = Claims::supervisor(SANDBOX, at(30 * 60));
    let new = next.sign(&claims.header(&next), &claims.body).unwrap();
    assert!(h.sup.client.evaluate(Some(&new), &e).await.is_ok());
    h.clock
        .advance(Duration::from_mins(30) + Duration::from_secs(1));
    let late = h
        .sup
        .token(&Claims::supervisor(SANDBOX, at(60 * 60 + 1)))
        .unwrap();
    let err = h.sup.client.evaluate(Some(&late), &e).await.unwrap_err();
    assert_eq!(err.code, "Unauthenticated");
    h.shutdown.cancel();
}

/// The shell's key `(kid, raw key)` as its files hold them, and a key the files do not hold.
fn files_key(h: &Harness) -> (String, [u8; 32]) {
    let kid = std::fs::read_to_string(h.dir.path().join("kid")).unwrap();
    (
        kid.trim().to_owned(),
        x_of(&h.dir.path().join("public.pem")).unwrap(),
    )
}

/// A harness with a JWKS cross-check, a key only the gateway JWKS will list, and the token it signs.
async fn with_jwks() -> (Harness, FakeJwksServer, [u8; 32], String) {
    let fake = FakeJwksServer::new(Mode::Unreachable).unwrap();
    let h = Harness::start(Options {
        jwks: Some((fake.clone(), Duration::from_secs(5))),
        ..options()
    })
    .await;
    let only = TokenMinter::new("2222222222222222").unwrap();
    let dir = TempDir::new().unwrap();
    let (pem, _) = only.write_files(dir.path()).unwrap();
    let claims = Claims::supervisor(SANDBOX, NOW);
    let forged = only.sign(&claims.header(&only), &claims.body).unwrap();
    (h, fake, x_of(&pem).unwrap(), forged)
}

// contract: ENF-014 (a key only the gateway's JWKS lists is never added: its tokens stay
// UNAUTHENTICATED before a check, after a mismatch that names it, and the files' key still works)
#[tokio::test]
async fn jwks_only_key_never_verifies() {
    let (mut h, fake, x_only, forged) = with_jwks().await;
    let e = tool_call(SANDBOX, entry(AGENT, 3, BUNDLE));
    let err = h.sup.client.evaluate(Some(&forged), &e).await.unwrap_err();
    assert_eq!(err.code, "Unauthenticated", "before any check");
    let (kid, x) = files_key(&h);
    fake.set_mode(Mode::Serve(jwks_body(&[
        (&kid, x),
        ("2222222222222222", x_only),
    ])));
    let monitor = h.monitor.as_ref().unwrap();
    assert_eq!(monitor.check_once().await, JwksOutcome::Mismatch);
    assert!(monitor.signals().degraded());
    let err = h.sup.client.evaluate(Some(&forged), &e).await.unwrap_err();
    assert_eq!(
        err.code, "Unauthenticated",
        "after a mismatch that names the key"
    );
    let good = h.sup.token(&Claims::supervisor(SANDBOX, NOW)).unwrap();
    assert!(h.sup.client.evaluate(Some(&good), &e).await.is_ok());
    h.shutdown.cancel();
}

// contract: ENF-014 (no check outcome changes who is accepted)
#[tokio::test]
async fn jwks_check_never_changes_the_key_set() {
    let (mut h, fake, x_only, forged) = with_jwks().await;
    let e = tool_call(SANDBOX, entry(AGENT, 3, BUNDLE));
    let (kid, x) = files_key(&h);
    let modes = [
        Mode::Serve(jwks_body(&[(&kid, x)])),
        Mode::Serve(jwks_body(&[("2222222222222222", x_only)])),
        Mode::Unreachable,
    ];
    for mode in modes {
        fake.set_mode(mode);
        h.monitor.as_ref().unwrap().check_once().await;
        let err = h.sup.client.evaluate(Some(&forged), &e).await.unwrap_err();
        assert_eq!(err.code, "Unauthenticated");
        let good = h.sup.token(&Claims::supervisor(SANDBOX, NOW)).unwrap();
        assert!(h.sup.client.evaluate(Some(&good), &e).await.is_ok());
    }
    h.shutdown.cancel();
}

// contract: ENF-014 (SPA-640: a supervisor token that a forward wall-clock step expired is refused,
// so no call is governed on it; the step moves only the wall clock, as an NTP step or a VM resume.
// The token a restarted supervisor gets is verified on its own; the old one stays refused)
#[tokio::test]
async fn enf_014_clock_step_expires_the_supervisor_token() {
    let mut h = Harness::start(options()).await;
    let e = tool_call(SANDBOX, entry(AGENT, 3, BUNDLE));
    let token = h.sup.token(&Claims::supervisor(SANDBOX, NOW)).unwrap();
    assert!(h.sup.client.evaluate(Some(&token), &e).await.is_ok());
    h.clock.set_wall(at(61 * 60));
    let err = h.sup.client.evaluate(Some(&token), &e).await.unwrap_err();
    assert_eq!(err.code, "Unauthenticated");
    assert!(!err.message.contains(&token));
    let fresh = h
        .sup
        .token(&Claims::supervisor(SANDBOX, at(61 * 60)))
        .unwrap();
    assert!(h.sup.client.evaluate(Some(&fresh), &e).await.is_ok());
    let err = h.sup.client.evaluate(Some(&token), &e).await.unwrap_err();
    assert_eq!(err.code, "Unauthenticated", "nothing carried over");
    h.shutdown.cancel();
}
