use fort_core::gate::{Attestation, GateDecision, HttpMethod, Scheme};
use fort_core::reason::codes;
use std::time::Duration;

use fort_openshell::middleware::JwksOutcome;
use fort_testkit::supervisor::{Claims, Evaluation, Field, Mutation, entry, tool_call};
use serde_json::json;

use crate::support::{AGENT, BUNDLE, Harness, NOW, Options, SANDBOX};
use fort_testkit::fake_jwks::{FakeJwksServer, Mode, jwks_body, x_of};

fn allow(value: &str) -> Options {
    Options {
        decision: GateDecision::Allow {
            stamp: Some(Attestation {
                header_value: value.into(),
            }),
        },
        ..Options::default()
    }
}

fn call() -> Evaluation {
    tool_call(SANDBOX, entry(AGENT, 3, BUNDLE))
}

// contract: ENF-002 (the JWT's sandbox must be the request's; else deny, and the gate never runs)
#[tokio::test]
async fn enf_002_jwt_sandbox_mismatch() {
    let mut h = Harness::start(allow("v1.a.b")).await;
    let token = h
        .sup
        .token(&Claims::supervisor(
            "11111111-2222-4333-8444-555555555555",
            NOW,
        ))
        .unwrap();
    let out = h.sup.client.evaluate(Some(&token), &call()).await.unwrap();
    assert_eq!(
        (out.allow, out.reason_code.as_str()),
        (false, "arc_deny_sandbox_mismatch")
    );
    assert!(
        h.gate.seen().is_none(),
        "the gate never sees a mismatched request"
    );
    h.shutdown.cancel();

    // With `gate.jwt.required = false` (FORT_DEV only), a call without a token uses the
    // context's sandbox; a token, when sent, is still checked.
    let mut dev = Harness::start(Options {
        jwt_required: false,
        ..allow("v1.a.b")
    })
    .await;
    assert!(dev.sup.client.evaluate(None, &call()).await.unwrap().allow);
    assert_eq!(dev.gate.seen().unwrap().sandbox_id.as_str(), SANDBOX);
    let mut bad = Claims::supervisor(SANDBOX, NOW);
    bad.set("aud", json!("urn:other"));
    let token = dev.sup.token(&bad).unwrap();
    let err = dev
        .sup
        .client
        .evaluate(Some(&token), &call())
        .await
        .unwrap_err();
    assert_eq!(err.code, "Unauthenticated");
    dev.shutdown.cancel();
}

// contract: ENF-001 (shell half: the gate receives the context's sandbox, the verified entry
// config, the normalised target (host lowercased, no trailing dot), the headers in order with
// lowercase names, and the body)
#[tokio::test]
async fn enf_001_shell_maps_context() {
    let mut h = Harness::start(allow("v1.a.b")).await;
    let mut e = call();
    e.host.push('.');
    e.headers.push(("X-Request".into(), "Mixed-Case".into()));
    assert!(h.sup.evaluate(&e, NOW).await.unwrap().allow);
    let r = h.gate.seen().unwrap();
    assert_eq!(
        (r.sandbox_id.as_str(), r.request_id.as_str()),
        (SANDBOX, "req-1")
    );
    assert_eq!(r.entry.agent_id.to_string(), AGENT);
    assert_eq!(r.entry.generation.get(), 3);
    assert_eq!(r.entry.bundle_hash.to_string(), BUNDLE);
    assert_eq!(
        (r.target.scheme, r.target.method),
        (Scheme::Http, HttpMethod::Post)
    );
    assert_eq!(
        (r.target.host.as_str(), r.target.port),
        ("host.openshell.internal", 7450)
    );
    assert_eq!(r.target.path, "/tools/ops/mcp");
    let headers = [
        ("content-type", "application/json"),
        ("x-request", "Mixed-Case"),
    ];
    let headers = headers.map(|(n, v)| (n.to_owned(), v.to_owned()));
    assert_eq!((r.headers, r.body), (headers.to_vec(), e.body));
    assert_eq!(
        (
            r.display.sandbox_name.as_str(),
            r.display.workspace.as_str()
        ),
        ("agent-a", "default")
    );
    // A response-phase call is a protocol error, not a decision.
    let mut resp = call();
    resp.pre_credentials = false;
    assert_eq!(
        h.sup.evaluate(&resp, NOW).await.unwrap_err().code,
        "InvalidArgument"
    );
    h.shutdown.cancel();
}

// contract: ENF-001 (shell half: a bad entry config or target is denied before the gate)
#[tokio::test]
async fn enf_001_shell_refuses_before_the_gate() {
    let mut kind = call();
    kind.config
        .insert("kind".into(), Field::Str("model".into()));
    let mut no_hash = call();
    no_hash.config.remove("bundle_hash");
    let port = Evaluation {
        port: 70_000,
        ..call()
    };
    let scheme = Evaluation {
        scheme: "ftp".into(),
        ..call()
    };
    let ws = |scheme: &str| Evaluation {
        scheme: scheme.into(),
        ..call()
    };
    let name = Evaluation {
        middleware_name: "fort-model".into(),
        ..call()
    };
    for (e, code) in [
        (kind, "arc_deny_entry_config"),
        (no_hash, "arc_deny_entry_config"),
        (port, "arc_deny_entry_config"),
        (scheme, "arc_deny_entry_config"),
        (ws("ws"), "arc_deny_http_method"),
        (ws("WSS"), "arc_deny_http_method"),
        (name, "arc_fail_internal"),
    ] {
        let mut h = Harness::start(allow("v1.a.b")).await;
        let out = h.sup.evaluate(&e, NOW).await.unwrap();
        assert_eq!((out.allow, out.reason_code.as_str()), (false, code));
        assert!(h.gate.seen().is_none(), "{code}");
        h.shutdown.cancel();
    }
}

// contract: ENF-016
#[tokio::test]
async fn enf_016_strip_agent_headers() {
    // An allow removes incoming x-fort-* headers (first-seen order) and overwrites the stamp.
    let mut h = Harness::start(allow("v1.c.m")).await;
    let mut e = call();
    e.headers.extend([
        ("x-fort-agent".into(), "spoof".into()),
        ("x-fort-attest".into(), "forged".into()),
        ("X-Fort-Agent".into(), "again".into()),
        ("x-fort-request".into(), "r".into()),
    ]);
    let out = h.sup.evaluate(&e, NOW).await.unwrap();
    assert_eq!(
        (out.allow, out.reason_code.as_str(), out.reason.as_str()),
        (true, "", "")
    );
    assert_eq!(
        out.mutations,
        vec![
            Mutation::Remove("x-fort-agent".into()),
            Mutation::Remove("x-fort-request".into()),
            Mutation::Write {
                name: "x-fort-attest".into(),
                value: "v1.c.m".into(),
                overwrite: true
            },
        ]
    );
    // More than 63 distinct x-fort-* names is header abuse.
    e.headers
        .extend((0..64).map(|i| (format!("x-fort-h{i}"), "v".to_owned())));
    let out = h.sup.evaluate(&e, NOW).await.unwrap();
    assert_eq!(
        (out.allow, out.reason_code.as_str()),
        (false, "arc_deny_header_abuse")
    );
    h.shutdown.cancel();
}

#[tokio::test]
async fn other_decisions_carry_their_codes() {
    // An allow without a stamp is an internal failure; Ask and Deny carry their codes.
    let approval: fort_core::ApprovalId = "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap();
    let ask = fort_core::reason::ReasonCode::ask(approval)
        .as_str()
        .to_owned();
    for (decision, code) in [
        (
            GateDecision::Allow { stamp: None },
            "arc_fail_internal".to_owned(),
        ),
        (
            GateDecision::deny(codes::DENY_SANDBOX_UNKNOWN),
            "arc_deny_sandbox_unknown".to_owned(),
        ),
        (GateDecision::ask(approval), ask),
    ] {
        let mut h = Harness::start(Options {
            decision,
            ..Options::default()
        })
        .await;
        let out = h.sup.evaluate(&call(), NOW).await.unwrap();
        assert_eq!((out.allow, out.reason_code), (false, code));
        assert!(out.mutations.is_empty());
        h.shutdown.cancel();
    }
}

/// What a sandbox-mismatched call, a valid call and a forged-token call each get.
async fn answers(h: &mut Harness) -> [String; 3] {
    let e = call();
    let other = Claims::supervisor("11111111-2222-4333-8444-555555555555", NOW);
    let mut forged = Claims::supervisor(SANDBOX, NOW);
    forged.set("aud", json!("urn:other"));
    let mut out = Vec::new();
    for claims in [other, Claims::supervisor(SANDBOX, NOW), forged] {
        let token = h.sup.token(&claims).unwrap();
        out.push(match h.sup.client.evaluate(Some(&token), &e).await {
            Ok(o) => format!("{}:{}", o.allow, o.reason_code),
            Err(err) => err.code.clone(),
        });
    }
    out.try_into().unwrap()
}

// contract: ENF-011, ENF-002 (a check's outcome and its degraded signal are not an input to a
// decision: a deny stays the same deny, an allow the same allow, whatever was recorded before)
#[tokio::test]
async fn enf_011_check_outcome_never_overrides_a_deny() {
    for base in [Options::default(), allow("v1.a.b")] {
        let fake = FakeJwksServer::new(Mode::Unreachable).unwrap();
        let mut h = Harness::start(Options {
            jwks: Some((fake.clone(), Duration::from_secs(5))),
            ..base
        })
        .await;
        let baseline = answers(&mut h).await;
        let kid = std::fs::read_to_string(h.dir.path().join("kid")).unwrap();
        let x = x_of(&h.dir.path().join("public.pem")).unwrap();
        let published = |keys: &[(&str, [u8; 32])]| Mode::Serve(jwks_body(keys));
        let steps = [
            (Mode::Unreachable, JwksOutcome::Unavailable, false),
            (
                published(&[("other", [3; 32])]),
                JwksOutcome::Mismatch,
                true,
            ),
            (Mode::Unreachable, JwksOutcome::Unavailable, true),
            (published(&[(kid.trim(), x)]), JwksOutcome::Match, false),
        ];
        for (mode, outcome, degraded) in steps {
            fake.set_mode(mode);
            let monitor = h.monitor.as_ref().unwrap();
            assert_eq!(monitor.check_once().await, outcome);
            assert_eq!(monitor.signals().degraded(), degraded);
            assert_eq!(answers(&mut h).await, baseline, "after {outcome:?}");
        }
        h.shutdown.cancel();
    }
}
