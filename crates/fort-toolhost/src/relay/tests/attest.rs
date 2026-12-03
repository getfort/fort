//! TLH-001 (one attestation, verified once, bound to the request) and TLH-006 (single use).

use fort_core::attest::{AttestKeys, Freshness, RequestView, Verified, verify};
use serde_json::Value;

use super::*;

// contract: TLH-001 (the design vector is forwarded with its body unchanged)
#[tokio::test]
async fn tlh_001_valid_attestation_forwards() {
    let w = World::new().await;
    let (status, _, _) = w.call(1).await;
    assert_eq!(status, StatusCode::OK);
    let seen = w.tool.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].body, BODY.as_bytes());
    assert_eq!(
        (seen[0].method.as_str(), seen[0].path.as_str()),
        ("POST", "/mcp")
    );
}

// contract: TLH-001 (a changed body, path or method is refused; nothing is forwarded)
#[tokio::test]
async fn tlh_001_body_path_method_tamper() {
    let w = World::new().await;
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let tampered = BODY.replace("staging", "prod");
    for req in [
        post("/tools/ops/mcp", Some(&h), tampered.as_bytes()),
        post("/tools/db/mcp", Some(&h), BODY.as_bytes()),
        request("GET", "/tools/ops/mcp", &[&h], BODY.as_bytes()),
    ] {
        let (status, _, body) = w.send(req).await;
        assert_eq!((status, body), err(RelayError::AttestInvalid));
    }
    assert_eq!(w.tool.hits(), 0);
}

// contract: TLH-001 (an attestation for another sandbox: edited claims break the MAC; a
// sandbox mapped to another agent is refused)
#[tokio::test]
async fn tlh_001_sandbox_swap() {
    let w = World::new().await;
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let (head, mac) = h.rsplit_once('.').unwrap();
    let swapped = format!("{}.{mac}", head.replace('A', "B"));
    let (status, _, body) = w
        .send(post("/tools/ops/mcp", Some(&swapped), BODY.as_bytes()))
        .await;
    assert_eq!((status, body), err(RelayError::AttestInvalid));
    let mut other = agent();
    other.id = AgentId::from_ulid(ulid::Ulid(5));
    let view = SandboxView {
        agent: other,
        generation: Generation::new(3).unwrap(),
    };
    w.index
        .0
        .lock()
        .unwrap()
        .insert(SandboxId::new(SID).unwrap(), view);
    let (status, _, body) = w.call(2).await;
    assert_eq!((status, body), err(RelayError::UnknownSandbox));
    assert_eq!(w.tool.hits(), 0);
}

// contract: TLH-001 (31 s old and 6 s ahead are stale)
#[tokio::test]
async fn tlh_001_stale() {
    for now in [TS * 1000 + 31_000, TS * 1000 - 6_000] {
        let w = World::with(Opts {
            now_ms: now,
            ..Opts::default()
        })
        .await;
        let (status, _, body) = w.call(1).await;
        assert_eq!((status, body), err(RelayError::AttestStale));
        assert_eq!(w.tool.hits(), 0);
    }
}

// contract: TLH-001 (no header → 401; two → 400)
#[tokio::test]
async fn tlh_001_missing_and_duplicate() {
    let w = World::new().await;
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let (status, _, body) = w.send(post("/tools/ops/mcp", None, BODY.as_bytes())).await;
    assert_eq!((status, body), err(RelayError::AttestMissing));
    let two = request("POST", "/tools/ops/mcp", &[&h, &h], BODY.as_bytes());
    let (status, _, body) = w.send(two).await;
    assert_eq!((status, body), err(RelayError::BadRequest));
    assert_eq!(w.tool.hits(), 0);
}

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../xtask/vectors/attest/verify.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn vector_key(doc: &Value, name: &str) -> [u8; 32] {
    let hex = doc["keys"][name].as_str().unwrap();
    std::array::from_fn(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
}

fn codec(got: &Result<Verified, fort_core::attest::AttestError>) -> String {
    match got {
        Ok(Verified::Allow(_)) => "allow".into(),
        Ok(Verified::HandshakeDenial(_)) => "handshake_denial".into(),
        Err(e) => format!("{e:?}"),
    }
}

// contract: TLH-001 (every shared vector, two ways: the codec gives its `expect`; the relay
// answers with the first step that refuses it, in the algorithm's order)
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "each vector checked two ways, in one loop"
)]
async fn tlh_001_vectors() {
    let doc = vectors();
    let design_bh = Sha256::digest(BODY.as_bytes())
        .iter()
        .fold(String::new(), |mut s, b| {
            use std::fmt::Write as _;
            let _ = write!(s, "{b:02x}");
            s
        });
    for case in doc["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let (r, expect) = (&case["request"], case["expect"].as_str().unwrap());
        let previous = case["previous"].as_str().map(|p| vector_key(&doc, p));
        let (method, path, query) = (
            r["method"].as_str().unwrap(),
            r["path"].as_str().unwrap(),
            r["query"].as_str().unwrap(),
        );
        let bh: Sha256Digest = serde_json::from_value(r["body_sha256"].clone()).unwrap();
        let header = case["header"].as_str().unwrap();
        let now = case["now_ms"].as_i64().unwrap();
        // (1) The codec.
        let keys = AttestKeys {
            current: key(vector_key(&doc, "K")),
            previous: previous.map(key),
        };
        let view = RequestView {
            method,
            path,
            query,
            body_sha256: bh,
        };
        let got = verify(
            &keys,
            header,
            &view,
            TimestampMs::from_millis(now),
            Freshness::default(),
        );
        assert_eq!(codec(&got), expect, "{name}: codec");
        // (2) The relay, on a fresh one: the cases share a decision id.
        let w = World::with(Opts {
            previous,
            now_ms: now,
            ..Opts::default()
        })
        .await;
        let body = if r["body_sha256"] == design_bh.as_str() {
            BODY.to_owned()
        } else {
            BODY.replace('7', "8")
        };
        let uri = if query.is_empty() {
            path.to_owned()
        } else {
            format!("{path}?{query}")
        };
        let (status, _, resp) = w
            .send(request(method, &uri, &[header], body.as_bytes()))
            .await;
        let want = if query.is_empty() {
            match expect {
                "allow" | "handshake_denial" => None,
                "Stale" => Some(RelayError::AttestStale),
                _ => Some(RelayError::AttestInvalid),
            }
        } else {
            Some(RelayError::UnknownRoute)
        };
        match want {
            Some(e) => assert_eq!((status, resp), err(e), "{name}: relay"),
            None if expect == "allow" => assert_eq!(status, StatusCode::OK, "{name}: relay"),
            None => assert!(
                matches!(status, StatusCode::OK | StatusCode::ACCEPTED),
                "{name}: relay"
            ),
        }
        assert_eq!(
            w.tool.hits(),
            usize::from(expect == "allow" && want.is_none()),
            "{name}: upstream"
        );
    }
}

// contract: TLH-006 (a decision id is single use)
#[tokio::test]
async fn tlh_006_replay() {
    let w = World::new().await;
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let (status, _, _) = w
        .send(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()))
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, body) = w
        .send(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()))
        .await;
    assert_eq!((status, body), err(RelayError::AttestReplay));
    assert_eq!(w.tool.hits(), 1);
}

// contract: TLH-006 (two identical notifications carry two decision ids; both pass, a replay of
// either does not)
#[tokio::test]
async fn tlh_006_identical_notifications() {
    let w = World::new().await;
    let note = br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
    let a = w.allow(1, "POST", "/tools/ops/mcp", note);
    let b = w.allow(2, "POST", "/tools/ops/mcp", note);
    for h in [&a, &b] {
        assert_eq!(
            w.send(post("/tools/ops/mcp", Some(h), note)).await.0,
            StatusCode::OK
        );
    }
    let (status, _, body) = w.send(post("/tools/ops/mcp", Some(&b), note)).await;
    assert_eq!((status, body), err(RelayError::AttestReplay));
    assert_eq!(w.tool.hits(), 2);
}
