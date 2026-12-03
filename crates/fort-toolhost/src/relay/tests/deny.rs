//! Step 7a: ENF-005 and ENF-024.

use fort_core::attest::RpcId;
use fort_core::ledger_payload::EntryBody;
use serde_json::{Value, json};

use super::*;

// contract: ENF-005 (a deny stamp is never forwarded, even for a granted, serving server)
#[tokio::test]
async fn enf_005_deny_stamp_never_forwarded() {
    let w = World::new().await;
    for (n, rc) in [
        (1, "arc_deny_policy"),
        (2, "arc_stop_agent"),
        (3, "arc_fail_policy_unloaded"),
    ] {
        let h = w.deny(n, rc, JsonRpcIds::One(RpcId::Int(7)), SID, true);
        let (status, _, _) = w
            .send(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()))
            .await;
        assert_eq!(status, StatusCode::OK);
    }
    assert_eq!(w.tool.hits(), 0);
    let results = w
        .ledger
        .records()
        .iter()
        .filter(|r| matches!(r.body(), EntryBody::ToolCallResult(_)))
        .count();
    assert_eq!(results, 0, "no tool_call_result for a stamp");
}

fn error(id: &Value, rc: &str, text: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": -32050, "message": format!("Fort Warden: {text} ({rc})"), "data": {"reason_code": rc}},
    })
}

// contract: ENF-024 (one id, a string id, a batch, null and a stamp without aid/gen are answered
// from the stamp; a replayed stamp is 401)
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one row per stamp shape")]
async fn enf_024_relay_answers() {
    let w = World::new().await;
    let cases = [
        (
            1,
            JsonRpcIds::One(RpcId::Int(1)),
            "arc_stop_agent",
            true,
            Some(error(&json!(1), "arc_stop_agent", "agent stopped")),
        ),
        (
            2,
            JsonRpcIds::One(RpcId::Str("a".into())),
            "arc_deny_policy",
            true,
            Some(error(
                &json!("a"),
                "arc_deny_policy",
                "request denied by policy",
            )),
        ),
        (
            3,
            JsonRpcIds::Batch(vec![RpcId::Int(1), RpcId::Int(2)]),
            "arc_fail_policy_unloaded",
            true,
            Some(json!([
                error(
                    &json!(1),
                    "arc_fail_policy_unloaded",
                    "Fort could not decide, retry later"
                ),
                error(
                    &json!(2),
                    "arc_fail_policy_unloaded",
                    "Fort could not decide, retry later"
                ),
            ])),
        ),
        (4, JsonRpcIds::Null, "arc_stop_all", true, None),
        (
            5,
            JsonRpcIds::One(RpcId::Int(7)),
            "arc_deny_sandbox_unknown",
            false,
            Some(error(
                &json!(7),
                "arc_deny_sandbox_unknown",
                "request denied by policy",
            )),
        ),
    ];
    for (n, ids, rc, with_agent, want) in cases {
        let sid = if with_agent { SID } else { "sbx-unknown" };
        let h = w.deny(n, rc, ids, sid, with_agent);
        let (status, headers, body) = w
            .send(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()))
            .await;
        match want {
            None => {
                assert_eq!(status, StatusCode::ACCEPTED, "case {n}");
                assert!(body.is_empty());
            }
            Some(v) => {
                assert_eq!(status, StatusCode::OK, "case {n}");
                assert_eq!(headers["content-type"], "application/json");
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    v,
                    "case {n}"
                );
            }
        }
    }
    assert_eq!(
        w.counters
            .handshake_denied
            .load(std::sync::atomic::Ordering::Relaxed),
        5
    );
    let h = w.deny(
        1,
        "arc_stop_agent",
        JsonRpcIds::One(RpcId::Int(1)),
        SID,
        true,
    );
    let (status, _, body) = w
        .send(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()))
        .await;
    assert_eq!((status, body), err(RelayError::AttestReplay));
    assert_eq!(w.tool.hits(), 0);
}

// contract: ENF-024 (deny stamps for one sandbox stop at 100 in the window; other sandboxes'
// allows still pass)
#[tokio::test]
async fn enf_024_deny_cache_per_sandbox_cap() {
    let w = World::new().await;
    for n in 0..100 {
        let h = w.deny(
            1_000 + n,
            "arc_deny_sandbox_unknown",
            JsonRpcIds::Null,
            "sbx-x",
            false,
        );
        assert_eq!(
            w.send(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()))
                .await
                .0,
            StatusCode::ACCEPTED
        );
    }
    let h = w.deny(
        2_000,
        "arc_deny_sandbox_unknown",
        JsonRpcIds::Null,
        "sbx-x",
        false,
    );
    let (status, _, body) = w
        .send(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()))
        .await;
    assert_eq!((status, body), err(RelayError::Busy));
    assert_eq!(
        w.call(1).await.0,
        StatusCode::OK,
        "another sandbox's allow still forwards"
    );
}
