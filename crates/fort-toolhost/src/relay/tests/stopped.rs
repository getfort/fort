//! A stopped agent's handshake at the relay (ENF-024, owner decision on #446, SPA-646/SPA-658):
//! when the gate allowed it just before the stop, the relay's own stop refusals answer it as the
//! gate's deny stamp would, never 403. Every other request keeps `403 relay_agent_stopped`.

use std::time::Duration;

use fort_core::approval::StopScope;
use fort_core::ledger_payload::EntryBody;
use serde_json::{Value, json};

use super::*;

const INIT: &str =
    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#;
const NOTE: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;
const BATCH: &str = r#"[{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":"l","method":"tools/list"}]"#;

fn aid() -> AgentId {
    AID.parse().unwrap()
}

fn error(id: &Value, rc: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32050,
            "message": format!("Fort Warden: agent stopped ({rc})"),
            "data": {"reason_code": rc},
        },
    })
}

/// POSTs `body` with a fresh allow `did` for it.
async fn post_allowed(w: &World, did: u128, body: &str) -> (StatusCode, HeaderMap, Bytes) {
    let h = w.allow(did, "POST", "/tools/ops/mcp", body.as_bytes());
    w.send(post("/tools/ops/mcp", Some(&h), body.as_bytes()))
        .await
}

/// The answer a stopped agent's handshake gets: 200 with the errors, or 202 with no body.
fn assert_stopped(answer: &(StatusCode, HeaderMap, Bytes), want: Option<&Value>) {
    let (status, headers, body) = answer;
    match want {
        Some(want) => {
            assert_eq!(*status, StatusCode::OK);
            assert_eq!(headers["content-type"], "application/json");
            let got: Value = serde_json::from_slice(body).unwrap();
            assert_eq!(&got, want);
        }
        None => assert_eq!((*status, body.is_empty()), (StatusCode::ACCEPTED, true)),
    }
}

// contract: ENF-024 (the relay's stop check, step 9, answers a stopped agent's handshake with
// Warden's -32050, for an agent stop and a global stop)
// contract: TLH-007
#[tokio::test]
async fn enf_024_relay_step_9_answers_a_stopped_handshake() {
    let w = World::new().await;
    let mut did = 0;
    let mut next = || {
        did += 1;
        did
    };
    for (scope, rc) in [
        (StopScope::Agent(aid()), "arc_stop_agent"),
        (StopScope::All, "arc_stop_all"),
    ] {
        *w.stop.0.lock().unwrap() = Some(scope);
        let one = error(&json!(1), rc);
        assert_stopped(&post_allowed(&w, next(), INIT).await, Some(&one));
        assert_stopped(&post_allowed(&w, next(), NOTE).await, None);
        let batch = json!([error(&json!("l"), rc)]);
        assert_stopped(&post_allowed(&w, next(), BATCH).await, Some(&batch));
        // Not handshake-only: the 403 stays.
        let (status, _, body) = post_allowed(&w, next(), BODY).await;
        assert_eq!((status, body), err(RelayError::AgentStopped));
        let mixed = format!("[{NOTE},{BODY}]");
        let (status, _, body) = post_allowed(&w, next(), &mixed).await;
        assert_eq!((status, body), err(RelayError::AgentStopped));
    }
    assert_eq!(w.tool.hits(), 0, "nothing is forwarded");
    let results = w
        .ledger
        .records()
        .iter()
        .filter(|r| matches!(r.body(), EntryBody::ToolCallResult(_)))
        .count();
    assert_eq!(
        results, 0,
        "no tool_call_result for a refusal before forwarding"
    );
}

// contract: ENF-024 (a stop engaged after step 9 but before forwarding answers the handshake the
// same way, and forwards nothing)
// contract: STP-001
#[tokio::test]
async fn enf_024_relay_recheck_answers_a_stopped_handshake() {
    let w = World::new().await;
    *w.stop.1.lock().unwrap() = Some(1);
    assert_stopped(
        &post_allowed(&w, 1, INIT).await,
        Some(&error(&json!(1), "arc_stop_all")),
    );
    assert_eq!(w.tool.hits(), 0);
}

// contract: ENF-024 (a stop that cuts a handshake already sent to the tool server answers it with
// -32050 too, and records the result as 599)
// contract: STP-006
#[tokio::test]
async fn enf_024_relay_cut_answers_a_stopped_handshake() {
    let w = World::new().await;
    let _done = w.watch();
    w.tool.set(Reply::Hang);
    let h = w.allow(1, "POST", "/tools/ops/mcp", INIT.as_bytes());
    let call = w.send(post("/tools/ops/mcp", Some(&h), INIT.as_bytes()));
    let stop = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            w.tool.hits(),
            1,
            "the handshake had reached the tool server"
        );
        w.stop.engage(StopScope::Agent(aid()));
    };
    let (answer, ()) =
        tokio::time::timeout(Duration::from_secs(2), async { tokio::join!(call, stop) })
            .await
            .expect("the call ended with the stop");
    assert_stopped(&answer, Some(&error(&json!(1), "arc_stop_agent")));
    let statuses: Vec<u16> = w
        .ledger
        .records()
        .iter()
        .filter_map(|r| match r.body() {
            EntryBody::ToolCallResult(t) => Some(t.status),
            _ => None,
        })
        .collect();
    assert_eq!(statuses, [599]);
}

// contract: ENF-024 (a number id the gate reads as an integer, however it is written, gets the
// stop error too, negative zero as 0; a fraction or one past ±2^53 − 1 keeps the 403)
#[tokio::test]
async fn enf_024_relay_reads_number_ids_as_the_gate_does() {
    let w = World::new().await;
    *w.stop.0.lock().unwrap() = Some(StopScope::Agent(aid()));
    let init = |id: &str| {
        format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"initialize","params":{{"protocolVersion":"2025-11-25"}}}}"#
        )
    };
    let mut did = 0;
    for (written, read) in [
        ("1e3", 1000),
        ("1.0", 1),
        ("-2E1", -20),
        ("9007199254740991", 9_007_199_254_740_991_i64),
        ("-0", 0),
        ("-0.0", 0),
        ("-0e5", 0),
        ("-1e-400", 0),
    ] {
        did += 1;
        let want = error(&json!(read), "arc_stop_agent");
        assert_stopped(&post_allowed(&w, did, &init(written)).await, Some(&want));
    }
    for written in ["1.5", "9007199254740992"] {
        did += 1;
        let (status, _, body) = post_allowed(&w, did, &init(written)).await;
        assert_eq!(
            (status, body),
            err(RelayError::AgentStopped),
            "id {written}"
        );
    }
    assert_eq!(w.tool.hits(), 0);
}
