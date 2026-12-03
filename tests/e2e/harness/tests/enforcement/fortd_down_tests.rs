//! SPA-661: what a governed call gets while fortd is down, and the stub that holds the relay's
//! port for OpenShell's middleware-down check.

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::Duration;

use serde_json::json;

use crate::driver::{CallResult, Outcome};
use crate::ledger::{Entry, Ocsf};
use crate::steps::fortd_down::{
    EXPORT_TIMEOUT_MS, Evidence, RelayStub, closed_unanswered, evidence, refused_dial,
};

fn call(outcome: Outcome, status: Option<u16>, error: Option<serde_json::Value>) -> CallResult {
    CallResult {
        seq: 0,
        label: "governed".to_owned(),
        rep: 0,
        method: "tools/call".to_owned(),
        tool: Some("echo".to_owned()),
        wall_ms: 1_000,
        http_status: status,
        outcome,
        reason_code: None,
        approval_id: None,
        jsonrpc_error: None,
        error,
    }
}

#[test]
fn only_a_connection_closed_without_an_answer_counts_as_the_crash_outcome() {
    // contract: ICP-006
    let reset = json!({"kind": "reset", "errno": null, "detail": "RemoteDisconnected"});
    assert!(closed_unanswered(&call(
        Outcome::Error,
        None,
        Some(reset.clone())
    )));
    // An answer of any kind, or another error, is not it.
    assert!(!closed_unanswered(&call(Outcome::Allowed, Some(200), None)));
    assert!(!closed_unanswered(&call(
        Outcome::Error,
        Some(502),
        Some(reset)
    )));
    let timeout = json!({"kind": "timeout", "errno": null, "detail": "TimeoutError"});
    assert!(!closed_unanswered(&call(
        Outcome::Error,
        None,
        Some(timeout)
    )));
    assert!(!closed_unanswered(&call(Outcome::Error, None, None)));
}

fn event(time: u64, sandbox: &str, message: &str) -> Ocsf {
    Ocsf {
        sandbox: sandbox.to_owned(),
        message: message.to_owned(),
        time,
        ..Ocsf::default()
    }
}

#[test]
fn the_refused_dial_is_the_sandboxs_own_at_the_calls_time() {
    // contract: ICP-006
    // Nightly 2026-11-24 x86: the call at 323415, the refused dials at 323408–323414.
    let refused = "Proxy connection error: Connection refused (os error 111)";
    let at = |t| [event(t, "drv", refused)];
    assert!(refused_dial(&at(323_408), "drv", 323_000, 323_415));
    assert!(
        refused_dial(&at(325_000), "drv", 323_000, 323_415),
        "within the slack"
    );
    assert!(
        !refused_dial(&at(322_999), "drv", 323_000, 323_415),
        "before the call"
    );
    assert!(
        !refused_dial(&at(330_000), "drv", 323_000, 323_415),
        "long after"
    );
    assert!(
        !refused_dial(&at(323_408), "prov", 323_000, 323_415),
        "another sandbox"
    );
    let other = [event(
        323_408,
        "drv",
        "Proxy connection error: tls handshake eof",
    )];
    assert!(!refused_dial(&other, "drv", 323_000, 323_415));
}

fn entry(kind: &str, payload: serde_json::Value) -> Entry {
    Entry {
        stream: "agent-drv".to_owned(),
        seq: 1,
        kind: kind.to_owned(),
        ts_ms: None,
        payload,
        decision: serde_json::Value::Null,
    }
}

/// OpenShell's gap record as the ledger keeps it (enforcement on fort-build, 2026-11-25).
fn loss(sandbox: &str, origin: &str, since: u64, dropped: u64) -> Entry {
    entry(
        "loss",
        json!({"cause": "openshell_reported", "dropped": dropped, "gateway_name": "fort",
               "origin": origin, "sandbox_id": sandbox, "since_unix_ms": since,
               "source": "openshell_otlp"}),
    )
}

fn refused_ocsf(sandbox: &str, time: u64) -> Entry {
    let body = json!({"class_uid": 4001, "time": time,
                      "message": "Proxy connection error: Connection refused (os error 111)",
                      "container": {"uid": sandbox}});
    entry(
        "ocsf",
        json!({"body": body.to_string(), "sandbox_id": sandbox, "origin": "supervisor"}),
    )
}

#[test]
fn the_outage_evidence_is_the_refused_dial_or_openshells_reported_loss() {
    // contract: ICP-006
    // Coordinator decision #10 on #432. The call began at 24_300, its own time 24_700; fortd was
    // back at 27_300. The run's gap record: 11 dropped, stamped 26_617.
    let window = (24_300, 24_700, 27_300);
    let refused = [refused_ocsf("drv", 24_690)];
    assert_eq!(
        evidence(&refused, "drv", window),
        Some(Evidence::RefusedDial)
    );
    let reported = [loss("drv", "supervisor", 26_617, 11)];
    let seen = evidence(&reported, "drv", window);
    assert_eq!(seen, Some(Evidence::ReportedLoss(11)));
    assert_eq!(
        seen.map(|e| e.to_string()).as_deref(),
        Some("reported_loss (dropped 11)")
    );
    assert_eq!(Evidence::RefusedDial.to_string(), "refused_dial");
    // At the window's end exactly it counts; a loss of the wrong sandbox, origin or cause, of none
    // dropped, or outside the window does not.
    let last = 27_300 + EXPORT_TIMEOUT_MS;
    assert!(evidence(&[loss("drv", "supervisor", last, 1)], "drv", window).is_some());
    let mut wrong_cause = loss("drv", "supervisor", 26_617, 11);
    wrong_cause.payload["cause"] = json!("ingest_refused");
    let mut not_loss = loss("drv", "supervisor", 26_617, 11);
    not_loss.kind = "ocsf".to_owned();
    let mut no_time = loss("drv", "supervisor", 26_617, 11);
    no_time.payload["since_unix_ms"] = serde_json::Value::Null;
    for (why, e) in [
        ("another sandbox", loss("prov", "supervisor", 26_617, 11)),
        ("the gateway's", loss("drv", "gateway", 26_617, 11)),
        ("before the call", loss("drv", "supervisor", 24_299, 11)),
        ("after the window", loss("drv", "supervisor", last + 1, 11)),
        ("none dropped", loss("drv", "supervisor", 26_617, 0)),
        ("another cause", wrong_cause),
        ("not a loss entry", not_loss),
        ("no time", no_time),
    ] {
        assert_eq!(evidence(&[e], "drv", window), None, "{why}");
    }
    // Neither: no evidence, so the step fails as before.
    assert_eq!(evidence(&[], "drv", window), None);
    let other_dial = [refused_ocsf("prov", 24_690)];
    assert_eq!(evidence(&other_dial, "drv", window), None);
}

#[test]
fn the_relay_stub_accepts_reads_and_never_answers() {
    // contract: ICP-006
    let stub = RelayStub::start("127.0.0.1:0").unwrap();
    let addr = stub.addr();
    let mut client = TcpStream::connect(addr).unwrap();
    client
        .write_all(b"POST /tools/echo/mcp HTTP/1.1\r\n\r\n")
        .unwrap();
    client
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut buf = [0u8; 16];
    // Nothing comes back while it runs: a read times out (or ends) with no byte.
    assert!(matches!(client.read(&mut buf), Err(_) | Ok(0)));
    std::thread::sleep(Duration::from_millis(100));
    let (accepted, received) = stub.stop();
    assert_eq!(accepted, 1);
    assert_eq!(received, 33);
    // Stopped: the port is free again.
    assert!(std::net::TcpListener::bind(addr).is_ok());
}
