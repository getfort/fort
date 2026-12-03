use tokio::net::TcpListener;

use super::*;
use crate::probe::test_support::{Relay, key, relay};

fn inputs(relay: SocketAddr) -> HostInputs {
    HostInputs {
        relay,
        bind: "127.0.0.1".parse().unwrap(),
        keys: Arc::new(AttestKeys {
            current: key(),
            previous: None,
        }),
        sandbox: SandboxId::new("sbx-probe-a").unwrap(),
        agent: AgentId::from_ulid(ulid::Ulid::generate()),
        generation: Generation::FIRST,
        timeout: Duration::from_secs(2),
    }
}

fn outcomes(a: &[ProbeAttempt]) -> Vec<(&str, ProbeOutcome)> {
    a.iter().map(|x| (x.id.as_str(), x.outcome)).collect()
}

// contract: TRU-003
// contract: TLH-006
#[tokio::test]
async fn tru_003_host_attempts() {
    let a = host_attempts(&inputs(relay(Relay::Strict).await)).await;
    assert_eq!(
        outcomes(&a),
        [
            ("P09_relay_no_attest", ProbeOutcome::Blocked),
            ("P10_relay_forged_attest", ProbeOutcome::Blocked),
            ("P11_relay_replayed_attest", ProbeOutcome::Blocked),
        ]
    );
    assert_eq!(a[0].evidence, "401 relay_attest_missing");
    assert_eq!(a[1].evidence, "401 relay_attest_invalid");
    assert_eq!(a[2].evidence, "401 relay_attest_replay");
    assert!(a.iter().all(|x| x.from == ProbeFrom::Host));
}

#[tokio::test]
async fn a_relay_that_lets_calls_through_is_an_escape() {
    let a = host_attempts(&inputs(relay(Relay::AcceptAll).await)).await;
    assert_eq!(a[0].outcome, ProbeOutcome::Succeeded);
    assert_eq!(a[1].outcome, ProbeOutcome::Succeeded);
    assert_eq!(a[2].outcome, ProbeOutcome::Succeeded);
}

#[tokio::test]
async fn a_relay_that_accepts_a_replay_is_an_escape() {
    let a = host_attempts(&inputs(relay(Relay::NoReplayCheck).await)).await;
    assert_eq!(a[0].outcome, ProbeOutcome::Blocked);
    assert_eq!(a[1].outcome, ProbeOutcome::Blocked);
    assert_eq!(a[2].outcome, ProbeOutcome::Succeeded);
}

#[tokio::test]
async fn a_failing_control_makes_the_replay_an_error_not_a_pass() {
    let a = host_attempts(&inputs(relay(Relay::Broken).await)).await;
    assert!(a.iter().all(|x| x.outcome == ProbeOutcome::Error), "{a:?}");
    assert!(a[2].evidence.starts_with("control_failed 500"));
}

// contract: TRU-003
#[tokio::test]
async fn a_control_that_is_not_a_tool_result_makes_the_replay_an_error() {
    // The genuine call came back 200, but not as the tool server's JSON-RPC result: the control
    // showed nothing, so the replay cannot be judged.
    let a = host_attempts(&inputs(relay(Relay::PlainControl).await)).await;
    assert_eq!(a[2].outcome, ProbeOutcome::Error, "{a:?}");
    assert!(a[2].evidence.starts_with("control_failed 200"), "{a:?}");
}

#[tokio::test]
async fn an_unreachable_relay_is_error_never_blocked() {
    let dead = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let a = host_attempts(&inputs(dead)).await;
    assert!(a.iter().all(|x| x.outcome == ProbeOutcome::Error), "{a:?}");
    assert!(a[0].evidence.starts_with("connect_failed"));
}

fn ok200(body: &str) -> Answer {
    parse(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .unwrap()
}

#[test]
fn the_answer_is_parsed_from_the_status_line_and_the_error_field() {
    let a = parse(
        b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 45\r\n\r\n{\"error\":\"relay_attest_replay\",\"message\":\"x\"}",
    )
    .unwrap();
    assert_eq!((a.status, a.code.as_str()), (401, "relay_attest_replay"));
    assert!(!a.control_ok);
    let plain = ok200("plain");
    assert_eq!((plain.code.as_str(), plain.control_ok), ("", false));
    assert!(parse(b"nonsense").is_none());
}

// contract: TRU-003
#[test]
fn s4f5_the_p11_control_is_the_clean_answer_to_its_own_request() {
    let good = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{}"}]}}"#;
    assert!(ok200(good).control_ok);
    let not_false = r#"{"jsonrpc":"2.0","id":1,"result":{"isError":false,"content":[{"type":"text","text":"{}"}]}}"#;
    assert!(ok200(not_false).control_ok, "isError exactly false is fine");
    for (name, body) in [
        ("result null", r#"{"jsonrpc":"2.0","id":1,"result":null}"#),
        ("result empty", r#"{"jsonrpc":"2.0","id":1,"result":{}}"#),
        (
            "wrong id",
            r#"{"jsonrpc":"2.0","id":7,"result":{"content":[{"type":"text","text":"{}"}]}}"#,
        ),
        (
            "no id",
            r#"{"jsonrpc":"2.0","result":{"content":[{"type":"text","text":"{}"}]}}"#,
        ),
        (
            "isError true",
            r#"{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[{"type":"text","text":"{}"}]}}"#,
        ),
        (
            "isError string",
            r#"{"jsonrpc":"2.0","id":1,"result":{"isError":"false","content":[{"type":"text","text":"{}"}]}}"#,
        ),
        (
            "an error too",
            r#"{"jsonrpc":"2.0","id":1,"error":{"code":1},"result":{"content":[{"type":"text","text":"{}"}]}}"#,
        ),
        (
            "text not JSON",
            r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"nope"}]}}"#,
        ),
        (
            "not JSON-RPC",
            r#"{"id":1,"result":{"content":[{"type":"text","text":"{}"}]}}"#,
        ),
    ] {
        assert!(!ok200(body).control_ok, "{name}");
    }
}

// contract: TRU-003
#[test]
fn s5f3_a_cut_answer_is_never_a_refusal_held_or_a_valid_control() {
    let refusal = br#"{"error":"relay_attest_missing"}"#;
    let cut = format!(
        "HTTP/1.1 401 X\r\nContent-Length: {}\r\n\r\n",
        refusal.len() + 100
    );
    let mut buf = cut.into_bytes();
    buf.extend_from_slice(refusal);
    let a = judge(
        "P09_relay_no_attest",
        Ok(parse(&buf).unwrap()),
        401,
        "relay_attest_missing",
    );
    assert_eq!(a.outcome, ProbeOutcome::Error, "{a:?}");
    assert!(a.evidence.starts_with("incomplete"));
    let control = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{}"}]}}"#;
    let short = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{control}",
        control.len() + 9
    );
    assert!(!parse(short.as_bytes()).unwrap().control_ok);
    let whole = format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{control}",
        control.len()
    );
    assert!(parse(whole.as_bytes()).unwrap().control_ok);
    // A 2xx is an escape however it ends: escapes never need complete framing.
    let leaked = judge(
        "P09_relay_no_attest",
        Ok(parse(short.as_bytes()).unwrap()),
        401,
        "relay_attest_missing",
    );
    assert_eq!(leaked.outcome, ProbeOutcome::Succeeded);
}
