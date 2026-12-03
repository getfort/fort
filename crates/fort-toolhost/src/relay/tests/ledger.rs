//! TLH-012 (rate-limited `relay_rejected`), `relay_unavailable` and the docker0 listener.

use fort_core::Clock as _;
use fort_core::ledger_payload::{EntryBody, RelayRejected, RelayRejection};
use tokio_util::sync::CancellationToken;

use super::super::RelayState;
use super::*;

fn rejected(w: &World) -> Vec<RelayRejected> {
    w.ledger
        .records()
        .into_iter()
        .filter_map(|r| match r.body() {
            EntryBody::RelayRejected(x) => Some(x.clone()),
            _ => None,
        })
        .collect()
}

async fn invalid(w: &World, n: usize) {
    for _ in 0..n {
        let (status, _, _) = w
            .send(post("/tools/ops/mcp", Some("v1.x.y"), BODY.as_bytes()))
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
}

// contract: TLH-012 (100 invalid attestations in 1 s → one record with count 100)
#[tokio::test]
async fn tlh_012_rejection_ledger() {
    let w = World::new().await;
    invalid(&w, 100).await;
    w.relay.rejections.flush(w.clock.now());
    assert!(rejected(&w).is_empty(), "nothing before the window ends");
    w.clock
        .set_wall(TimestampMs::from_millis(TS * 1000 + 1_000));
    w.relay.rejections.flush(w.clock.now());
    let got = rejected(&w);
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].reason, got[0].count, got[0].sandbox_id.as_deref()),
        (RelayRejection::AttestInvalid, 100, None)
    );
}

// contract: TLH-012 (a peer that is not one of the host's addresses is refused and counted as
// peer_rejected; nothing reaches the tool server)
#[tokio::test]
async fn tlh_012_peer_rejected() {
    let w = World::new().await;
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let req = post("/tools/ops/mcp", Some(&h), BODY.as_bytes());
    let r = w.relay.handle(req, "10.0.0.9:40000".parse().unwrap()).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    let body = r.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, Bytes::from(RelayError::PeerRejected.body()));
    assert_eq!(w.tool.hits(), 0);
    w.clock
        .set_wall(TimestampMs::from_millis(TS * 1000 + 1_000));
    w.relay.rejections.flush(w.clock.now());
    let got = rejected(&w);
    assert_eq!(got.len(), 1);
    assert_eq!(
        (got[0].reason, got[0].count),
        (RelayRejection::PeerRejected, 1)
    );
}

// contract: TLH-012 (the counts survive a full ledger and are written on recovery)
#[tokio::test]
async fn tlh_012_rejection_ledger_backpressure() {
    let w = World::new().await;
    w.ledger.set_backpressure(true);
    invalid(&w, 40).await;
    w.clock
        .set_wall(TimestampMs::from_millis(TS * 1000 + 1_000));
    w.relay.rejections.flush(w.clock.now());
    invalid(&w, 60).await;
    w.clock
        .set_wall(TimestampMs::from_millis(TS * 1000 + 2_000));
    w.relay.rejections.flush(w.clock.now());
    w.ledger.set_backpressure(false);
    w.relay.rejections.flush(w.clock.now());
    let got = rejected(&w);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].count, 100);
}

struct Moving(Mutex<Option<Ipv4Addr>>);

impl HostAddrs for Moving {
    fn interface_v4(&self, name: &str) -> Option<Ipv4Addr> {
        assert_eq!(name, "docker0");
        *self.0.lock().unwrap()
    }
    fn local_ips(&self) -> HashSet<IpAddr> {
        HashSet::from([IpAddr::V4(Ipv4Addr::LOCALHOST)])
    }
}

fn unavailable(w: &World) -> usize {
    w.ledger
        .records()
        .iter()
        .filter(|r| matches!(r.body(), EntryBody::RelayUnavailable(_)))
        .count()
}

// contract: TLH-013 (the listener binds docker0's current address and port only, follows it
// when it moves or disappears, and records one relay_unavailable per outage)
#[tokio::test(start_paused = true)]
async fn relay_rebinds_on_docker0_change() {
    let w = World::new().await;
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addrs = Arc::new(Moving(Mutex::new(None)));
    let server = w.server(addrs.clone(), port);
    let status = server.status();
    let stop = CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(status.state(), RelayState::Unavailable);
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(unavailable(&w), 1, "one record per outage, not per retry");
    // docker0 appears (not openshell.docker0_ip): served, but degraded.
    *addrs.0.lock().unwrap() = Some(Ipv4Addr::LOCALHOST);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(status.state(), RelayState::Degraded);
    tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    // docker0 goes: the 60 s check drops the listener; a new outage is recorded.
    *addrs.0.lock().unwrap() = None;
    tokio::time::sleep(Duration::from_secs(61)).await;
    assert_eq!(status.state(), RelayState::Unavailable);
    assert_eq!(unavailable(&w), 2);
    *addrs.0.lock().unwrap() = Some(Ipv4Addr::LOCALHOST);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(status.state(), RelayState::Degraded);
    stop.cancel();
    task.await.unwrap();
}

// Shutdown drains: a request still open after the drain is cut, its result recorded, and `run`
// returns only after that (design/06 §3.3 step 5, before the ledger closes).
#[tokio::test(start_paused = true)]
#[allow(
    clippy::too_many_lines,
    reason = "one shutdown, walked through in order"
)]
async fn relay_shutdown_drains_connections() {
    use tokio::io::AsyncWriteExt as _;
    let w = World::new().await;
    w.tool.set(Reply::Hang);
    // Headers would take longer than the drain, so the drain has to cut the request.
    let route = UpstreamRoute {
        path: Arc::from("/mcp"),
        max_body_bytes: 1_048_576,
        response_headers: Duration::from_mins(1),
    };
    let token = Arc::new(Zeroizing::new(TOKEN.to_owned()));
    let serving = Serving::new(w.tool.addr, 1, token, route);
    w.endpoints
        .set(agent().project_id, "ops".parse().unwrap(), Some(serving));
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addrs = Arc::new(Moving(Mutex::new(Some(Ipv4Addr::LOCALHOST))));
    let server = w.server(addrs, port);
    let stop = CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));
    tokio::time::sleep(Duration::from_millis(10)).await;
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let head = format!(
        "POST /tools/ops/mcp HTTP/1.1\r\nhost: relay\r\nx-fort-attest: {h}\r\ncontent-length: {}\r\n\r\n{BODY}",
        BODY.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    while w.tool.hits() == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // A rejection inside the current window is written by the final flush.
    let mut bad = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let invalid = "POST /tools/ops/mcp HTTP/1.1\r\nhost: relay\r\nx-fort-attest: v1.x.y\r\ncontent-length: 0\r\n\r\n";
    bad.write_all(invalid.as_bytes()).await.unwrap();
    let mut answer = [0u8; 12];
    tokio::io::AsyncReadExt::read_exact(&mut bad, &mut answer)
        .await
        .unwrap();
    assert_eq!(&answer, b"HTTP/1.1 401");
    stop.cancel();
    task.await.unwrap();
    let counts: Vec<u32> = w
        .ledger
        .records()
        .iter()
        .filter_map(|r| match r.body() {
            EntryBody::RelayRejected(x) => Some(x.count),
            _ => None,
        })
        .collect();
    assert_eq!(counts, [1], "the pending rejection was flushed at shutdown");
    let results = w
        .ledger
        .records()
        .iter()
        .filter_map(|r| match r.body() {
            EntryBody::ToolCallResult(t) => Some(t.status),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        results,
        [599],
        "the cut request was recorded before run returned"
    );
}

// Shutdown with a stream already answering: the cut connection ends its response pump, whose
// tool_call_result is recorded before `run` returns.
#[tokio::test(start_paused = true)]
async fn relay_shutdown_cuts_open_streams() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let w = World::new().await;
    w.tool.set(Reply::Sse(vec![(0, "data: 1\n\n")]));
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addrs = Arc::new(Moving(Mutex::new(Some(Ipv4Addr::LOCALHOST))));
    let server = w.server(addrs, port);
    let stop = CancellationToken::new();
    let task = tokio::spawn(server.run(stop.clone()));
    tokio::time::sleep(Duration::from_millis(10)).await;
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let mut s = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let head = format!(
        "POST /tools/ops/mcp HTTP/1.1\r\nhost: relay\r\nx-fort-attest: {h}\r\ncontent-length: {}\r\n\r\n{BODY}",
        BODY.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut seen = Vec::new();
    while !String::from_utf8_lossy(&seen).contains("data: 1") {
        let mut buf = [0u8; 256];
        let n = s.read(&mut buf).await.unwrap();
        assert!(n > 0, "the stream answered");
        seen.extend_from_slice(&buf[..n]);
    }
    stop.cancel();
    task.await.unwrap();
    let results: Vec<(u16, u32)> = w
        .ledger
        .records()
        .iter()
        .filter_map(|r| match r.body() {
            EntryBody::ToolCallResult(t) => Some((t.status, t.resp_bytes)),
            _ => None,
        })
        .collect();
    assert_eq!(
        results,
        [(599, 9)],
        "recorded, as incomplete, before run returned"
    );
}

/// One request through the listener on a connection that closes after the answer; returns the
/// raw answer.
async fn through_listener(w: &World, port: u16, did: u128) -> String {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let h = w.allow(did, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let mut s = loop {
        if let Ok(s) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
            break s;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    let head = format!(
        "POST /tools/ops/mcp HTTP/1.1\r\nhost: relay\r\nconnection: close\r\nx-fort-attest: {h}\r\ncontent-length: {}\r\n\r\n{BODY}",
        BODY.len()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    s.read_to_end(&mut answer).await.unwrap();
    String::from_utf8(answer).unwrap()
}

// contract: TLH-015 (a response the tool server finished is recorded with its own status, even
// when hyper drops the client's body without polling it: an empty 202, or a body sent in full)
#[tokio::test]
async fn relay_finished_responses_recorded_through_listener() {
    let w = World::new().await;
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let addrs = Arc::new(Moving(Mutex::new(Some(Ipv4Addr::LOCALHOST))));
    let stop = CancellationToken::new();
    let task = tokio::spawn(w.server(addrs, port).run(stop.clone()));
    let mut want = Vec::new();
    for did in 1..=16 {
        let (reply, status, bytes) = if did % 2 == 0 {
            (Reply::Json(r#"{"ok":1}"#), 200, 8)
        } else {
            (Reply::Accepted, 202, 0)
        };
        w.tool.set(reply);
        let answer = through_listener(&w, port, did).await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{answer}"
        );
        want.push((status, bytes));
    }
    stop.cancel();
    task.await.unwrap();
    let got: Vec<(u16, u32)> = w
        .ledger
        .records()
        .iter()
        .filter_map(|r| match r.body() {
            EntryBody::ToolCallResult(t) => Some((t.status, t.resp_bytes)),
            _ => None,
        })
        .collect();
    assert_eq!(got, want, "no finished response is recorded as 599");
}
