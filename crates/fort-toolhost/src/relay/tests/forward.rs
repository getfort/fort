//! Steps 15–17: TLH-008, streaming, timeouts and the result record (TLH-015).

use std::time::Instant;

use fort_core::ledger_payload::{EntryBody, ToolCallResult};

use super::*;

fn results(w: &World) -> Vec<ToolCallResult> {
    w.ledger
        .records()
        .into_iter()
        .filter_map(|r| match r.body() {
            EntryBody::ToolCallResult(t) => Some(t.clone()),
            _ => None,
        })
        .collect()
}

// contract: TLH-008 (only the allowlist goes upstream, with the relay's own x-fort-*; only the
// response allowlist comes back)
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one row per §3.8 header rule")]
async fn tlh_008_header_hygiene() {
    let w = World::new().await;
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let mut req = post("/tools/ops/mcp", Some(&h), BODY.as_bytes());
    for (k, v) in [
        ("content-type", "application/json"),
        ("accept", "application/json"),
        ("mcp-protocol-version", "2025-06-18"),
        ("last-event-id", "e1"),
        ("authorization", "Bearer agent-secret"),
        ("proxy-authorization", "Basic x"),
        ("cookie", "c=1"),
        ("x-fort-agent", "spoofed"),
        ("x-fort-project", "spoofed"),
        ("x-fort-request", "spoofed"),
        ("x-fort-relay-token", "spoofed"),
        ("x-forwarded-for", "10.0.0.1"),
        ("x-forwarded-host", "evil"),
        ("forwarded", "for=10.0.0.1"),
        ("accept-encoding", "gzip"),
        ("connection", "x-evil"),
        ("keep-alive", "timeout=5"),
        ("te", "trailers"),
        ("upgrade", "h2c"),
        ("proxy-connection", "keep-alive"),
        ("x-custom", "1"),
    ] {
        req.headers_mut().append(k, v.parse().unwrap());
    }
    let (status, headers, _) = w.send(req).await;
    assert_eq!(status, StatusCode::OK);
    let seen = w.tool.seen.lock().unwrap();
    let up = &seen[0].headers;
    for gone in [
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-fort-attest",
        "x-forwarded-for",
        "x-forwarded-host",
        "forwarded",
        "accept-encoding",
        "keep-alive",
        "te",
        "upgrade",
        "proxy-connection",
        "x-custom",
    ] {
        assert!(!up.contains_key(gone), "{gone} reached the tool server");
    }
    assert!(up.get("connection").is_none_or(|v| v != "x-evil"));
    let did = DecisionId::from_ulid(ulid::Ulid(1)).to_string();
    for (k, v) in [
        ("x-fort-agent", AID),
        ("x-fort-project", "sre"),
        ("x-fort-request", did.as_str()),
        ("x-fort-relay-token", TOKEN),
        ("content-type", "application/json"),
        ("accept", "application/json"),
        ("mcp-protocol-version", "2025-06-18"),
        ("last-event-id", "e1"),
    ] {
        assert_eq!(up.get_all(k).iter().collect::<Vec<_>>(), [v], "{k}");
    }
    assert_eq!(up["content-length"], BODY.len().to_string());
    assert_eq!(up["host"], w.tool.addr.to_string());
    assert!(!headers.contains_key("set-cookie") && !headers.contains_key("server"));
    assert_eq!(headers["content-type"], "application/json");
}

// Each SSE event reaches the client before the next is sent; an idle stream is cut (599).
#[tokio::test]
async fn relay_sse_passthrough_timing() {
    let w = World::with(Opts {
        relay: RelayConfig {
            sse_idle_timeout_secs: 1,
            ..RelayConfig::default()
        },
        ..Opts::default()
    })
    .await;
    w.tool
        .set(Reply::Sse(vec![(0, "data: 1\n\n"), (400, "data: 2\n\n")]));
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let r = w
        .relay
        .handle(
            post("/tools/ops/mcp", Some(&h), BODY.as_bytes()),
            "127.0.0.1:40000".parse().unwrap(),
        )
        .await;
    assert_eq!(r.headers()["x-accel-buffering"], "no");
    let mut body = r.into_body();
    let t0 = Instant::now();
    let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(first, "data: 1\n\n");
    assert!(
        t0.elapsed() < Duration::from_millis(300),
        "event 1 arrived before event 2 was sent"
    );
    let second = body.frame().await.unwrap().unwrap().into_data().unwrap();
    assert_eq!(second, "data: 2\n\n");
    assert!(
        body.frame().await.unwrap().is_err(),
        "the idle timeout cuts the stream"
    );
    drop(body);
    assert_eq!(results(&w)[0].status, 599);
}

// A refused connection is 502 and still recorded.
#[tokio::test]
async fn relay_connect_refused_502() {
    let w = World::new().await;
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let route = UpstreamRoute {
        path: Arc::from("/mcp"),
        max_body_bytes: 1_048_576,
        response_headers: Duration::from_secs(2),
    };
    let token = Arc::new(Zeroizing::new(TOKEN.to_owned()));
    w.endpoints.set(
        agent().project_id,
        "ops".parse().unwrap(),
        Some(Serving::new(dead, 1, token, route)),
    );
    let (status, _, body) = w.call(1).await;
    assert_eq!((status, body), err(RelayError::ToolUnreachable));
    assert_eq!(results(&w)[0].status, 502);
}

// No response headers within the rev's timeout is 504.
#[tokio::test]
async fn relay_headers_timeout_504() {
    let w = World::new().await;
    w.tool.set(Reply::Hang);
    let (status, _, body) = w.call(1).await;
    assert_eq!((status, body), err(RelayError::ToolTimeout));
    assert_eq!(results(&w)[0].status, 504);
}

// A body that stalls past the read timeout is 408 with no body.
#[tokio::test]
async fn relay_body_read_timeout_408() {
    let w = World::with(Opts {
        relay: RelayConfig {
            body_read_timeout_secs: 1,
            ..RelayConfig::default()
        },
        ..Opts::default()
    })
    .await;
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Frame<Bytes>, Infallible>>(1);
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let body = StreamBody::new(super::futures_util_shim::Rx(rx));
    let req = Request::builder()
        .method("POST")
        .uri("/tools/ops/mcp")
        .header("x-fort-attest", h)
        .body(body)
        .unwrap();
    let r = w
        .relay
        .handle(req, "127.0.0.1:40000".parse().unwrap())
        .await;
    assert_eq!(r.status(), StatusCode::REQUEST_TIMEOUT);
    assert_eq!(r.headers()["connection"], "close");
    assert!(r.into_body().collect().await.unwrap().to_bytes().is_empty());
    assert_eq!(w.tool.hits(), 0);
    drop(tx);
}

// A JSON response over `max_response_bytes` is cut and recorded as 599.
#[tokio::test]
async fn relay_response_cap_599() {
    let w = World::with(Opts {
        relay: RelayConfig {
            max_response_bytes: 10,
            ..RelayConfig::default()
        },
        ..Opts::default()
    })
    .await;
    w.tool.set(Reply::Bytes(100));
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let r = w
        .relay
        .handle(
            post("/tools/ops/mcp", Some(&h), BODY.as_bytes()),
            "127.0.0.1:40000".parse().unwrap(),
        )
        .await;
    assert!(r.into_body().collect().await.is_err());
    assert_eq!(results(&w)[0].status, 599);
}

// contract: TLH-015 (each forwarded request writes one tool_call_result, never content)
#[tokio::test]
async fn relay_tool_call_result_recorded() {
    let w = World::new().await;
    assert_eq!(w.call(1).await.0, StatusCode::OK);
    let got = results(&w);
    assert_eq!(got.len(), 1);
    let r = &got[0];
    assert_eq!(
        (r.decision_id, r.server.as_str(), r.method.as_str()),
        (DecisionId::from_ulid(ulid::Ulid(1)), "ops", "POST")
    );
    assert_eq!(
        (r.status, r.req_bytes, r.rev),
        (200, u32::try_from(BODY.len()).unwrap(), 1)
    );
    assert!(r.resp_bytes > 0);
}

// contract: TLH-015 (a client that goes away while the tool server works still leaves its
// tool_call_result, recorded as 599)
#[tokio::test]
async fn relay_client_gone_before_headers_recorded() {
    let w = World::new().await;
    w.tool.set(Reply::Hang);
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let req = post("/tools/ops/mcp", Some(&h), BODY.as_bytes());
    let peer = "127.0.0.1:40000".parse().unwrap();
    // The client goes away only once the tool server has been reached, however long a loaded
    // machine takes to get there (a fixed 300 ms wait failed on a hosted runner, SPA-336); it is
    // still gone before any headers, because the tool server hangs.
    let mut handle = Box::pin(w.relay.handle(req, peer));
    let reached = async {
        while w.tool.hits() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        _ = &mut handle => panic!("the relay answered although the tool server hangs"),
        reached = tokio::time::timeout(Duration::from_secs(10), reached) => {
            assert!(reached.is_ok(), "the relay never reached the tool server");
        }
    }
    drop(handle); // the client gives up
    assert_eq!(w.tool.hits(), 1);
    let got = results(&w);
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].status, got[0].resp_bytes), (599, 0));
}

// contract: TLH-015 (a client that stops reading cannot hold a stream past its cap: it is cut,
// recorded as 599, and its permits and ledger slot are released)
#[tokio::test]
async fn relay_stalled_client_cut_at_total_cap() {
    let w = World::with(Opts {
        relay: RelayConfig {
            max_request_secs: 1,
            ..RelayConfig::default()
        },
        ..Opts::default()
    })
    .await;
    w.tool.set(Reply::Sse(vec![
        (0, "data: 1\n\n"),
        (0, "data: 2\n\n"),
        (0, "data: 3\n\n"),
    ]));
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let peer = "127.0.0.1:40000".parse().unwrap();
    let held = w
        .relay
        .handle(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()), peer)
        .await;
    assert_eq!(held.status(), StatusCode::OK);
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    let got = results(&w);
    assert_eq!(
        got.len(),
        1,
        "recorded while the client still holds the response unread"
    );
    assert_eq!(got[0].status, 599);
    let ended = held.into_body().collect().await;
    assert!(
        ended.is_err(),
        "a cut stream ends in an error, never cleanly"
    );
}

// contract: TLH-015 (`max_request_secs` caps the whole request: time spent waiting for the
// response headers counts, so a late answer that keeps streaming is cut at the same deadline)
#[tokio::test]
async fn relay_total_cap_counts_header_wait() {
    let w = World::with(Opts {
        relay: RelayConfig {
            max_request_secs: 2,
            ..RelayConfig::default()
        },
        ..Opts::default()
    })
    .await;
    let events = (0..20).map(|_| (200, "data: x\n\n")).collect();
    w.tool
        .set(Reply::Delayed(1_500, Box::new(Reply::Sse(events))));
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let t0 = Instant::now();
    let r = w
        .relay
        .handle(
            post("/tools/ops/mcp", Some(&h), BODY.as_bytes()),
            "127.0.0.1:40000".parse().unwrap(),
        )
        .await;
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.into_body().collect().await.is_err(), "the stream is cut");
    let took = t0.elapsed();
    assert!(
        took < Duration::from_millis(2_600),
        "cut 2 s after forwarding began, not 2 s after the headers: {took:?}"
    );
    assert_eq!(results(&w)[0].status, 599);
}

// contract: TLH-015 (a tool server's own header timeout never outlasts `max_request_secs`: no
// headers within the cap is 504, recorded)
#[tokio::test]
async fn relay_header_wait_bounded_by_total_cap() {
    let w = World::with(Opts {
        relay: RelayConfig {
            max_request_secs: 1,
            ..RelayConfig::default()
        },
        ..Opts::default()
    })
    .await;
    // The test route waits up to 2 minutes for headers; the tool server never answers.
    w.tool.set(Reply::Hang);
    let t0 = Instant::now();
    let (status, _, _) = w.call(1).await;
    let took = t0.elapsed();
    assert_eq!(status, StatusCode::GATEWAY_TIMEOUT);
    assert!(
        took < Duration::from_millis(1_600),
        "cut at the 1 s cap: {took:?}"
    );
    assert_eq!(results(&w)[0].status, 504);
}
