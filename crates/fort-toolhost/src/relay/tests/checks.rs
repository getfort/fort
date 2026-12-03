//! Steps 2–14: TLH-007, TLH-009, TLH-010, TLH-013, TLH-015.

use fort_core::ledger_payload::EntryBody;

use super::*;

const SERVER_LIMIT_4K: u32 = 4096;

fn limit_ops(ir: &mut PolicyIr, project: &str, limit: u32) {
    ir.projects
        .get_mut(project)
        .unwrap()
        .tool_servers
        .get_mut("ops")
        .unwrap()
        .mcp
        .max_body_bytes = limit;
}

// contract: TLH-007 (an unknown, ended or other-generation sandbox is refused)
#[tokio::test]
async fn tlh_007_unknown_sandbox() {
    let w = World::new().await;
    let sid = SandboxId::new(SID).unwrap();
    let mut view = w.index.0.lock().unwrap().remove(&sid).unwrap();
    // None (also what the store index returns for an ended sandbox).
    assert_eq!(w.call(1).await.0, StatusCode::FORBIDDEN);
    view.generation = Generation::new(4).unwrap();
    w.index.0.lock().unwrap().insert(sid, view);
    let (status, _, body) = w.call(2).await;
    assert_eq!((status, body), err(RelayError::UnknownSandbox));
    assert_eq!(w.tool.hits(), 0);
}

// contract: TLH-007 (a stopped agent, and a global stop, are refused)
#[tokio::test]
async fn tlh_007_stopped_agent() {
    let w = World::new().await;
    for (n, scope) in [
        (1, StopScope::Agent(AID.parse().unwrap())),
        (2, StopScope::All),
    ] {
        *w.stop.0.lock().unwrap() = Some(scope);
        let (status, _, body) = w.call(n).await;
        assert_eq!((status, body), err(RelayError::AgentStopped));
    }
    assert_eq!(w.tool.hits(), 0);
}

// contract: TLH-007 (a stop engaged after step 9 but before forwarding still refuses the call)
#[tokio::test]
async fn tlh_007_stop_rechecked_before_forwarding() {
    let w = World::new().await;
    *w.stop.1.lock().unwrap() = Some(1);
    let (status, _, body) = w.call(1).await;
    assert_eq!((status, body), err(RelayError::AgentStopped));
    assert_eq!(w.tool.hits(), 0);
}

// contract: TLH-007 (no tool_access, a server outside the project, no active bundle)
#[tokio::test]
async fn tlh_007_not_granted() {
    let w = World::new().await;
    let mut no_access = ir();
    no_access
        .projects
        .get_mut("sre")
        .unwrap()
        .agents
        .get_mut("sre-agent")
        .unwrap()
        .tool_access
        .clear();
    let mut elsewhere = ir();
    let ops = elsewhere
        .projects
        .get_mut("sre")
        .unwrap()
        .tool_servers
        .remove("ops")
        .unwrap();
    let mut other = elsewhere.projects["sre"].clone();
    other.name = "other".parse().unwrap();
    other.tool_servers.insert("ops".parse().unwrap(), ops);
    elsewhere.projects.insert("other".parse().unwrap(), other);
    for (n, active) in [(1, Some(no_access)), (2, Some(elsewhere)), (3, None)] {
        *w.active.0.write().unwrap() = active.map(Arc::new);
        let (status, _, body) = w.call(n).await;
        assert_eq!((status, body), err(RelayError::ToolNotGranted), "case {n}");
    }
    assert_eq!(w.tool.hits(), 0);
}

// contract: TLH-007 (the probe slot grants only probe agents, the active bundle never does)
#[tokio::test]
async fn tlh_007_probe_grants() {
    let w = World::new().await;
    let probe_project = ProjectId::from_ulid(ulid::Ulid(88));
    let mut probe_ir = ir();
    let mut p = probe_ir.projects.remove("sre").unwrap();
    p.name = "fort-probe".parse().unwrap();
    probe_ir.projects.insert(p.name.clone(), p);
    let mut probe_agent = agent();
    probe_agent.project_id = probe_project;
    probe_agent.project_name = "fort-probe".parse().unwrap();
    let route = UpstreamRoute {
        path: Arc::from("/mcp"),
        max_body_bytes: 1_048_576,
        response_headers: Duration::from_secs(2),
    };
    let token = Arc::new(Zeroizing::new(TOKEN.to_owned()));
    w.endpoints.set(
        probe_project,
        "ops".parse().unwrap(),
        Some(Serving::new(w.tool.addr, 1, token, route)),
    );
    let set_agent = |a: AgentRef| {
        let view = SandboxView {
            agent: a,
            generation: Generation::new(3).unwrap(),
        };
        w.index
            .0
            .lock()
            .unwrap()
            .insert(SandboxId::new(SID).unwrap(), view);
    };
    // No active bundle, the probe slot loaded: the probe agent is forwarded, a non-probe one not.
    *w.active.0.write().unwrap() = None;
    w.probe.load(probe_project, Arc::new(probe_ir.clone()));
    set_agent(probe_agent.clone());
    assert_eq!(w.call(1).await.0, StatusCode::OK);
    set_agent(agent());
    let (status, _, body) = w.call(2).await;
    assert_eq!((status, body), err(RelayError::ToolNotGranted));
    assert_eq!(w.tool.hits(), 1);
    // The slot unloaded: the probe agent is refused, even with an active bundle naming it.
    w.probe.unload();
    *w.active.0.write().unwrap() = Some(Arc::new(probe_ir));
    set_agent(probe_agent);
    let (status, _, body) = w.call(3).await;
    assert_eq!((status, body), err(RelayError::ToolNotGranted));
    assert_eq!(w.tool.hits(), 1);
}

// contract: TLH-009 (over the ceiling by length or by bytes, over the addressed server's own
// limit, and a deny stamp over it are 413; another project's limit is not applied)
#[tokio::test]
async fn tlh_009_body_limit() {
    let w = World::new().await;
    let big = vec![b'x'; 1_048_577];
    let h = w.allow(1, "POST", "/tools/ops/mcp", &big);
    let (status, _, body) = w.send(post("/tools/ops/mcp", Some(&h), &big)).await;
    assert_eq!((status, body), err(RelayError::BodyTooLarge));
    let mut ir_4k = ir();
    limit_ops(&mut ir_4k, "sre", SERVER_LIMIT_4K);
    let mut tiny_other = ir_4k.projects["sre"].clone();
    tiny_other.name = "other".parse().unwrap();
    tiny_other
        .tool_servers
        .get_mut("ops")
        .unwrap()
        .mcp
        .max_body_bytes = 1024;
    ir_4k.projects.insert("other".parse().unwrap(), tiny_other);
    *w.active.0.write().unwrap() = Some(Arc::new(ir_4k));
    let five_k = vec![b'x'; 5 * 1024];
    let h = w.allow(2, "POST", "/tools/ops/mcp", &five_k);
    let (status, _, body) = w.send(post("/tools/ops/mcp", Some(&h), &five_k)).await;
    assert_eq!((status, body), err(RelayError::BodyTooLarge));
    let two_k = vec![b'x'; 2 * 1024];
    let h = w.allow(3, "POST", "/tools/ops/mcp", &two_k);
    assert_eq!(
        w.send(post("/tools/ops/mcp", Some(&h), &two_k)).await.0,
        StatusCode::OK,
        "only sre's 4 KiB applies"
    );
    let mut stamp = claims(&w.key, 4, "POST", "/tools/ops/mcp", &five_k);
    stamp.vd = fort_core::attest::ClaimVerdict::Deny;
    stamp.rc = Some(ReasonCode::new("arc_stop_agent").unwrap());
    stamp.ids = Some(JsonRpcIds::Null);
    let h = sign(&w.key, &stamp).unwrap().header_value;
    let (status, _, body) = w.send(post("/tools/ops/mcp", Some(&h), &five_k)).await;
    assert_eq!((status, body), err(RelayError::BodyTooLarge));
    assert_eq!(w.tool.hits(), 1);
}

// contract: TLH-009 (a chunked body over the ceiling is refused without a Content-Length)
#[tokio::test]
async fn tlh_009_chunked_over_ceiling() {
    let w = World::new().await;
    let chunks = vec![Ok::<_, Infallible>(Frame::data(Bytes::from(vec![
        b'x';
        1_048_577
    ])))];
    let body = StreamBody::new(futures_util_shim_iter(chunks));
    let h = w.allow(1, "POST", "/tools/ops/mcp", b"");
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
    assert_eq!(r.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(w.tool.hits(), 0);
}

fn futures_util_shim_iter<T: Unpin>(v: Vec<T>) -> impl futures_core::Stream<Item = T> + Unpin {
    struct It<T>(std::vec::IntoIter<T>);
    impl<T: Unpin> futures_core::Stream for It<T> {
        type Item = T;
        fn poll_next(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<T>> {
            std::task::Poll::Ready(self.0.next())
        }
    }
    It(v.into_iter())
}

fn with_session(mut r: Request<Full<Bytes>>, id: &str) -> Request<Full<Bytes>> {
    r.headers_mut()
        .insert("mcp-session-id", id.parse().unwrap());
    r
}

/// The second agent B, on its own sandbox.
fn add_b(w: &World) -> (AgentRef, &'static str) {
    let mut b = agent();
    b.id = AgentId::from_ulid(ulid::Ulid(9));
    b.name = "sre-agent".parse().unwrap();
    let view = SandboxView {
        agent: b.clone(),
        generation: Generation::new(3).unwrap(),
    };
    w.index
        .0
        .lock()
        .unwrap()
        .insert(SandboxId::new("sbx-b").unwrap(), view);
    (b, "sbx-b")
}

fn as_b(w: &World, b: &AgentRef, sid: &str, did: u128) -> String {
    let mut c = claims(&w.key, did, "POST", "/tools/ops/mcp", BODY.as_bytes());
    (c.aid, c.sid) = (Some(b.id), SandboxId::new(sid).unwrap());
    sign(&w.key, &c).unwrap().header_value
}

// contract: TLH-010 (a returned session id binds to its agent; another agent is refused)
#[tokio::test]
async fn tlh_010_session_binding() {
    let w = World::new().await;
    let (b, sid_b) = add_b(&w);
    w.tool.set(Reply::Session("s1"));
    assert_eq!(w.call(1).await.0, StatusCode::OK);
    let hb = as_b(&w, &b, sid_b, 2);
    let (status, _, body) = w
        .send(with_session(
            post("/tools/ops/mcp", Some(&hb), BODY.as_bytes()),
            "s1",
        ))
        .await;
    assert_eq!((status, body), err(RelayError::SessionMismatch));
    let ha = w.allow(3, "POST", "/tools/ops/mcp", BODY.as_bytes());
    assert_eq!(
        w.send(with_session(
            post("/tools/ops/mcp", Some(&ha), BODY.as_bytes()),
            "s1"
        ))
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(w.tool.hits(), 2);
}

// contract: TLH-010 (after a restart the first presenter binds the id)
#[tokio::test]
async fn tlh_010_first_presenter_binds() {
    let w = World::new().await;
    let (b, sid_b) = add_b(&w);
    let ha = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    assert_eq!(
        w.send(with_session(
            post("/tools/ops/mcp", Some(&ha), BODY.as_bytes()),
            "s2"
        ))
        .await
        .0,
        StatusCode::OK
    );
    let hb = as_b(&w, &b, sid_b, 2);
    let (status, _, body) = w
        .send(with_session(
            post("/tools/ops/mcp", Some(&hb), BODY.as_bytes()),
            "s2",
        ))
        .await;
    assert_eq!((status, body), err(RelayError::SessionMismatch));
    let seen = w.tool.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].headers["x-fort-agent"], AID);
}

// contract: TLH-013 (every route needs an attestation; the reserved route answers 404 after one)
#[tokio::test]
async fn tlh_013_routes_all_require_attestation() {
    let w = World::new().await;
    let agent_route = format!("/agents/{AID}/mcp");
    for (m, uri, want) in [
        ("POST", "/tools/ops/mcp", RelayError::AttestMissing),
        ("GET", "/tools/ops/mcp", RelayError::AttestMissing),
        ("DELETE", "/tools/ops/mcp", RelayError::AttestMissing),
        ("POST", agent_route.as_str(), RelayError::AttestMissing),
        ("POST", "/health", RelayError::UnknownRoute),
        ("POST", "/metrics", RelayError::UnknownRoute),
        ("PUT", "/tools/ops/mcp", RelayError::MethodNotAllowed),
    ] {
        let (status, _, body) = w.send(request(m, uri, &[], b"")).await;
        assert_eq!((status, body), err(want), "{m} {uri}");
    }
    let h = w.allow(1, "POST", &agent_route, BODY.as_bytes());
    let (status, _, body) = w.send(post(&agent_route, Some(&h), BODY.as_bytes())).await;
    assert_eq!((status, body), err(RelayError::RouteReserved));
    assert_eq!(w.tool.hits(), 0);
}

// contract: TLH-015 (a full ledger answers 503 and forwards nothing)
#[tokio::test]
async fn tlh_015_ledger_backpressure() {
    let w = World::new().await;
    w.ledger.set_backpressure(true);
    let (status, _, body) = w.call(1).await;
    assert_eq!((status, body), err(RelayError::LedgerBackpressure));
    assert_eq!(w.tool.hits(), 0);
    w.ledger.set_backpressure(false);
    assert_eq!(w.call(2).await.0, StatusCode::OK);
    let results = w
        .ledger
        .records()
        .into_iter()
        .filter(|r| matches!(r.body(), EntryBody::ToolCallResult(_)))
        .count();
    assert_eq!(results, 1);
}

// contract: TLH-010 (two session ids in one request are refused before admission, so the
// binding check always sees the id the tool server would see)
#[tokio::test]
async fn tlh_010_duplicate_session_header() {
    let w = World::new().await;
    let h = w.allow(1, "POST", "/tools/ops/mcp", BODY.as_bytes());
    let mut req = with_session(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()), "free");
    req.headers_mut()
        .append("mcp-session-id", "someone-elses".parse().unwrap());
    let (status, _, body) = w.send(req).await;
    assert_eq!((status, body), err(RelayError::BadRequest));
    assert_eq!(w.tool.hits(), 0);
}

/// B's `tool_call_result` records, as `(status, resp_bytes)`.
fn results_of(w: &World) -> Vec<(u16, u32)> {
    w.ledger
        .records()
        .into_iter()
        .filter_map(|r| match r.body() {
            EntryBody::ToolCallResult(t) => Some((t.status, t.resp_bytes)),
            _ => None,
        })
        .collect()
}

/// B calls with no session id; returns the answer.
async fn b_calls(w: &World, b: &AgentRef, sid: &str, did: u128) -> (StatusCode, HeaderMap, Bytes) {
    let h = as_b(w, b, sid, did);
    w.send(post("/tools/ops/mcp", Some(&h), BODY.as_bytes()))
        .await
}

/// `who` presents session `id`: A with `w.allow`, B with `as_b`.
async fn presents(w: &World, b: Option<(&AgentRef, &str)>, id: &str, did: u128) -> StatusCode {
    let h = match b {
        Some((b, sid)) => as_b(w, b, sid, did),
        None => w.allow(did, "POST", "/tools/ops/mcp", BODY.as_bytes()),
    };
    w.send(with_session(
        post("/tools/ops/mcp", Some(&h), BODY.as_bytes()),
        id,
    ))
    .await
    .0
}

// contract: TLH-010 (a session id the tool server returns that another agent holds is refused:
// 502, nothing of the response reaches the caller, and the first owner keeps its binding)
#[tokio::test]
async fn tlh_010_conflicting_upstream_session_id_refused() {
    let w = World::new().await;
    let (b, sid_b) = add_b(&w);
    w.tool.set(Reply::Session("s1"));
    assert_eq!(w.call(1).await.0, StatusCode::OK);
    let (status, headers, body) = b_calls(&w, &b, sid_b, 2).await;
    assert_eq!((status, body), err(RelayError::ToolUnreachable));
    assert!(headers.get("mcp-session-id").is_none());
    assert_eq!(results_of(&w), [(200, 2), (502, 0)]);
    // A keeps `s1`; B does not get it.
    assert_eq!(presents(&w, None, "s1", 3).await, StatusCode::OK);
    let (status, _, body) = w
        .send(with_session(
            post(
                "/tools/ops/mcp",
                Some(&as_b(&w, &b, sid_b, 4)),
                BODY.as_bytes(),
            ),
            "s1",
        ))
        .await;
    assert_eq!((status, body), err(RelayError::SessionMismatch));
}

// contract: TLH-010 (an agent's own session id and a new one pass through with the header, and
// a new id then belongs to that agent)
#[tokio::test]
async fn tlh_010_own_and_new_upstream_session_ids_pass() {
    let w = World::new().await;
    let (b, sid_b) = add_b(&w);
    w.tool.set(Reply::Session("s1"));
    assert_eq!(w.call(1).await.0, StatusCode::OK);
    let (status, headers, _) = w.call(2).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["mcp-session-id"], "s1");
    w.tool.set(Reply::Session("s2"));
    let (status, headers, _) = w.call(3).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["mcp-session-id"], "s2");
    assert_eq!(
        presents(&w, Some((&b, sid_b)), "s2", 4).await,
        StatusCode::FORBIDDEN
    );
}

// contract: TLH-010 (a response with more than one Mcp-Session-Id is refused whole: a free id
// beside another agent's cannot carry it through, and nothing is bound to the caller)
#[tokio::test]
async fn tlh_010_two_session_id_headers_refused() {
    let w = World::new().await;
    let (b, sid_b) = add_b(&w);
    w.tool.set(Reply::Session("s1"));
    assert_eq!(w.call(1).await.0, StatusCode::OK);
    // (first, second, the free one among them)
    for (n, (first, second, free)) in [("s9", "s1", "s9"), ("s1", "s8", "s8"), ("s7", "s7", "s7")]
        .into_iter()
        .enumerate()
    {
        let did = 10 + 10 * n as u128;
        w.tool.set(Reply::TwoSessions(first, second));
        let (status, headers, body) = b_calls(&w, &b, sid_b, did).await;
        assert_eq!((status, body), err(RelayError::ToolUnreachable));
        assert!(headers.get("mcp-session-id").is_none());
        // The free id was not bound to B: A presents it first and passes, then B is refused.
        w.tool.set(Reply::Json("{}"));
        assert_eq!(presents(&w, None, free, did + 1).await, StatusCode::OK);
        assert_eq!(
            presents(&w, Some((&b, sid_b)), free, did + 2).await,
            StatusCode::FORBIDDEN
        );
        // `s1` still belongs to A.
        assert_eq!(
            presents(&w, Some((&b, sid_b)), "s1", did + 3).await,
            StatusCode::FORBIDDEN
        );
        assert_eq!(presents(&w, None, "s1", did + 4).await, StatusCode::OK);
    }
    assert!(results_of(&w).iter().filter(|r| **r == (502, 0)).count() == 3);
}
