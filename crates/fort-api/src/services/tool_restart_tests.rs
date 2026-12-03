//! `RestartTool` through `router()`: `request_id` idempotency, reserved before dispatch.

use super::*;

// RestartTool is idempotent on `request_id`: a repeat restarts nothing, a reuse for another
// tool server is ALREADY_EXISTS, nothing to restart is FAILED_PRECONDITION.
#[tokio::test]
async fn restart_tool_idempotent() {
    let w = world().await;
    w.grant(Permission::ToolsManage, &["alpha"]).await;
    let (pager, search) = (w.id("a-pager").await, w.id("a-search").await);
    let status = ToolServerStatus {
        id: pager,
        state: ToolServerState::Healthy,
        container_id: None,
        endpoint: None,
        spec_hash: SpecHash::from_bytes([7; 32]),
        restarts: 0,
        last_error: None,
    };
    *w.ops.restart.lock().unwrap() = Some(status);
    let path = "/fort.v1.ToolService/RestartTool";
    let rid = "6f1c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90";
    let req = |id: ToolServerId, request_id: &str| RestartToolRequest {
        tool_server_id: id.to_string(),
        request_id: request_id.into(),
    };
    for _ in 0..2 {
        let got: Vec<RestartToolResponse> = w.call(path, &req(pager, rid)).await.unwrap();
        assert_eq!(got[0].tool_server.as_ref().unwrap().name, "a-pager");
    }
    assert_eq!(
        *w.ops.restarts.lock().unwrap(),
        [pager],
        "the repeat restarted nothing"
    );
    let reused = w
        .call::<RestartToolResponse>(path, &req(search, rid))
        .await
        .unwrap_err();
    assert_eq!(reused.code(), Code::AlreadyExists);
    let missing = w
        .call::<RestartToolResponse>(path, &req(search, ""))
        .await
        .unwrap_err();
    assert_eq!(missing.code(), Code::InvalidArgument);
    *w.ops.restart.lock().unwrap() = None;
    let other = "7a2d3b0f-7c2e-4d4f-8b80-3e9f2c5d7b01";
    let busy = w
        .call::<RestartToolResponse>(path, &req(search, other))
        .await
        .unwrap_err();
    assert_eq!(
        (busy.code(), detail_of(&busy).reason.as_str()),
        (Code::FailedPrecondition, "not_serving")
    );
}

// Two concurrent restarts with one `request_id`: the second, for another tool server, is refused
// while the first still runs, and only the first restarts.
#[tokio::test]
async fn restart_tool_reserves_request_id_before_dispatch() {
    let w = world().await;
    w.grant(Permission::ToolsManage, &["alpha"]).await;
    let (pager, search) = (w.id("a-pager").await, w.id("a-search").await);
    let status = ToolServerStatus {
        id: pager,
        state: ToolServerState::Healthy,
        container_id: None,
        endpoint: None,
        spec_hash: SpecHash::from_bytes([7; 32]),
        restarts: 0,
        last_error: None,
    };
    *w.ops.restart.lock().unwrap() = Some(status);
    let hold = Arc::new(tokio::sync::Notify::new());
    *w.ops.hold.lock().unwrap() = Some(hold.clone());
    let path = "/fort.v1.ToolService/RestartTool";
    let rid = "6f1c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90";
    let req = |id: ToolServerId| RestartToolRequest {
        tool_server_id: id.to_string(),
        request_id: rid.into(),
    };
    let first = {
        let deps = w.deps.clone();
        let r = req(pager);
        tokio::spawn(async move {
            let resp = router(&deps)
                .oneshot(grpc(path, &r, Some("Bearer 1")))
                .await
                .unwrap();
            messages::<RestartToolResponse>(resp).await
        })
    };
    while w.ops.restarts.lock().unwrap().is_empty() {
        tokio::task::yield_now().await;
    }
    let second = w
        .call::<RestartToolResponse>(path, &req(search))
        .await
        .unwrap_err();
    assert_eq!(second.code(), Code::AlreadyExists);
    hold.notify_one();
    assert!(first.await.unwrap().is_ok());
    assert_eq!(*w.ops.restarts.lock().unwrap(), [pager]);
}

// A released id leaves the eviction order too: busy or failed restarts behind one long-lived
// request never grow it.
#[test]
fn forgotten_requests_leave_the_queue() {
    use super::super::tool_requests::{Requests, Reserved};
    let r: Requests<ToolServerId, ()> = Requests::default();
    let id = |n: u64| format!("00000000-0000-4000-8000-{n:012x}").parse().unwrap();
    let server = ToolServerId::from_ulid(ulid::Ulid::from_parts(1, 1));
    assert!(matches!(r.reserve(id(0), server), Reserved::New(_)));
    for n in 1..=50 {
        assert!(matches!(r.reserve(id(n), server), Reserved::New(_)));
        r.forget(&id(n));
    }
    assert_eq!(r.held(), 1);
    assert!(matches!(r.reserve(id(0), server), Reserved::Repeat(_)));
}

// At capacity no unexpired id is dropped: the oldest still repeats (or mismatches), and a new id
// is refused rather than evicting one inside its 24 h.
#[test]
fn full_request_record_keeps_every_unexpired_id() {
    use super::super::tool_requests::{Requests, Reserved};
    let r: Requests<ToolServerId, ()> = Requests::default();
    let id = |n: u64| format!("00000000-0000-4000-8000-{n:012x}").parse().unwrap();
    let (a, b) = (
        ToolServerId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        ToolServerId::from_ulid(ulid::Ulid::from_parts(1, 2)),
    );
    for n in 0..10_000 {
        assert!(matches!(r.reserve(id(n), a), Reserved::New(_)));
    }
    assert!(matches!(r.reserve(id(10_000), a), Reserved::Full));
    assert!(
        matches!(r.reserve(id(0), a), Reserved::Repeat(_)),
        "the oldest is kept"
    );
    assert!(matches!(r.reserve(id(0), b), Reserved::Mismatch));
    r.forget(&id(5));
    let freed = r.reserve(id(10_000), a);
    assert!(matches!(freed, Reserved::New(_)), "a freed slot is reused");
}

// A duplicate that arrives while the first call's restart runs waits for it: when that restart
// is refused, the duplicate gets the same refusal, never an early OK.
#[tokio::test]
async fn restart_tool_duplicate_waits_for_the_outcome() {
    let w = world().await;
    w.grant(Permission::ToolsManage, &["alpha"]).await;
    let pager = w.id("a-pager").await;
    let hold = Arc::new(tokio::sync::Notify::new());
    *w.ops.hold.lock().unwrap() = Some(hold.clone());
    let path = "/fort.v1.ToolService/RestartTool";
    let req = RestartToolRequest {
        tool_server_id: pager.to_string(),
        request_id: "6f1c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90".into(),
    };
    let call = |deps: ApiDeps, r: RestartToolRequest| {
        tokio::spawn(async move {
            let resp = router(&deps)
                .oneshot(grpc(path, &r, Some("Bearer 1")))
                .await
                .unwrap();
            messages::<RestartToolResponse>(resp).await
        })
    };
    let first = call(w.deps.clone(), req.clone());
    while w.ops.restarts.lock().unwrap().is_empty() {
        tokio::task::yield_now().await;
    }
    let second = call(w.deps.clone(), req);
    tokio::task::yield_now().await;
    assert!(!second.is_finished(), "the duplicate waits");
    hold.notify_one();
    for r in [first.await.unwrap(), second.await.unwrap()] {
        let st = r.unwrap_err();
        assert_eq!(
            (st.code(), detail_of(&st).reason.as_str()),
            (Code::FailedPrecondition, "not_serving")
        );
    }
    assert_eq!(
        w.ops.restarts.lock().unwrap().len(),
        1,
        "one restart was asked for"
    );
}
