//! `WatchSandbox`: live snapshots (L-G2), cursor replay and `OUT_OF_RANGE`.

use std::time::Duration;

use fort_core::runtime::SandboxPhase;
use tonic::Code;
use tonic::codec::Streaming;

use super::tests_support::*;
use crate::pb::openshell::v1;
use v1::sandbox_stream_event::Payload;

fn watch(cursor: &str) -> v1::WatchSandboxRequest {
    v1::WatchSandboxRequest {
        workspace_scope: ws(WS),
        sandbox: "w1".to_owned(),
        follow_status: true,
        follow_events: true,
        resume_after_cursor: cursor.to_owned(),
        ..Default::default()
    }
}

async fn next(s: &mut Streaming<v1::SandboxStreamEvent>) -> v1::SandboxStreamEvent {
    tokio::time::timeout(Duration::from_secs(5), s.message())
        .await
        .unwrap()
        .unwrap()
        .unwrap()
}

fn reason(e: &v1::SandboxStreamEvent) -> Option<String> {
    match &e.payload {
        Some(Payload::Event(p)) => Some(p.reason.clone()),
        _ => None,
    }
}

#[tokio::test]
async fn openshell_server_l_g2_restart_count_on_watch() {
    let (s, mut c) = with_sandbox("w1").await;
    let mut stream = c.watch_sandbox(watch("")).await.unwrap().into_inner();
    assert!(
        matches!(next(&mut stream).await.payload, Some(Payload::Sandbox(_))),
        "snapshot first"
    );
    s.crash(WS, "w1", 137).unwrap();
    let Some(Payload::Sandbox(sbx)) = next(&mut stream).await.payload else {
        panic!("snapshot")
    };
    let status = sbx.status.unwrap();
    assert_eq!((status.restart_count, status.exit_code), (1, Some(137)));
    assert_eq!(status.phase, i32::from(v1::SandboxPhase::Starting));
}

#[tokio::test]
async fn openshell_server_watch_resume_replays_after_cursor() {
    let (s, mut c) = with_sandbox("w1").await;
    let mut first = c.watch_sandbox(watch("")).await.unwrap().into_inner();
    next(&mut first).await;
    for r in ["e1", "e2", "e3"] {
        s.emit_event(WS, "w1", r, "m").unwrap();
    }
    let mut cursor = String::new();
    for want in ["e1", "e2", "e3"] {
        let e = next(&mut first).await;
        assert_eq!(reason(&e).as_deref(), Some(want));
        cursor = e.cursor;
    }
    drop(first);
    for r in ["e4", "e5"] {
        s.emit_event(WS, "w1", r, "m").unwrap();
    }
    let mut again = c.watch_sandbox(watch(&cursor)).await.unwrap().into_inner();
    assert!(reason(&next(&mut again).await).is_none(), "snapshot first");
    s.emit_event(WS, "w1", "e6", "m").unwrap();
    let got: Vec<_> = [
        next(&mut again).await,
        next(&mut again).await,
        next(&mut again).await,
    ]
    .iter()
    .map(|e| reason(e).unwrap_or_default())
    .collect();
    assert_eq!(got, ["e4", "e5", "e6"], "in order, no duplicate");
}

#[tokio::test]
async fn openshell_server_watch_cursor_out_of_range() {
    let (_s, mut c) = with_sandbox("w1").await;
    for bad in ["99", "not-a-cursor"] {
        assert_eq!(
            c.watch_sandbox(watch(bad)).await.unwrap_err().code(),
            Code::OutOfRange,
            "{bad}"
        );
    }
}

#[tokio::test]
async fn openshell_server_watch_cursor_of_an_earlier_sandbox_is_out_of_range() {
    let (s, mut c) = with_sandbox("w1").await;
    let mut first = c.watch_sandbox(watch("")).await.unwrap().into_inner();
    next(&mut first).await;
    s.emit_event(WS, "w1", "e1", "m").unwrap();
    let cursor = next(&mut first).await.cursor;
    let del = v1::DeleteSandboxRequest {
        workspace_scope: ws(WS),
        name: "w1".to_owned(),
        ..Default::default()
    };
    c.delete_sandbox(del).await.unwrap();
    c.create_sandbox(create("w1", "55555555-0000-4000-8000-000000000001", &[]))
        .await
        .unwrap();
    s.emit_event(WS, "w1", "e1", "m").unwrap();
    let err = c.watch_sandbox(watch(&cursor)).await.unwrap_err();
    assert_eq!(err.code(), Code::OutOfRange, "same name, another sandbox");
}

#[tokio::test]
async fn openshell_server_watch_stop_on_terminal() {
    let (s, mut c) = with_sandbox("w1").await;
    let stop = || v1::WatchSandboxRequest {
        stop_on_terminal: true,
        ..watch("")
    };
    let mut live = c.watch_sandbox(stop()).await.unwrap().into_inner();
    next(&mut live).await;
    s.set_phase(WS, "w1", SandboxPhase::Ready).unwrap();
    next(&mut live).await;
    let end = tokio::time::timeout(Duration::from_secs(5), live.message()).await;
    assert!(matches!(end, Ok(Ok(None))), "ends at READY");
    let mut already = c.watch_sandbox(stop()).await.unwrap().into_inner();
    next(&mut already).await;
    let end = tokio::time::timeout(Duration::from_secs(5), already.message()).await;
    assert!(
        matches!(end, Ok(Ok(None))),
        "an already terminal snapshot ends the watch"
    );
}

#[tokio::test]
async fn openshell_server_watch_cursors_sort_in_delivery_order() {
    let (s, mut c) = with_sandbox("w1").await;
    let mut first = c.watch_sandbox(watch("")).await.unwrap().into_inner();
    next(&mut first).await;
    for i in 1..=12 {
        s.emit_event(WS, "w1", &format!("e{i}"), "m").unwrap();
    }
    let mut cursors = Vec::new();
    for _ in 1..=12 {
        cursors.push(next(&mut first).await.cursor);
    }
    let mut sorted = cursors.clone();
    sorted.sort();
    assert_eq!(
        sorted, cursors,
        "byte order is delivery order across 9 → 10"
    );
    let highest = cursors.iter().max().cloned().unwrap_or_default();
    drop(first);
    s.emit_event(WS, "w1", "e13", "m").unwrap();
    let mut again = c.watch_sandbox(watch(&highest)).await.unwrap().into_inner();
    next(&mut again).await;
    assert_eq!(
        reason(&next(&mut again).await).as_deref(),
        Some("e13"),
        "no event repeated"
    );
}

#[tokio::test]
async fn openshell_server_watch_cursor_of_another_server_is_out_of_range() {
    let (a, mut ca) = with_sandbox("w1").await;
    let mut on_a = ca.watch_sandbox(watch("")).await.unwrap().into_inner();
    next(&mut on_a).await;
    a.emit_event(WS, "w1", "e1", "m").unwrap();
    let cursor = next(&mut on_a).await.cursor;
    let (b, mut cb) = with_sandbox("w1").await;
    for r in ["e1", "e2"] {
        b.emit_event(WS, "w1", r, "m").unwrap();
    }
    let err = cb.watch_sandbox(watch(&cursor)).await.unwrap_err();
    assert_eq!(
        err.code(),
        Code::OutOfRange,
        "a replacement server's cursor space differs"
    );
}

#[tokio::test]
async fn openshell_server_shutdown_ends_open_watches() {
    let (s, mut c) = with_sandbox("w1").await;
    let mut live = c.watch_sandbox(watch("")).await.unwrap().into_inner();
    next(&mut live).await;
    s.shutdown();
    let end = tokio::time::timeout(Duration::from_secs(5), live.message()).await;
    assert!(
        matches!(end, Ok(Ok(None) | Err(_))),
        "the watch ends with the server"
    );
}

#[tokio::test]
async fn openshell_server_watch_forwarder_ends_when_client_leaves() {
    let (s, mut c) = with_sandbox("w1").await;
    let watchers = |s: &super::FakeOpenShellServer| {
        s.world()
            .sandboxes
            .values()
            .map(|sbx| sbx.hub.watchers())
            .sum::<usize>()
    };
    let mut live = c.watch_sandbox(watch("")).await.unwrap().into_inner();
    next(&mut live).await;
    assert_eq!(watchers(&s), 1, "one live subscription");
    drop(live);
    let gone = tokio::time::timeout(Duration::from_secs(5), async {
        while watchers(&s) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(
        gone.is_ok(),
        "an idle watch is released when its client leaves"
    );
}
