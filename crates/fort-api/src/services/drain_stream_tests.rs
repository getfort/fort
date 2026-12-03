//! Shutdown's drain ends the long streams (M08i2, design/06 §3.3 step 2): an open `WatchAgents`
//! and a following `GetToolLogs` both end with `UNAVAILABLE`, so ingress can close.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_core::SystemClock;
use fort_core::identity::Permission;
use fort_proto::v1::{WatchAgentsRequest, WatchAgentsResponse};
use fort_toolhost::ToolHostError;
use fort_toolhost::container::LogLine;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tonic::Code;

use super::project_tests::{Watch, apply, grant};
use super::test_world::world;
use super::tool::LineSource;

#[tokio::test]
async fn drain_ends_watch_streams() {
    let w = world();
    apply(&w.store, &["alpha"], &[("alpha", "a1")]).await;
    grant(&w, Permission::AgentsRead, &["alpha"]).await;
    let mut watch = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    let handle = w.deps.services_handle().unwrap();
    assert_eq!(handle.drain_mutations(Duration::from_secs(1)).await, 0);
    let st = tokio::time::timeout(Duration::from_secs(3), watch.ended())
        .await
        .expect("the watch ends");
    assert_eq!(st.code(), Code::Unavailable);
    // A watch opened after the drain started ends at once too.
    let mut late = Watch::open(&w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    let st = tokio::time::timeout(Duration::from_secs(3), late.ended())
        .await
        .expect("the late watch ends");
    assert_eq!(st.code(), Code::Unavailable);
}

/// A container that never writes again.
struct Silent;

#[async_trait]
impl LineSource for Silent {
    async fn next(&mut self) -> Option<Result<LogLine, ToolHostError>> {
        std::future::pending().await
    }
}

#[tokio::test]
async fn drain_ends_following_tool_logs() {
    let closing = CancellationToken::new();
    let (tx, mut rx) = mpsc::channel(4);
    let pump = tokio::spawn(super::tool_logs::pump(
        Box::new(Silent),
        true,
        Arc::new(SystemClock),
        closing.clone(),
        tx,
    ));
    closing.cancel();
    let end = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("the stream ends")
        .expect("a status");
    assert_eq!(end.unwrap_err().code(), Code::Unavailable);
    assert!(rx.recv().await.is_none(), "nothing after the status");
    pump.await.unwrap();
}

/// A container that writes forever.
struct Chatty;

#[async_trait]
impl LineSource for Chatty {
    async fn next(&mut self) -> Option<Result<LogLine, ToolHostError>> {
        Some(Ok(LogLine {
            stderr: false,
            line: "line".into(),
        }))
    }
}

#[tokio::test]
async fn drain_ends_logs_whose_client_stopped_reading() {
    // Gate 3 round 4: the client reads nothing, so the pump fills the channel and waits on a
    // send. The drain still ends it at once, and nothing waits for room for its last status.
    let closing = CancellationToken::new();
    let (tx, rx) = mpsc::channel(1);
    let pump = tokio::spawn(super::tool_logs::pump(
        Box::new(Chatty),
        true,
        Arc::new(SystemClock),
        closing.clone(),
        tx,
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        !pump.is_finished(),
        "the pump is blocked on the full channel"
    );
    closing.cancel();
    tokio::time::timeout(Duration::from_secs(1), pump)
        .await
        .expect("the drain ended the blocked pump")
        .unwrap();
    drop(rx);
}

// No contract names this; the rule is design/06's error table (`ShuttingDown` is `UNAVAILABLE`).
// A watch the drain ends is told so, whichever of the pump's two branches ended it. The race
// itself (a cancellation between the two checks of one poll) cannot be forced here; this pins
// what the pump does once either branch is done.
#[test]
fn the_watchs_last_word_is_shutting_down_once_the_drain_has_started() {
    use super::agent::closing_status;
    let (tx, mut rx) = mpsc::channel::<Result<WatchAgentsResponse, tonic::Status>>(2);
    let closing = CancellationToken::new();
    // The drain has not started: the watch ends silently (a client that left, a hub that closed).
    closing_status(&closing, &tx);
    assert!(rx.try_recv().is_err(), "no status before the drain");
    // The drain has started: one `UNAVAILABLE`, whichever branch ended the watch.
    closing.cancel();
    closing_status(&closing, &tx);
    let status = rx.try_recv().expect("a status").unwrap_err();
    assert_eq!(status.code(), Code::Unavailable);
    // A full channel (a client that stopped reading) is not waited for.
    let (full_tx, _full_rx) = mpsc::channel(1);
    full_tx
        .try_send(Ok(WatchAgentsResponse::default()))
        .unwrap();
    closing_status(&closing, &full_tx);
    assert!(
        full_tx
            .try_send(Ok(WatchAgentsResponse::default()))
            .is_err(),
        "still full: nothing was queued"
    );
}

// The tool-logs pump uses the same helper (SPA-633); the same limit on what this can show.
#[test]
fn the_tool_logs_last_word_is_shutting_down_once_the_drain_has_started() {
    use super::agent::closing_status;
    use fort_proto::v1::GetToolLogsResponse;
    let (tx, mut rx) = mpsc::channel::<Result<GetToolLogsResponse, tonic::Status>>(2);
    let closing = CancellationToken::new();
    closing_status(&closing, &tx);
    assert!(rx.try_recv().is_err(), "no status before the drain");
    closing.cancel();
    closing_status(&closing, &tx);
    assert_eq!(
        rx.try_recv().unwrap().unwrap_err().code(),
        Code::Unavailable
    );
}
