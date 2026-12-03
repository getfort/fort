//! The self-reconnecting watch (D1, D11, D17) against the fake.

use std::time::Duration;

use fort_core::runtime::{
    BoxStream, Runtime, RuntimeError, RuntimeEvent, SandboxObservation, SandboxRef,
};
use tonic::Code;

use super::support::*;

/// The next event, failing the test after 5 s; `None` when the stream ended.
pub(super) async fn next(s: &mut BoxStream<'static, RuntimeEvent>) -> Option<RuntimeEvent> {
    let item = std::future::poll_fn(|cx| s.as_mut().poll_next(cx));
    tokio::time::timeout(Duration::from_secs(5), item)
        .await
        .expect("an event within 5 s")
}

fn reason(e: Option<RuntimeEvent>) -> String {
    match e {
        Some(RuntimeEvent::Platform { reason, .. }) => reason,
        other => panic!("not a platform event: {other:?}"),
    }
}

fn snapshot(e: Option<RuntimeEvent>) -> SandboxObservation {
    match e {
        Some(RuntimeEvent::Snapshot(o)) => o,
        other => panic!("not a snapshot: {other:?}"),
    }
}

/// The adapter's sandbox in `sre`.
async fn created(t: &T) -> SandboxRef {
    t.rt.ensure_project(&project(), op(90)).await.unwrap();
    let d = deployment(AGENT, 1);
    t.rt.create_agent(&d, &ws(), op(91)).await.unwrap().sandbox
}

#[tokio::test]
async fn watch_snapshot_then_events() {
    let t = harness(Opts::default()).await;
    let s = created(&t).await;
    let mut w = t.rt.watch(&s);
    snapshot(next(&mut w).await);
    t.fake
        .emit_event(WS, s.name.as_str(), "Pulled", "ok")
        .unwrap();
    assert_eq!(reason(next(&mut w).await), "Pulled");
}

#[tokio::test]
async fn watch_resumes_from_cursor() {
    let t = harness(Opts::default()).await;
    let s = created(&t).await;
    let name = s.name.as_str();
    let mut w = t.rt.watch(&s);
    snapshot(next(&mut w).await);
    t.fake.emit_event(WS, name, "e1", "m").unwrap();
    t.fake.emit_event(WS, name, "e2", "m").unwrap();
    assert_eq!(reason(next(&mut w).await), "e1");
    assert_eq!(reason(next(&mut w).await), "e2");
    assert_eq!(t.fake.end_watches(WS, name).unwrap(), 1);
    t.fake.emit_event(WS, name, "e3", "m").unwrap();
    assert!(matches!(next(&mut w).await, Some(RuntimeEvent::Lagged)));
    snapshot(next(&mut w).await);
    assert_eq!(reason(next(&mut w).await), "e3", "e1 and e2 not repeated");
}

#[tokio::test]
async fn watch_warning_is_lagged() {
    let t = harness(Opts::default()).await;
    let s = created(&t).await;
    let mut w = t.rt.watch(&s);
    snapshot(next(&mut w).await);
    t.fake.warn_watches(WS, s.name.as_str(), "lagged").unwrap();
    assert!(matches!(next(&mut w).await, Some(RuntimeEvent::Lagged)));
    t.fake.emit_event(WS, s.name.as_str(), "e1", "m").unwrap();
    assert_eq!(reason(next(&mut w).await), "e1", "the same stream goes on");
}

#[tokio::test]
async fn watch_out_of_range_restarts() {
    let t = harness(Opts::default()).await;
    let s = created(&t).await;
    let name = s.name.as_str();
    let mut w = t.rt.watch(&s);
    snapshot(next(&mut w).await);
    t.fake.emit_event(WS, name, "e1", "m").unwrap();
    assert_eq!(reason(next(&mut w).await), "e1");
    t.fake.end_watches(WS, name).unwrap();
    // The current-thread runtime runs the watch only when the test awaits: all 300 land first,
    // so e1's cursor leaves the fake's 256-event history.
    for i in 0..300 {
        t.fake.emit_event(WS, name, &format!("x{i}"), "m").unwrap();
    }
    assert!(matches!(next(&mut w).await, Some(RuntimeEvent::Lagged)));
    snapshot(next(&mut w).await);
}

#[tokio::test]
async fn watch_open_unavailable_retries() {
    let t = harness(Opts::default()).await;
    let s = created(&t).await;
    t.fake
        .fail_next("WatchSandbox", Code::Unavailable, "down", 3);
    let mut w = t.rt.watch(&s);
    snapshot(next(&mut w).await);
}

#[tokio::test]
async fn watch_deleted_ends_not_found() {
    let t = harness(Opts::default()).await;
    let s = created(&t).await;
    let mut w = t.rt.watch(&s);
    snapshot(next(&mut w).await);
    t.rt.delete(&s, op(1)).await.unwrap();
    let ended = loop {
        match next(&mut w).await {
            Some(RuntimeEvent::Ended { error }) => break error,
            Some(_) => {}
            None => panic!("closed without Ended"),
        }
    };
    assert_eq!(ended, Some(RuntimeError::NotFound));
    assert!(next(&mut w).await.is_none(), "nothing after Ended");
}

#[tokio::test]
async fn watch_denied_ends() {
    let t = harness(Opts::default()).await;
    let s = created(&t).await;
    t.fake
        .fail_next("WatchSandbox", Code::PermissionDenied, "no role", 1);
    let mut w = t.rt.watch(&s);
    let denied = RuntimeError::Denied {
        reason: "role".to_owned(),
    };
    assert!(
        matches!(next(&mut w).await, Some(RuntimeEvent::Ended { error: Some(e) }) if e == denied)
    );
    assert!(next(&mut w).await.is_none());
}

#[tokio::test]
async fn watch_drop_stops_pump() {
    let t = harness(Opts::default()).await;
    let s = created(&t).await;
    let name = s.name.as_str();
    let mut w = t.rt.watch(&s);
    snapshot(next(&mut w).await);
    assert_eq!(t.fake.end_watches(WS, name).unwrap(), 1, "one open watch");
    assert!(matches!(next(&mut w).await, Some(RuntimeEvent::Lagged)));
    snapshot(next(&mut w).await);
    drop(w);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(t.fake.end_watches(WS, name).unwrap(), 0, "the pump stopped");
}
