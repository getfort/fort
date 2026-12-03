//! The Socket Mode connection against the fake (design/03 §3.7, §5): reconnects with growing
//! delays, at once on Slack's `disconnect`, past a stalled open or handshake, and every task
//! ends on shutdown.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::time::{Duration, Instant};

use fort_core::approval::GrantScope;
use fort_notify_slack::SlackAction;
use fort_testkit::slack::press;
use support::{CHANNEL, MESSAGE_TS, claims, user, value, world, world_with};

#[tokio::test]
async fn reconnects_with_backoff() {
    // Accepted, `hello`, dropped at once, twice: the gaps grow (1 s, then 2 s), with no reset
    // on `hello`.
    let w = world_with(false, |s| s.with(|st| st.drop_after_hello = 2)).await;
    assert!(w.slack.wait_connections(3, Duration::from_secs(10)).await);
    let opens = w.slack.with(|s| s.opens.clone());
    let gaps: Vec<Duration> = opens.windows(2).map(|p| p[1] - p[0]).collect();
    assert!(gaps[0] >= Duration::from_millis(750), "{gaps:?}");
    assert!(gaps[1] >= Duration::from_millis(1_500), "{gaps:?}");
    // The fake counts a connection once it is accepted, before the client has read `hello`,
    // so the health flag is waited for, not read at once.
    assert!(health_becomes(&w, true).await, "connected after hello");
    // A drop sets disconnected until the next hello.
    w.slack.drop_socket();
    assert!(
        health_becomes(&w, false).await,
        "disconnected after the drop"
    );
}

/// Whether `w`'s health reaches `connected` within 5 s.
async fn health_becomes(w: &support::World, connected: bool) -> bool {
    let until = Instant::now() + Duration::from_secs(5);
    while Instant::now() < until {
        if w.handle.health.connected() == connected {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    false
}

#[tokio::test]
async fn disconnect_envelope_reconnects_at_once() {
    let w = world(false).await;
    let t = Instant::now();
    assert!(
        w.slack
            .send(&serde_json::json!({"type": "disconnect", "reason": "refresh_requested"}))
    );
    assert!(w.slack.wait_connections(2, Duration::from_secs(5)).await);
    assert!(
        t.elapsed() < Duration::from_millis(700),
        "{:?}",
        t.elapsed()
    );
}

#[tokio::test]
async fn stalled_open_or_handshake_is_retried() {
    // The first open answers after the 2 s api_timeout; the next handshake stalls too.
    let w = world_with(false, |s| {
        s.with(|st| {
            st.open_delay = Some(Duration::from_secs(4));
            st.handshake_stalls = 1;
        });
    })
    .await;
    tokio::time::sleep(Duration::from_millis(2_300)).await;
    w.slack.with(|st| st.open_delay = None);
    assert!(
        w.slack.wait_connections(1, Duration::from_secs(15)).await,
        "connected in the end"
    );
    assert!(
        w.slack.with(|s| s.opens.len()) >= 3,
        "open timed out, handshake timed out, then ok"
    );
}

#[tokio::test]
async fn shutdown_ends_every_task() {
    // While connected.
    let w = world(false).await;
    w.shutdown.cancel();
    w.tasks.close();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), w.tasks.wait())
            .await
            .is_ok()
    );
    // While waiting in back-off.
    let w = world_with(false, |s| s.with(|st| st.drop_after_hello = 5)).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.shutdown.cancel();
    w.tasks.close();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), w.tasks.wait())
            .await
            .is_ok()
    );
    // While an open stalls.
    let w = world_with(false, |s| {
        s.with(|st| st.open_delay = Some(Duration::from_secs(30)));
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    w.shutdown.cancel();
    w.tasks.close();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), w.tasks.wait())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn no_decision_after_shutdown() {
    let w = world(false).await;
    user(&w, "alice", Some("UALICE")).await;
    w.shutdown.cancel();
    let v = value(&claims(SlackAction::Approve, GrantScope::Once));
    let _ = w.slack.send(&press(
        "late",
        "arc_approve_once",
        &v,
        "UALICE",
        (CHANNEL, MESSAGE_TS),
    ));
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(w.decisions.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn shutdown_during_a_press_decides_nothing() {
    // users.info takes 2 s; shutdown comes while the press is being checked.
    let w = world(false).await;
    user(&w, "alice", Some("UALICE")).await;
    w.slack
        .with(|s| s.users_info_delay = Some(Duration::from_secs(2)));
    let v = value(&claims(SlackAction::Approve, GrantScope::Once));
    assert!(w.slack.send(&press(
        "p1",
        "arc_approve_once",
        &v,
        "UALICE",
        (CHANNEL, MESSAGE_TS)
    )));
    tokio::time::sleep(Duration::from_millis(300)).await;
    w.shutdown.cancel();
    w.tasks.close();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), w.tasks.wait())
            .await
            .is_ok()
    );
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(w.decisions.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn production_start_needs_no_prior_tls_setup() {
    // A fresh process with no rustls provider installed: `start` (slack.com's https connector)
    // returns a handle instead of panicking, and its tasks end on shutdown. The shutdown is
    // signalled first, so the loop (cancellation first) never contacts slack.com.
    let w = world(false).await;
    let deps = support::runtime_deps(&w);
    let tasks = tokio_util::task::TaskTracker::new();
    w.shutdown.cancel();
    let handle = fort_notify_slack::start(deps, &tasks);
    assert!(handle.is_ok());
    tasks.close();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), tasks.wait())
            .await
            .is_ok()
    );
}
