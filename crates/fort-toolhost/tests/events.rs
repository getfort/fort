//! The one Docker events stream (design/10 §3.4): reopen with backoff, the inspect fallback
//! while a subscription is not proven, resync and the address change. Fakes and paused time;
//! no registered contract ID, so plain comments (ARC-018).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::net::IpAddr;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use fort_core::ledger::payload::EntryKind;
use fort_testkit::docker::DockerOp::{Events, InspectContainer, StartContainer};
use fort_toolhost::container::{ContainerEvent, DockerError, EventKind};
use fort_toolhost::{EndpointLookup, ToolHost, ToolHostErrorKind as Kind, ToolServerState as S};
use support::host::{Harness, healthy, wait_for, wait_until};
use tokio::time::{Instant, sleep};

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

/// Steps 100 ms at a time until `Events` has been called `n` times; the call times.
async fn events_calls(h: &Harness, n: usize) -> Vec<Instant> {
    let mut at = Vec::new();
    while at.len() < n {
        let seen = h.count(Events);
        while at.len() < seen {
            at.push(Instant::now());
        }
        sleep(Duration::from_millis(100)).await;
    }
    at
}

// While a stream is down, or opened but not yet proven, every health check inspects first; a
// container that died silently is caught there. Once proven (30 s), the extra inspects stop.
#[tokio::test(start_paused = true)]
async fn events_outage_resyncs_and_inspects() {
    let h = Harness::new().await;
    let cid = healthy(&h).await.container_id.unwrap();
    sleep(secs(31)).await; // the first subscription is proven
    let mut rx = h.host.subscribe();
    h.docker.close_events();
    h.docker.kill_silently(&cid, 1);
    sleep(Duration::from_millis(1100)).await;
    assert_eq!(h.count(Events), 2, "reopened after 1 s");
    sleep(secs(11)).await;
    assert_eq!(
        h.count(StartContainer),
        2,
        "caught by the inspect before a check"
    );
    wait_for(&mut rx, S::Healthy).await;
    // Down for good: one inspect per check, and a silent death is withdrawn at once.
    h.docker.fail(Events, DockerError::Unavailable);
    h.docker.close_events();
    sleep(secs(2)).await;
    let inspects = h.count(InspectContainer);
    sleep(secs(30)).await;
    assert!(
        h.count(InspectContainer) >= inspects + 3,
        "an inspect per check"
    );
    h.docker.kill_silently(&cid, 1);
    wait_until(&mut rx, |s| s.state == S::Starting).await;
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    wait_for(&mut rx, S::Healthy).await;
    // Back up: before the subscription is proven a silent death is still caught.
    h.docker.heal(Events);
    let opens = h.count(Events);
    while h.count(Events) == opens {
        sleep(Duration::from_millis(100)).await;
    }
    sleep(secs(5)).await;
    h.docker.kill_silently(&cid, 1);
    wait_until(&mut rx, |s| s.state == S::Starting).await;
    wait_for(&mut rx, S::Healthy).await;
    sleep(secs(30)).await; // proven, and one resync
    let inspects = h.count(InspectContainer);
    sleep(secs(30)).await;
    assert_eq!(
        h.count(InspectContainer),
        inspects,
        "no inspect before checks any more"
    );
}

// Streams that fail at once never reset the backoff (1, 2, 4, 8, 16, 30, 30 s); one that
// delivered an event does.
#[tokio::test(start_paused = true)]
async fn events_backoff_grows_on_immediate_errors() {
    let h = Harness::new().await;
    h.docker.events_error_first(7);
    let s = h.host.ensure(&h.spec).await.unwrap();
    let cid = s.container_id.unwrap();
    let at = events_calls(&h, 8).await;
    let gaps: Vec<u64> = at
        .windows(2)
        .map(|w| (w[1] - w[0] + Duration::from_millis(500)).as_secs())
        .collect();
    assert_eq!(gaps, [1, 2, 4, 8, 16, 30, 30]);
    let other = ContainerEvent {
        id: cid,
        kind: EventKind::Other,
        exit_code: None,
    };
    sleep(secs(1)).await;
    h.docker.emit(&other);
    sleep(secs(1)).await;
    h.docker.close_events();
    let start = Instant::now();
    events_calls(&h, 9).await;
    assert!(
        start.elapsed() < Duration::from_millis(1500),
        "reset to 1 s"
    );
}

// Docker restarted the container behind Fort's back (a new address): withdrawn, then rechecked
// at the new address; no restart counted. A recheck that fails is Failed; a real crash during a
// recheck is a restart, never `HealthTimeout`.
#[tokio::test(start_paused = true)]
async fn resync_address_change_rechecks() {
    let ip2: IpAddr = "172.30.0.200".parse().unwrap();
    for case in 0..3 {
        let h = Harness::with_config(|c| {
            if case == 2 {
                c.start_timeout_secs = 5;
            }
        })
        .await;
        let cid = healthy(&h).await.container_id.unwrap();
        sleep(secs(31)).await;
        let mut rx = h.host.subscribe();
        h.probe.set(ip2, case == 0);
        h.docker.close_events();
        h.docker.move_ip(&cid, ip2);
        let s = wait_until(&mut rx, |s| s.endpoint.map(|e| e.ip()) == Some(ip2)).await;
        assert_eq!((s.state, h.ep()), (S::Starting, EndpointLookup::NotReady));
        if case == 0 {
            let s = wait_for(&mut rx, S::Healthy).await;
            assert_eq!(h.ep(), EndpointLookup::Healthy(s.endpoint.unwrap()));
            assert_eq!((s.restarts, h.count(StartContainer)), (0, 1));
            assert!(!h.kinds().contains(&EntryKind::ToolServerRestarted));
        } else if case == 1 {
            let s = wait_for(&mut rx, S::Failed).await;
            assert_eq!(s.last_error, Some(Kind::HealthTimeout));
        } else {
            h.probe.healthy.store(false, SeqCst);
            h.docker.kill(&cid, 1);
            let s = wait_for(&mut rx, S::CrashLoop).await;
            assert_eq!(s.last_error, Some(Kind::CrashLoop));
            assert!(h.kinds().contains(&EntryKind::ToolServerRestarted));
            let failed = h.bodies().into_iter().any(|b| {
                matches!(b, fort_core::ledger::payload::EntryBody::ToolServerFailed(f)
                    if f.kind == Kind::HealthTimeout)
            });
            assert!(!failed, "a restart's timeout is another crash");
        }
    }
}
