//! Restarts on `die`, the Unhealthy restart and `CrashLoop` (design/10 §3.4) over fakes, with
//! paused time. No registered contract ID covers these behaviours, so the tests carry plain
//! comments (ARC-018).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, ToolRestartCause, ToolServerRestarted};
use fort_testkit::docker::DockerOp::{CreateContainer, RemoveContainer, StartContainer};
use fort_testkit::docker::DockerOp::{InspectContainer, StopContainer};
use fort_toolhost::container::{ContainerEvent, DockerError, EventKind};
use fort_toolhost::{EndpointLookup, ToolHost, ToolHostErrorKind as Kind, ToolServerState as S};
use support::container_name;
use support::host::{Harness, healthy, wait_for, wait_until};
use tokio::sync::broadcast::error::TryRecvError;

type Rx = tokio::sync::broadcast::Receiver<fort_toolhost::ToolServerStatus>;
use tokio::time::sleep;

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn restarted(h: &Harness) -> Vec<ToolServerRestarted> {
    let bodies = h.bodies().into_iter();
    let r = bodies.filter_map(|b| match b {
        EntryBody::ToolServerRestarted(r) => Some(r),
        _ => None,
    });
    r.collect()
}

fn die(id: &str) -> ContainerEvent {
    ContainerEvent {
        id: id.to_owned(),
        kind: EventKind::Die,
        exit_code: Some(1),
    }
}

/// Crash `k` (from 1): withdrawn at once, restarted after 2^(k−1) s, back after one success.
async fn crash(h: &Harness, rx: &mut Rx, cid: &str, k: u32) {
    let starts = h.count(StartContainer);
    h.docker.kill(cid, 1);
    Harness::settle().await;
    assert_eq!(h.ep(), EndpointLookup::NotReady, "withdrawn at the die");
    sleep(Duration::from_millis((1000 << (k - 1)) - 10)).await;
    assert_eq!(h.count(StartContainer), starts, "backoff {k}");
    sleep(Duration::from_millis(20)).await;
    assert_eq!(h.count(StartContainer), starts + 1);
    let s = wait_for(rx, S::Healthy).await;
    assert_eq!(h.ep(), EndpointLookup::Healthy(s.endpoint.unwrap()));
    assert_eq!(s.restarts, k);
    let r = restarted(h).pop().unwrap();
    let fields = (r.cause, r.restarts, r.exit_code, r.container_id.as_str());
    assert_eq!(fields, (ToolRestartCause::Crash, k, Some(1), cid));
}

/// Healthy, then six crashes within 600 s: five restarts (1, 2, 4, 8, 16 s), then `CrashLoop`.
async fn crash_loop(h: &Harness) -> String {
    let cid = healthy(h).await.container_id.unwrap();
    let mut rx = h.host.subscribe();
    for k in 1..=5u32 {
        crash(h, &mut rx, &cid, k).await;
    }
    h.docker.kill(&cid, 1);
    let s = wait_for(&mut rx, S::CrashLoop).await;
    assert_eq!(
        (s.last_error, h.ep()),
        (Some(Kind::CrashLoop), EndpointLookup::NotReady)
    );
    let failed = h.bodies().into_iter().rev().find_map(|b| match b {
        EntryBody::ToolServerFailed(f) => Some(f.kind),
        _ => None,
    });
    assert_eq!(failed, Some(Kind::CrashLoop));
    cid
}

// The CrashLoop retry records the crash that caused the CrashLoop: a sixth crash with another
// exit code than the fifth is the one in the ledger.
#[tokio::test(start_paused = true)]
async fn crash_loop_retry_records_last_exit() {
    let h = Harness::new().await;
    let cid = healthy(&h).await.container_id.unwrap();
    let mut rx = h.host.subscribe();
    for k in 1..=5u32 {
        crash(&h, &mut rx, &cid, k).await;
    }
    h.docker.kill(&cid, 137);
    wait_for(&mut rx, S::CrashLoop).await;
    sleep(secs(301)).await;
    let r = restarted(&h).pop().unwrap();
    assert_eq!((r.restarts, r.exit_code), (6, Some(137)));
}

// crash_loop_after_five: five restarts with backoff, then CrashLoop; an unchanged `ensure` keeps
// it quiet; one retry every 300 s, and a health success brings it back.
#[tokio::test(start_paused = true)]
async fn crash_loop_after_five() {
    let h = Harness::new().await;
    crash_loop(&h).await;
    let mut rx = h.host.subscribe();
    let s = h.host.ensure(&h.spec).await.unwrap();
    assert_eq!(s.last_error, Some(Kind::CrashLoop));
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    let starts = h.count(StartContainer);
    sleep(secs(299)).await;
    assert_eq!(h.count(StartContainer), starts);
    sleep(secs(2)).await;
    assert_eq!(h.count(StartContainer), starts + 1);
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(
        (s.last_error, h.ep()),
        (None, EndpointLookup::Healthy(s.endpoint.unwrap()))
    );
}

// A `die` for a running container (stale) withdraws the endpoint and rechecks it, without a
// restart; an unknown id is ignored; a real crash restarts. A long health interval does not
// push the recheck past its start deadline.
#[tokio::test(start_paused = true)]
async fn stale_die_rechecks() {
    let h = Harness::new().await;
    let cid = healthy(&h).await.container_id.unwrap();
    let mut rx = h.host.subscribe();
    let calls = h.docker.calls().len();
    h.docker.emit(&die("nobody"));
    Harness::settle().await;
    assert_eq!(
        h.docker.calls().len(),
        calls,
        "an unknown id is never routed"
    );
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    h.docker.emit(&die(&cid));
    Harness::settle().await;
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(h.ep(), EndpointLookup::Healthy(s.endpoint.unwrap()));
    assert_eq!((h.count(StartContainer), s.restarts), (1, 0));
    assert!(restarted(&h).is_empty());
    h.docker.kill(&cid, 1);
    sleep(secs(2)).await;
    assert_eq!(h.count(StartContainer), 2, "a real crash restarts");
    let h = Harness::with_config(|c| c.health_interval_secs = 300).await;
    let cid = healthy(&h).await.container_id.unwrap();
    let mut rx = h.host.subscribe();
    h.docker.emit(&die(&cid));
    wait_for(&mut rx, S::Starting).await;
    sleep(secs(2)).await;
    assert_eq!(
        h.status().await.state,
        S::Healthy,
        "rechecked within a second"
    );
    assert_eq!(
        (h.containers().len(), h.status().await.last_error),
        (1, None)
    );
}

// A failed update outlives the old rev's CrashLoop: once it recovers, the state is
// `UpdateFailed` with the update's cause, not `UpdateFailed` with none.
#[tokio::test(start_paused = true)]
async fn crash_loop_recovery_keeps_update_failure() {
    let h = Harness::new().await;
    let s = healthy(&h).await;
    let cid = s.container_id.unwrap();
    h.probe.healthy.store(false, SeqCst);
    h.probe.set(s.endpoint.unwrap().ip(), true);
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
    let s = wait_for(&mut rx, S::UpdateFailed).await;
    assert_eq!(s.last_error, Some(Kind::HealthTimeout));
    h.probe.healthy.store(true, SeqCst); // rev 1 answers wherever it restarts
    let back = |s: &fort_toolhost::ToolServerStatus| s.state == S::UpdateFailed;
    for _ in 0..5 {
        h.docker.kill(&cid, 1);
        wait_for(&mut rx, S::Starting).await;
        wait_until(&mut rx, back).await;
    }
    h.docker.kill(&cid, 1);
    wait_for(&mut rx, S::CrashLoop).await;
    let s = wait_until(&mut rx, back).await;
    assert_eq!(s.last_error, Some(Kind::HealthTimeout));
    assert_eq!(h.status().await.last_error, Some(Kind::HealthTimeout));
}

// Unhealthy for `unhealthy_restart_secs` (300): stop and start the same container.
#[tokio::test(start_paused = true)]
async fn unhealthy_restarts_after_300s() {
    let h = Harness::new().await;
    healthy(&h).await;
    let mut rx = h.host.subscribe();
    h.probe.healthy.store(false, SeqCst);
    wait_for(&mut rx, S::Unhealthy).await;
    sleep(secs(295)).await;
    assert_eq!(h.count(StartContainer), 1);
    sleep(secs(15)).await;
    assert_eq!((h.count(StopContainer), h.count(StartContainer)), (1, 2));
    let r = restarted(&h).pop().unwrap();
    assert_eq!(r.cause, ToolRestartCause::Unhealthy);
    h.probe.healthy.store(true, SeqCst);
    wait_for(&mut rx, S::Healthy).await;
}

// Only the first Unhealthy restart is immediate: a start that fails backs off, so a short Docker
// outage does not use up the five restarts at once.
#[tokio::test(start_paused = true)]
async fn failed_unhealthy_restart_backs_off() {
    let h = Harness::new().await;
    healthy(&h).await;
    let mut rx = h.host.subscribe();
    h.probe.healthy.store(false, SeqCst);
    wait_for(&mut rx, S::Unhealthy).await;
    h.docker.fail(StartContainer, DockerError::Failed);
    sleep(secs(295)).await;
    for _ in 0..30 {
        if h.count(StartContainer) >= 2 {
            break;
        }
        sleep(secs(1)).await;
    }
    assert_eq!(h.count(StartContainer), 2, "one failed attempt, not five");
    assert_ne!(h.status().await.state, S::CrashLoop);
    sleep(Duration::from_millis(900)).await;
    assert_eq!(h.count(StartContainer), 2, "the retry waits its backoff");
}

// A first deploy whose container exits before its first health success is Failed.
#[tokio::test(start_paused = true)]
async fn die_before_first_healthy_is_failed() {
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    let cid = h.host.ensure(&h.spec).await.unwrap().container_id.unwrap();
    Harness::settle().await;
    h.docker.kill(&cid, 1);
    let s = wait_for(&mut rx, S::Failed).await;
    assert_eq!(
        (s.last_error, h.containers().len()),
        (Some(Kind::HealthTimeout), 0)
    );
}

// A new spec during CrashLoop takes the old container out of its slot first: when its removal
// fails, no CrashLoop retry ever restarts it; once removed, the new rev deploys.
#[tokio::test(start_paused = true)]
async fn crash_loop_teardown_failure_never_restarts() {
    let h = Harness::new().await;
    let old = crash_loop(&h).await;
    let mut rx = h.host.subscribe();
    h.docker.fail(RemoveContainer, DockerError::Failed);
    assert!(h.host.ensure(&h.want(h.spec_v(1)).await).await.is_err());
    let s = wait_for(&mut rx, S::Failed).await;
    assert_eq!(h.status().await, s, "published before the error returned");
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    assert_eq!(h.docker.calls_of(StopContainer).last().unwrap().target, old);
    let (starts, restarts) = (h.count(StartContainer), restarted(&h).len());
    sleep(secs(700)).await;
    assert_eq!(
        (h.count(StartContainer), restarted(&h).len()),
        (starts, restarts)
    );
    assert_eq!(
        (h.status().await.state, h.ep()),
        (S::Failed, EndpointLookup::NotReady)
    );
    h.docker.heal(RemoveContainer);
    h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
    let calls = h.docker.calls();
    let at = |op, t: &str| {
        calls
            .iter()
            .rposition(|c| c.op == op && c.target.contains(t))
    };
    assert!(at(RemoveContainer, &old) < at(CreateContainer, &container_name(&h.spec, "acme", 2)));
    let s = wait_for(&mut rx, S::Healthy).await;
    assert_eq!(h.ep(), EndpointLookup::Healthy(s.endpoint.unwrap()));
    assert_eq!(
        h.count(StartContainer),
        starts + 1,
        "only the new rev started"
    );
}

// A failed `remove` is teardown only: the `die` of its own stop restarts nothing, and a resync
// inspects nothing, until another `remove`.
#[tokio::test(start_paused = true)]
async fn remove_failure_then_die_does_not_restart() {
    let h = Harness::new().await;
    healthy(&h).await;
    h.docker.fail(RemoveContainer, DockerError::Failed);
    assert!(h.host.remove(&h.spec.id).await.is_err());
    let (starts, inspects) = (h.count(StartContainer), h.count(InspectContainer));
    sleep(secs(120)).await;
    h.docker.close_events();
    sleep(secs(45)).await;
    assert_eq!(
        (h.count(StartContainer), h.count(InspectContainer)),
        (starts, inspects)
    );
    assert_eq!(
        (h.status().await.state, h.ep()),
        (S::Stopping, EndpointLookup::NotReady)
    );
    h.docker.heal(RemoveContainer);
    h.host.remove(&h.spec.id).await.unwrap();
    assert_eq!(
        (h.status().await.state, h.ep()),
        (S::Stopped, EndpointLookup::Unknown)
    );
}
