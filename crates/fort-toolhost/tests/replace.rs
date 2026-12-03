//! Rolling replace (design/10 §3.4 steps 1–4) over fakes, with paused time. No registered
//! contract ID covers these behaviours, so the tests carry plain comments (ARC-018).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, ToolRestartCause};
use fort_testkit::docker::DockerOp::{self, CreateContainer, PullImage, RemoveContainer};
use fort_toolhost::container::DockerError;
use fort_toolhost::{EndpointLookup, ToolHost, ToolHostError, ToolHostErrorKind as Kind};
use fort_toolhost::{ToolServerState as S, ToolServerStatus};
use support::container_name;
use support::host::{Harness, healthy, wait_for, wait_until};
use tokio::sync::broadcast::error::TryRecvError;
use tokio::time::sleep;

fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

fn failed(b: &EntryBody) -> Option<(Option<u32>, Kind)> {
    match b {
        EntryBody::ToolServerFailed(f) => Some((f.rev, f.kind)),
        _ => None,
    }
}

/// Healthy rev 1, then a probe that answers only for rev 1's address.
async fn only_rev1_healthy(h: &Harness) -> ToolServerStatus {
    let s = healthy(h).await;
    h.probe.healthy.store(false, SeqCst);
    h.probe.set(s.endpoint.unwrap().ip(), true);
    s
}

// rolling_replace_failure_keeps_old: rev N+1 fails (health, pull, exit) → N stays the endpoint,
// state `UpdateFailed` with the cause; N+1 is removed and its token never stored.
#[tokio::test(start_paused = true)]
async fn rolling_replace_failure_keeps_old() {
    let h = Harness::new().await;
    let a = only_rev1_healthy(&h).await.endpoint.unwrap();
    let mut rx = h.host.subscribe();
    let s = h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
    assert_eq!(
        (s.state, s.endpoint),
        (S::Healthy, Some(a)),
        "1A: the serving rev"
    );
    let s = wait_for(&mut rx, S::UpdateFailed).await;
    assert_eq!(s.last_error, Some(Kind::HealthTimeout));
    assert_eq!(h.ep(), EndpointLookup::Healthy(a));
    assert_eq!(h.containers().len(), 1, "rev 2 removed");
    assert_eq!(h.token_rev().await, 1);
    let last = h.bodies().iter().rev().find_map(failed);
    assert_eq!(last, Some((Some(2), Kind::HealthTimeout)));
    // A pull failure of N+1 (an image never pulled, so the pull is reached).
    h.docker.fail(PullImage, DockerError::Failed);
    let img = h.want(h.spec_img(2)).await;
    h.host.ensure(&img).await.unwrap();
    let s = wait_until(&mut rx, |s| s.last_error == Some(Kind::PullFailed)).await;
    assert_eq!(s.state, S::UpdateFailed);
    let pulled = h.docker.calls_of(PullImage);
    assert!(pulled.iter().any(|c| c.target == Harness::pinned(&img)));
    assert_eq!(h.count(CreateContainer), 2, "no create for rev 3");
    // N+1 exits while Starting.
    h.docker.heal(PullImage);
    h.host.ensure(&h.want(h.spec_v(3)).await).await.unwrap();
    Harness::settle().await;
    let rev4 = h.containers().into_iter().find(|c| c.1 == 4).unwrap();
    h.docker.kill(&rev4.0, 1);
    let s = wait_until(&mut rx, |s| {
        s.state == S::UpdateFailed && s.last_error == Some(Kind::HealthTimeout)
    })
    .await;
    assert_eq!((s.endpoint, h.ep()), (Some(a), EndpointLookup::Healthy(a)));
    // A replace that fails while rev 1 is still Starting shows Starting, then UpdateFailed.
    let h = Harness::new().await;
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    h.docker.fail(PullImage, DockerError::Failed);
    h.host.ensure(&h.want(h.spec_img(3)).await).await.unwrap();
    Harness::settle().await;
    let s = h.status().await;
    assert_eq!(
        (s.state, s.last_error),
        (S::Starting, Some(Kind::PullFailed))
    );
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    h.probe.healthy.store(true, SeqCst);
    let s = wait_for(&mut rx, S::UpdateFailed).await;
    assert_eq!(h.ep(), EndpointLookup::Healthy(s.endpoint.unwrap()));
}

// A secret version change replaces: N+1 Healthy → one switch, token stored first, then N drains
// (no request in flight) and is stopped and removed.
#[tokio::test(start_paused = true)]
async fn rolling_replace_switches_and_drains() {
    let h = Harness::new().await;
    let first = healthy(&h).await;
    let (a, cid_a) = (first.endpoint.unwrap(), first.container_id.clone().unwrap());
    h.host.ensure(&h.spec).await.unwrap();
    assert_eq!(
        h.count(CreateContainer),
        1,
        "same secret version: no replace"
    );
    let mut rx = h.host.subscribe();
    h.secrets.bump("kube-token");
    h.host.ensure(&h.spec).await.unwrap();
    let s = wait_until(&mut rx, |s| s.endpoint.is_some_and(|e| e != a)).await;
    assert_eq!(s.state, S::Healthy);
    assert_ne!(s.spec_hash, first.spec_hash);
    assert_eq!(h.ep(), EndpointLookup::Healthy(s.endpoint.unwrap()));
    assert_eq!(h.token_rev().await, 2);
    Harness::settle().await;
    let stopped = h.docker.calls_of(DockerOp::StopContainer);
    assert!(stopped.iter().any(|c| c.target == cid_a));
    assert!(
        h.docker
            .calls_of(RemoveContainer)
            .iter()
            .any(|c| c.target == cid_a)
    );
    let restarted = h.bodies().into_iter().find_map(|b| match b {
        EntryBody::ToolServerRestarted(r) => Some(r),
        _ => None,
    });
    let r = restarted.unwrap();
    assert_eq!((r.rev, r.cause), (2, ToolRestartCause::SpecChanged));
    assert_eq!(r.previous_container_id.as_deref(), Some(cid_a.as_str()));
    assert_eq!(r.container_id, s.container_id.unwrap());
    assert_eq!(h.containers().len(), 1);
}

// The relay-token write at N+1's switch must succeed, or there is no switch.
#[tokio::test(start_paused = true)]
async fn replace_token_write_failure_keeps_old() {
    let h = Harness::new().await;
    let a = healthy(&h).await.endpoint.unwrap();
    let mut rx = h.host.subscribe();
    h.rows.fail_token.store(true, SeqCst);
    h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
    let s = wait_for(&mut rx, S::UpdateFailed).await;
    assert_eq!(s.last_error, Some(Kind::Store));
    assert_eq!(h.ep(), EndpointLookup::Healthy(a));
    assert_eq!(h.containers().len(), 1);
    assert_eq!(h.token_rev().await, 1);
}

// The secret versions come from `list` (never `reveal`); a list that fails or lacks a credential
// creates and replaces nothing, and publishes nothing.
#[tokio::test(start_paused = true)]
async fn secret_list_failure_changes_nothing() {
    let h = Harness::new().await;
    h.secrets.list_broken.store(true, SeqCst);
    let e = h.host.ensure(&h.spec).await.unwrap_err();
    assert!(matches!(e, ToolHostError::SecretStore));
    assert!(h.docker.calls().is_empty());
    h.secrets.list_broken.store(false, SeqCst);
    let a = healthy(&h).await.endpoint.unwrap();
    let mut rx = h.host.subscribe();
    h.secrets.list_broken.store(true, SeqCst);
    let e = h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap_err();
    assert!(matches!(e, ToolHostError::SecretStore));
    h.secrets.list_broken.store(false, SeqCst);
    let mut missing = h.spec.clone();
    missing.credentials[0].secret = support::name("kube-token-2");
    let missing = h.want(missing).await;
    let e = h.host.ensure(&missing).await.unwrap_err();
    assert!(matches!(e, ToolHostError::SecretMissing(_)));
    assert_eq!(
        (h.count(CreateContainer), h.ep()),
        (1, EndpointLookup::Healthy(a))
    );
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
}

// One replace at a time, quietly; a failed hash is retried after 30 s, then 60 s; another hash
// starts at once. Revs only grow.
#[tokio::test(start_paused = true)]
async fn failed_hash_retried_after_backoff() {
    let h = Harness::new().await;
    only_rev1_healthy(&h).await;
    let mut rx = h.host.subscribe();
    for _ in 0..2 {
        h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
        Harness::settle().await;
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    }
    assert_eq!(h.count(CreateContainer), 2);
    wait_for(&mut rx, S::UpdateFailed).await;
    sleep(secs(29)).await;
    h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
    Harness::settle().await;
    assert_eq!(h.count(CreateContainer), 2, "not before 30 s");
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    sleep(secs(2)).await;
    h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
    Harness::settle().await;
    assert_eq!(h.count(CreateContainer), 3);
    sleep(secs(121)).await; // rev 3 fails too: the same status, so no new event
    let last = h.bodies().iter().rev().find_map(failed);
    assert_eq!(last, Some((Some(3), Kind::HealthTimeout)));
    sleep(secs(55)).await; // rev 3 failed 120–121 s after its start
    h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
    Harness::settle().await;
    assert_eq!(h.count(CreateContainer), 3, "the second wait is 60 s");
    h.host.ensure(&h.want(h.spec_v(2)).await).await.unwrap();
    Harness::settle().await;
    let names: Vec<String> = h
        .docker
        .calls_of(CreateContainer)
        .into_iter()
        .map(|c| c.target)
        .collect();
    let want = |rev| container_name(&h.spec, "acme", rev);
    assert_eq!(names[1..4], [want(2), want(3), want(4)]);
}

// The pull of N+1 runs off the actor: N's `die` is handled while the pull hangs.
#[tokio::test(start_paused = true)]
async fn die_during_pull_is_handled() {
    let h = Harness::new().await;
    let cid = healthy(&h).await.container_id.unwrap();
    h.docker.delay(PullImage, secs(300));
    let img = h.want(h.spec_img(1)).await;
    h.host.ensure(&img).await.unwrap();
    Harness::settle().await;
    assert!(
        h.docker
            .calls_of(PullImage)
            .iter()
            .any(|c| c.target == Harness::pinned(&img))
    );
    assert_eq!(h.count(CreateContainer), 1, "rev 2 is Pulling");
    h.docker.kill(&cid, 137);
    Harness::settle().await;
    assert_eq!(h.ep(), EndpointLookup::NotReady);
    sleep(Duration::from_millis(1100)).await;
    let starts = h.docker.calls_of(DockerOp::StartContainer);
    assert_eq!(
        starts.last().unwrap().target,
        cid,
        "restarted before the pull ends"
    );
}

// N vanishes while N+1 is pending: N+1 becomes the first-deploy candidate (no N+2 beside it),
// switches with nothing to drain; a different hash drops it first.
#[tokio::test(start_paused = true)]
async fn serving_lost_during_replace_promotes_next() {
    for other in [false, true] {
        let h = Harness::new().await;
        let cid = healthy(&h).await.container_id.unwrap();
        h.docker.delay(PullImage, secs(60));
        let img = h.want(h.spec_img(1)).await;
        h.host.ensure(&img).await.unwrap();
        Harness::settle().await;
        let mut rx = h.host.subscribe();
        h.docker.vanish(&cid);
        let s = wait_until(&mut rx, |s| s.state == S::Pulling).await;
        assert_eq!((s.endpoint, h.ep()), (None, EndpointLookup::NotReady));
        let lost = h.bodies().iter().rev().find_map(failed);
        assert_eq!(lost, Some((Some(1), Kind::DockerUnavailable)));
        let again = h.want(if other { h.spec_img(2) } else { img }).await;
        let before = (h.count(CreateContainer), h.count(PullImage));
        h.host.ensure(&again).await.unwrap();
        if !other {
            let now = (h.count(CreateContainer), h.count(PullImage));
            assert_eq!(now, before, "no N+2 beside N+1");
            // The pull ends with N+1 the only rev: Starting is published, not left at Pulling.
            wait_for(&mut rx, S::Starting).await;
            assert_eq!(h.status().await.state, S::Starting);
        }
        let s = wait_for(&mut rx, S::Healthy).await;
        assert_eq!(h.ep(), EndpointLookup::Healthy(s.endpoint.unwrap()));
        let rev = if other { 3 } else { 2 };
        assert_eq!(h.token_rev().await, rev);
        let created = h.docker.calls_of(CreateContainer);
        assert!(
            created
                .iter()
                .all(|c| c.target != container_name(&h.spec, "acme", 2) || !other)
        );
        assert!(
            h.docker.calls_of(DockerOp::StopContainer).is_empty(),
            "nothing to drain"
        );
        assert!(
            !h.bodies()
                .iter()
                .any(|b| matches!(b, EntryBody::ToolServerRestarted(_)))
        );
    }
}

// A drain whose remove failed leaves a leftover; the next unchanged ensure retries it.
#[tokio::test(start_paused = true)]
async fn unchanged_ensure_retries_leftover() {
    let h = Harness::new().await;
    let a = healthy(&h).await.endpoint.unwrap();
    let mut rx = h.host.subscribe();
    h.docker.fail(RemoveContainer, DockerError::Failed);
    h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
    wait_until(&mut rx, |s| s.endpoint.is_some_and(|e| e != a)).await;
    Harness::settle().await;
    assert_eq!(h.containers().len(), 2, "rev 1 kept as a leftover");
    h.docker.heal(RemoveContainer);
    let s = h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
    assert_eq!(s.state, S::Healthy);
    assert_eq!(
        h.containers().len(),
        1,
        "the unchanged ensure removed rev 1"
    );
    assert_eq!(h.count(CreateContainer), 2);
}

// N fails while N+1 pulls and its removal fails: the pull's end creates nothing until the
// cleanup works.
#[tokio::test(start_paused = true)]
async fn pull_end_waits_for_leftover_cleanup() {
    let h = Harness::with_config(|c| c.start_timeout_secs = 5).await;
    let mut rx = h.host.subscribe();
    h.host.ensure(&h.spec).await.unwrap();
    h.docker.delay(PullImage, secs(60));
    h.host.ensure(&h.want(h.spec_img(1)).await).await.unwrap();
    h.docker.fail(RemoveContainer, DockerError::Failed);
    wait_until(&mut rx, |s| s.last_error == Some(Kind::HealthTimeout)).await;
    Harness::settle().await;
    assert_eq!(h.containers().len(), 1, "rev 1 kept as a leftover");
    sleep(secs(61)).await;
    assert_eq!(h.count(CreateContainer), 1, "no rev 2 beside the leftover");
    h.docker.heal(RemoveContainer);
    h.probe.healthy.store(true, SeqCst);
    h.host.ensure(&h.want(h.spec_img(2)).await).await.unwrap();
    wait_for(&mut rx, S::Healthy).await;
    assert_eq!(h.containers().len(), 1, "rev 1 removed first");
}

// `remove` withdraws before any fallible step; a leftover from a failed drain blocks the next
// replace, and while it is kept nothing restarts.
#[tokio::test(start_paused = true)]
async fn remove_withdraws_before_leftover_cleanup() {
    let h = Harness::new().await;
    let a = healthy(&h).await.endpoint.unwrap();
    let mut rx = h.host.subscribe();
    h.docker.fail(RemoveContainer, DockerError::Failed);
    h.host.ensure(&h.want(h.spec_v(1)).await).await.unwrap();
    let rev2 = wait_until(&mut rx, |s| s.endpoint.is_some_and(|e| e != a)).await;
    Harness::settle().await;
    assert_eq!(h.containers().len(), 2, "rev 1 kept as a leftover");
    assert!(h.host.ensure(&h.want(h.spec_v(2)).await).await.is_err());
    assert_eq!(
        h.count(CreateContainer),
        2,
        "a leftover blocks the next create"
    );
    h.docker.delay(RemoveContainer, secs(5));
    let (host, id) = (&h.host, h.spec.id);
    let removing = async { host.remove(&id).await };
    let check = async {
        sleep(secs(1)).await;
        assert_eq!(
            h.ep(),
            EndpointLookup::NotReady,
            "withdrawn before the remove call"
        );
    };
    let (removed, ()) = tokio::join!(removing, check);
    assert!(removed.is_err());
    assert_eq!(h.status().await.state, S::Stopping);
    let starts = h.count(DockerOp::StartContainer);
    h.docker.kill(&rev2.container_id.unwrap(), 1);
    sleep(secs(120)).await;
    assert_eq!(
        (h.count(DockerOp::StartContainer), h.ep()),
        (starts, EndpointLookup::NotReady)
    );
    // The spec the row holds (rev 2's), so only the failed remove refuses it.
    assert!(matches!(
        h.host.ensure(&h.spec_v(2)).await,
        Err(ToolHostError::DockerUnavailable)
    ));
    h.docker.heal(RemoveContainer);
    h.host.remove(&h.spec.id).await.unwrap();
    assert_eq!((h.containers().len(), h.ep()), (0, EndpointLookup::Unknown));
    assert_eq!(h.status().await.state, S::Stopped);
}

// `remove` during a pull aborts it; during N+1's start removes both; a dropped host creates
// nothing after the pull.
#[tokio::test(start_paused = true)]
async fn remove_during_replace() {
    for starting in [false, true] {
        let h = Harness::new().await;
        only_rev1_healthy(&h).await;
        let next = h
            .want(if starting { h.spec_v(1) } else { h.spec_img(1) })
            .await;
        h.docker.delay(PullImage, secs(60));
        h.host.ensure(&next).await.unwrap();
        Harness::settle().await;
        assert_eq!(h.count(CreateContainer), if starting { 2 } else { 1 });
        h.host.remove(&h.spec.id).await.unwrap();
        sleep(secs(61)).await;
        assert_eq!(h.count(CreateContainer), if starting { 2 } else { 1 });
        assert_eq!((h.containers().len(), h.ep()), (0, EndpointLookup::Unknown));
        assert_eq!(h.status().await.state, S::Stopped);
    }
    let h = Harness::new().await;
    healthy(&h).await;
    h.docker.delay(PullImage, secs(60));
    h.host.ensure(&h.want(h.spec_img(1)).await).await.unwrap();
    Harness::settle().await;
    let Harness { host, docker, .. } = h;
    drop(host);
    sleep(secs(61)).await;
    assert_eq!(
        docker.calls_of(CreateContainer).len(),
        1,
        "nothing after the host is gone"
    );
    // The pull ends while the actor waits on a health check, so its completion is queued
    // before the host is dropped: it still creates nothing.
    let h = Harness::with_config(|c| c.health_interval_secs = 5).await;
    healthy(&h).await;
    h.docker.delay(PullImage, secs(60));
    h.host.ensure(&h.want(h.spec_img(1)).await).await.unwrap();
    Harness::settle().await;
    h.probe.delay_secs.store(1000, SeqCst);
    sleep(secs(61)).await;
    let Harness { host, docker, .. } = h;
    drop(host);
    sleep(secs(2000)).await;
    assert_eq!(
        docker.calls_of(CreateContainer).len(),
        1,
        "a queued pull completion after the drop"
    );
}
