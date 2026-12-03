//! `ToolService.RestartTool` (design/10 §2.4, §3.4; owner decision on #137): a rolling replace
//! of the serving spec, recorded with cause `operator`, retried after a failure, and hashed with
//! the credential versions it injects. No registered contract ID covers these behaviours, so the
//! tests carry plain comments (ARC-018).

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, ToolRestartCause, ToolServerRestarted};
use fort_testkit::docker::DockerOp::CreateContainer;
use fort_toolhost::{ToolHost, ToolHostErrorKind as Kind, ToolServerState as S};
use support::host::{Harness, healthy, wait_for, wait_until};

fn restarts(h: &Harness) -> Vec<ToolServerRestarted> {
    let bodies = h.bodies().into_iter();
    bodies
        .filter_map(|b| match b {
            EntryBody::ToolServerRestarted(r) => Some(r),
            _ => None,
        })
        .collect()
}

// restart_tool_rolls_replace_with_operator_cause: rev 2 of the same spec replaces rev 1, the
// drain records `operator`, a second restart while one runs does nothing, and the reconciler's
// next ensure starts no third rev.
#[tokio::test(start_paused = true)]
async fn restart_tool_rolls_replace_with_operator_cause() {
    let h = Harness::new().await;
    assert_eq!(h.host.restart(&h.spec.id).await.unwrap(), None, "no actor");
    let first = healthy(&h).await;
    let (a, cid_a) = (first.endpoint.unwrap(), first.container_id.clone().unwrap());
    let mut rx = h.host.subscribe();
    let s = h.host.restart(&h.spec.id).await.unwrap().unwrap();
    assert_eq!(
        (s.state, s.endpoint),
        (S::Healthy, Some(a)),
        "rev 1 serves on"
    );
    assert_eq!(
        h.host.restart(&h.spec.id).await.unwrap(),
        None,
        "one at a time"
    );
    let s = wait_until(&mut rx, |s| s.endpoint.is_some_and(|e| e != a)).await;
    assert_eq!((s.state, s.spec_hash), (S::Healthy, first.spec_hash));
    Harness::settle().await;
    let r = restarts(&h);
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].rev, r[0].cause), (2, ToolRestartCause::Operator));
    assert_eq!(r[0].previous_container_id.as_deref(), Some(cid_a.as_str()));
    h.host.ensure(&h.spec).await.unwrap();
    Harness::settle().await;
    assert_eq!(h.count(CreateContainer), 2, "the same hash starts nothing");
}

// restart_tool_after_rotation_uses_new_versions: a rotation not yet reconciled, then a restart:
// rev 2 carries the new versions' hash, so the reconciler's ensure with that hash starts no
// third rev.
#[tokio::test(start_paused = true)]
async fn restart_tool_after_rotation_uses_new_versions() {
    let h = Harness::new().await;
    let first = healthy(&h).await;
    let a = first.endpoint.unwrap();
    let mut rx = h.host.subscribe();
    h.secrets.bump("kube-token");
    h.host.restart(&h.spec.id).await.unwrap().unwrap();
    let s = wait_until(&mut rx, |s| s.endpoint.is_some_and(|e| e != a)).await;
    assert_ne!(s.spec_hash, first.spec_hash, "the new versions' hash");
    h.host.ensure(&h.spec).await.unwrap();
    Harness::settle().await;
    assert_eq!(h.count(CreateContainer), 2);
}

// restart_tool_retries_failed_replace: rev 2 fails its health check; the failure stays shown
// through an ensure with the same hash; after the backoff rev 3 is tried, succeeds, and its
// predecessor's drain records `operator`.
#[tokio::test(start_paused = true)]
async fn restart_tool_retries_failed_replace() {
    let h = Harness::new().await;
    let first = healthy(&h).await;
    let a = first.endpoint.unwrap();
    h.probe.healthy.store(false, SeqCst);
    h.probe.set(a.ip(), true);
    let mut rx = h.host.subscribe();
    h.host.restart(&h.spec.id).await.unwrap().unwrap();
    let s = wait_for(&mut rx, S::UpdateFailed).await;
    assert_eq!(s.last_error, Some(Kind::HealthTimeout));
    let s = h.host.ensure(&h.spec).await.unwrap();
    assert_eq!(s.state, S::UpdateFailed, "kept through a same-hash ensure");
    h.probe.healthy.store(true, SeqCst);
    tokio::time::sleep(Duration::from_secs(31)).await;
    h.host.ensure(&h.spec).await.unwrap();
    let s = wait_until(&mut rx, |s| s.endpoint.is_some_and(|e| e != a)).await;
    assert_eq!((s.state, s.last_error), (S::Healthy, None));
    Harness::settle().await;
    let r = restarts(&h);
    assert_eq!(
        (r.len(), r[0].rev, r[0].cause),
        (1, 3, ToolRestartCause::Operator)
    );
}

// A RestartTool after a rotation fails, then its retry succeeds: still `operator` (only a
// superseding hash would make it a spec change).
#[tokio::test(start_paused = true)]
async fn restart_tool_after_rotation_retry_keeps_operator() {
    let h = Harness::new().await;
    let a = healthy(&h).await.endpoint.unwrap();
    h.probe.healthy.store(false, SeqCst);
    h.probe.set(a.ip(), true);
    let mut rx = h.host.subscribe();
    h.secrets.bump("kube-token");
    h.host.restart(&h.spec.id).await.unwrap().unwrap();
    wait_for(&mut rx, S::UpdateFailed).await;
    h.probe.healthy.store(true, SeqCst);
    tokio::time::sleep(Duration::from_secs(31)).await;
    h.host.ensure(&h.spec).await.unwrap();
    wait_until(&mut rx, |s| s.endpoint.is_some_and(|e| e != a)).await;
    Harness::settle().await;
    let r = restarts(&h);
    assert_eq!(
        (r.len(), r[0].rev, r[0].cause),
        (1, 3, ToolRestartCause::Operator)
    );
}
