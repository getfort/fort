//! `ReleaseAgent`, `ReleaseAll` and `RestartAgent` through `router()` over the real stop switch:
//! a release refused while the policy isn't loaded, serialized with applies and surviving a
//! cancelled request; a restart refused while stopped, and one that writes only its request.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::BundleHash;
use fort_core::approval::StopScope;
use fort_proto::v1::{
    ErrorCode, ReleaseAgentResponse, ReleaseAllResponse, RestartAgentResponse, RestartMode,
    StopAgentResponse,
};
use fort_store::StoreError;
use fort_store::types::{AgentStatus, RestartMode as Mode, RestartRequest};
use tokio::sync::Notify;
use tonic::Code;

use super::super::apply_tests::{
    active_hash, hold, key, parts, release as let_load, req, spawn_call, when_loading,
};
use super::super::project_tests::set_status;
use super::super::test_control::{
    Control, RELEASE, RELEASE_ALL, RESTART, STOP, control, fleet, release, release_all, restart,
    stop,
};
use super::super::test_world::with_agent;
use super::{released, released_all, stop_all_as, stop_as};

#[track_caller]
fn policy_not_loaded<T: std::fmt::Debug>(r: Result<T, tonic::Status>) {
    let st = r.unwrap_err();
    let want = (Code::FailedPrecondition, ErrorCode::AgentStopped);
    assert_eq!((parts(&st).0, parts(&st).1), want, "{st:?}");
    assert_eq!(parts(&st).2, "policy_not_loaded");
}

fn fail_loads(c: &Control) {
    *c.w.gate.fail.lock().unwrap() = true;
}

#[tokio::test]
async fn release_refused_while_policy_not_loaded() {
    let c = control().await;
    let a1 = c.id("alpha", "a1").await;
    stop_as(&c, a1, &key()).await.unwrap();
    stop_all_as(&c, &key()).await;
    let loaded = c.w.gate.active.lock().unwrap().clone().unwrap();
    // The gate holds another bundle than the store's, then none at all.
    let other = (BundleHash::from_bytes([9; 32]), loaded.1.clone());
    for gate in [Some(other), None] {
        *c.w.gate.active.lock().unwrap() = gate;
        let rid = key();
        policy_not_loaded(
            c.call::<ReleaseAgentResponse>(1, RELEASE, &release(a1, &rid))
                .await,
        );
        policy_not_loaded(
            c.call::<ReleaseAllResponse>(1, RELEASE_ALL, &release_all(""))
                .await,
        );
        assert_eq!(c.row(&rid).await, None, "nothing recorded");
    }
    assert_eq!(c.stops.snapshot().unwrap().agents.len(), 1, "still stopped");
    assert_eq!(c.stopped(a1), Some(StopScope::All));
    // The store's active bundle can't be read: refused too (fail closed).
    *c.w.gate.active.lock().unwrap() = Some(loaded);
    c.w.store.fail_next(StoreError::Io);
    policy_not_loaded(
        c.call::<ReleaseAgentResponse>(1, RELEASE, &release(a1, ""))
            .await,
    );
    assert_eq!(c.stop_repo.releases.load(Ordering::SeqCst), 0);
    assert_eq!(released_all(&c).await, 1);
    assert_eq!(released(&c, a1).await, 1);
    assert_eq!(c.stopped(a1), None);
}

#[tokio::test]
async fn release_survives_cancellation_and_keeps_the_mutex() {
    let c = control().await;
    let a1 = c.id("alpha", "a1").await;
    stop_as(&c, a1, &key()).await.unwrap();
    let held = Arc::new(Notify::new());
    *c.stop_repo.release_hold.lock().unwrap() = Some(held.clone());
    let started = c.stop_repo.release_started.notified();
    tokio::pin!(started);
    started.as_mut().enable();
    let rid = key();
    let call = c.spawn::<ReleaseAgentResponse>(1, RELEASE, release(a1, &rid));
    tokio::time::timeout(Duration::from_secs(10), started)
        .await
        .expect("the release reached the store");
    call.abort();
    assert!(call.await.unwrap_err().is_cancelled());
    // An apply whose gate load fails starts meanwhile: it waits for the release's mutex.
    fail_loads(&c);
    let loads = c.w.gate.loads.lock().unwrap().len();
    let changed = with_agent(fleet(), "beta", "b2", "");
    let apply = spawn_call(&c.w.deps, 1, req(&changed, &active_hash(&c.w).await, ""));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!apply.is_finished(), "the apply waits for the mutex");
    assert_eq!(c.w.gate.loads.lock().unwrap().len(), loads);
    *c.stop_repo.release_hold.lock().unwrap() = None;
    held.notify_one();
    assert_eq!(apply.await.unwrap().unwrap_err().code(), Code::Internal);
    // The release completed and recorded its answer before the apply ran; the apply's global
    // stop stays engaged.
    let set = c.stops.snapshot().unwrap();
    assert!(
        !set.agents.contains_key(&a1),
        "the cancelled release went through"
    );
    assert!(set.global.is_some(), "the apply's stop-all");
    let row = c.row(&rid).await.unwrap();
    assert_eq!(row.result_json, r#"{"released":1}"#);
}

#[tokio::test]
async fn release_serialized_with_failed_apply() {
    let c = control().await;
    let held = hold(&c.w);
    fail_loads(&c);
    let changed = with_agent(fleet(), "beta", "b2", "");
    let expected = active_hash(&c.w).await;
    let apply = when_loading(&c.w, || {
        spawn_call(&c.w.deps, 1, req(&changed, &expected, ""))
    })
    .await;
    let rid = key();
    let rel = c.spawn::<ReleaseAllResponse>(1, RELEASE_ALL, release_all(&rid));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!rel.is_finished(), "the release waits for the apply");
    let_load(&c.w, &held);
    assert_eq!(apply.await.unwrap().unwrap_err().code(), Code::Internal);
    policy_not_loaded(rel.await.unwrap());
    let a1 = c.id("alpha", "a1").await;
    assert_eq!(
        c.stopped(a1),
        Some(StopScope::All),
        "the apply's stop stays"
    );
    assert_eq!(c.row(&rid).await, None);
}

#[tokio::test]
async fn restart_stopped_agent_is_agent_stopped() {
    let c = control().await;
    let (a1, a2) = (c.id("alpha", "a1").await, c.id("alpha", "a2").await);
    let stopped = |r: Result<RestartAgentResponse, tonic::Status>| {
        let st = r.unwrap_err();
        let want = (Code::FailedPrecondition, ErrorCode::AgentStopped);
        assert_eq!((parts(&st).0, parts(&st).1), want, "{st:?}");
        assert_eq!(parts(&st).2, "agent_stopped");
    };
    let triggers = c.triggers();
    stop_as(&c, a1, &key()).await.unwrap();
    stopped(c.call(1, RESTART, &restart(a1, &key())).await);
    stopped(c.call(1, RESTART, &restart(a1, "")).await);
    stop_all_as(&c, &key()).await;
    stopped(c.call(1, RESTART, &restart(a2, &key())).await);
    for a in [a1, a2] {
        assert_eq!(c.rec(a).await.restart_request, None);
    }
    assert_eq!(c.triggers(), triggers, "nothing to reconcile");
}

#[tokio::test]
async fn restart_writes_only_the_request() {
    let c = control().await;
    let a1 = c.id("alpha", "a1").await;
    set_status(&c.w.store, a1, AgentStatus::Running, 3).await;
    let before = c.rec(a1).await;
    let triggers = c.triggers();
    let rid = key();
    let mut r = restart(a1, &rid);
    r.mode = RestartMode::InPlace.into();
    let got: RestartAgentResponse = c.call(1, RESTART, &r).await.unwrap();
    assert_eq!(got.agent.unwrap().id, a1.to_string());
    let after = c.rec(a1).await;
    let want = RestartRequest {
        mode: Mode::InPlace,
        request_id: rid.parse().unwrap(),
    };
    assert_eq!(after.restart_request, Some(want));
    let mut same = after.clone();
    same.restart_request = None;
    same.updated_at = before.updated_at;
    assert_eq!(same, before, "counters, status and generation unchanged");
    assert_eq!(c.triggers(), triggers + 1);
    // Without a request id: a fresh one, still consumed once by the planner.
    set_status(&c.w.store, a1, AgentStatus::Running, 3).await;
    c.call::<RestartAgentResponse>(1, RESTART, &restart(a1, ""))
        .await
        .unwrap();
    let fresh = c.rec(a1).await.restart_request.unwrap();
    assert_eq!(fresh.mode, Mode::Recreate);
    assert_ne!(fresh.request_id, rid.parse().unwrap());
}

#[tokio::test]
async fn stop_refused_by_the_drain_leaves_no_reservation() {
    // Gate 3 round 1: a keyed stop reserves its request id before the drain admits its task.
    // Refused because shutdown's drain started, it abandons the reservation, so nothing is
    // left `in progress` across the restart and no stop took effect.
    let c = control().await;
    let a = c.id("alpha", "a1").await;
    let rid = "6f1c5d3e-2a4b-4c8d-9e0f-1a2b3c4d5e6f";
    let handle = c.w.deps.services_handle().unwrap();
    assert_eq!(handle.drain_mutations(Duration::from_secs(1)).await, 0);
    let r = c.call::<StopAgentResponse>(1, STOP, &stop(a, rid)).await;
    assert_eq!(r.unwrap_err().code(), Code::Unavailable);
    assert!(
        c.row(rid).await.is_none(),
        "the reservation was left behind"
    );
    assert!(c.stopped(a).is_none(), "a refused stop took effect");
}

#[tokio::test]
async fn restart_refused_once_draining() {
    // Gate 3 round 3: `RestartAgent` is on the drain, so once it started nothing is written.
    let c = control().await;
    let a1 = c.id("alpha", "a1").await;
    set_status(&c.w.store, a1, AgentStatus::Running, 3).await;
    let before = c.rec(a1).await;
    assert_eq!(c.w.deps.drain.drain(Duration::from_secs(1)).await, 0);
    let rid = key();
    let r = c
        .call::<RestartAgentResponse>(1, RESTART, &restart(a1, &rid))
        .await;
    assert_eq!(r.unwrap_err().code(), Code::Unavailable);
    assert_eq!(
        c.rec(a1).await,
        before,
        "a restart was persisted while draining"
    );
    assert!(c.row(&rid).await.is_none(), "its request id was reserved");
}
