//! API-007 for keyed no-change applies, and replays that must not act for the wrong caller, a
//! revoked caller, a dry run, or a row another apply overtook.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Duration;

use fort_core::OrgId;
use fort_core::identity::Scope;
use fort_proto::v1::{ApplyBundleRequest, ApplyBundleResponse, ErrorCode};
use fort_store::StoreError;
use fort_store::repos::BundleRepo;
use fort_store::types::ApplyState;
use tonic::Code;

use super::super::apply_tests::{
    active_hash, admin, apply, bundle, grant_all, hold, key, left_staged, outbox, parts, release,
    req, row, spawn_call, when_loading,
};
use super::call;

/// Caller 1 applies `bundle(["a1"])` (no key), then the same bundle as a no-change apply with
/// key `id`.
async fn noop_with_key(w: &super::World, id: &str) -> ApplyBundleResponse {
    apply(w, &bundle(&["a1"]), "").await.unwrap();
    let r = apply(w, &bundle(&["a1"]), id).await.unwrap();
    assert!(r.noop && r.apply_id.is_empty());
    r
}

// contract: API-007
#[tokio::test]
async fn api_007_noop_key_reuse_other_bundle() {
    let w = admin();
    let id = key();
    noop_with_key(&w, &id).await;
    let rec = row(&w, &id).await.unwrap();
    assert_eq!(
        (rec.state, rec.abort_reason.as_str()),
        (ApplyState::Aborted, "noop")
    );
    let st = apply(&w, &bundle(&["a2"]), &id).await.unwrap_err();
    assert_eq!(parts(&st).1, ErrorCode::IdempotencyMismatch);
}

// contract: API-007
#[tokio::test]
async fn api_007_noop_replay_after_later_apply() {
    let w = admin();
    let id = key();
    let first = noop_with_key(&w, &id).await;
    let a = active_hash(&w).await;
    apply(&w, &bundle(&["a2"]), "").await.unwrap();
    assert_eq!(
        call(&w, &req(&bundle(&["a1"]), &a, &id)).await.unwrap(),
        first
    );
}

// contract: API-007
#[tokio::test]
async fn api_007_concurrent_noop_same_request_id() {
    let w = admin();
    let a = bundle(&["a1"]);
    // A failed load leaves the policy unloaded, so the first no-change apply holds the mutex
    // while it reloads (held here).
    *w.gate.fail.lock().unwrap() = true;
    apply(&w, &a, "").await.unwrap_err();
    *w.gate.fail.lock().unwrap() = false;
    let hash = active_hash(&w).await;
    let id = key();
    let held = hold(&w);
    let first = when_loading(&w, || spawn_call(&w.deps, 1, req(&a, &hash, &id))).await;
    // B queues on the mutex first, then the second request with key X.
    let b = spawn_call(&w.deps, 1, req(&bundle(&["a2"]), &hash, ""));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let second = spawn_call(&w.deps, 1, req(&a, &hash, &id));
    tokio::time::sleep(Duration::from_millis(300)).await;
    release(&w, &held);
    let first = first.await.unwrap().unwrap();
    assert!(first.noop);
    b.await.unwrap().unwrap();
    assert_eq!(
        second.await.unwrap().unwrap(),
        first,
        "X's noop, not BUNDLE_CONFLICT"
    );
}

// contract: API-007
#[tokio::test]
async fn api_007_noop_abort_failure_then_retry() {
    let w = admin();
    apply(&w, &bundle(&["a1"]), "").await.unwrap();
    let active = BundleRepo::active(&*w.store, &OrgId::default())
        .await
        .unwrap()
        .unwrap();
    let before = outbox(&w).await;
    let id = key();
    w.faults.fail(super::Method::AbortApply, 0, StoreError::Io);
    let st = apply(&w, &bundle(&["a1"]), &id).await.unwrap_err();
    assert_eq!(
        st.code(),
        Code::Internal,
        "an unrecorded key is never success"
    );
    assert_eq!(row(&w, &id).await.unwrap().state, ApplyState::Staged);
    let r = apply(&w, &bundle(&["a1"]), &id).await.unwrap();
    assert!(r.noop);
    let rec = row(&w, &id).await.unwrap();
    assert_eq!(
        (rec.state, rec.abort_reason.as_str()),
        (ApplyState::Aborted, "noop")
    );
    let now = BundleRepo::active(&*w.store, &OrgId::default())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(now.apply_id, active.apply_id, "never committed");
    assert_eq!(outbox(&w).await, before);
}

// contract: API-007
#[tokio::test]
async fn api_007_replay_other_caller_refused() {
    let w = admin();
    grant_all(&w, 2);
    let id = key();
    left_staged(&w, &bundle(&["a1"]), &id).await;
    let r = req(&bundle(&["a1"]), "", &id);
    let st = w
        .call_as::<ApplyBundleResponse>(2, super::APPLY, &r)
        .await
        .unwrap_err();
    assert_eq!(parts(&st).1, ErrorCode::IdempotencyMismatch);
    assert_eq!(row(&w, &id).await.unwrap().state, ApplyState::Staged);
    assert!(w.gate.loads.lock().unwrap().is_empty());
}

// contract: API-007
#[tokio::test]
async fn api_007_replay_after_revocation_denied() {
    let w = admin();
    grant_all(&w, 2);
    let as_two = |r: ApplyBundleRequest| {
        let w = &w;
        async move { w.call_as::<ApplyBundleResponse>(2, super::APPLY, &r).await }
    };
    apply(&w, &bundle(&["a1"]), "").await.unwrap();
    let a = active_hash(&w).await;
    let noop = req(&bundle(&["a1"]), &a, &key());
    as_two(noop.clone()).await.unwrap();
    let committed = req(&bundle(&["a2"]), &a, &key());
    as_two(committed.clone()).await.unwrap();
    w.authz
        .grants
        .lock()
        .unwrap()
        .retain(|(n, _, s)| *n != 2 || *s != Scope::Global);
    for r in [noop, committed] {
        let st = as_two(r).await.unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied);
    }
}

// contract: API-007
#[tokio::test]
async fn api_007_replay_during_original_retries() {
    let w = admin();
    w.faults
        .fail_next(super::Method::CommitApply, 2, &StoreError::Busy);
    let r = req(&bundle(&["a1"]), "", &key());
    let first = spawn_call(&w.deps, 1, r.clone());
    // The original has staged and is in its busy retries.
    for _ in 0..500 {
        if !w.store.staged_applies().await.unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(!first.is_finished());
    let second = spawn_call(&w.deps, 1, r);
    let first = first.await.unwrap().unwrap();
    assert_eq!(second.await.unwrap().unwrap(), first);
}

// contract: API-007
#[tokio::test]
async fn api_007_staged_replay_conflict_aborts() {
    let w = admin();
    let id = key();
    left_staged(&w, &bundle(&["a1"]), &id).await;
    let c = apply(&w, &bundle(&["c1"]), "").await.unwrap();
    let st = call(&w, &req(&bundle(&["a1"]), "", &id)).await.unwrap_err();
    assert_eq!(st.code(), Code::Aborted);
    let d = crate::error::tests::detail_of(&st);
    assert_eq!(d.code(), ErrorCode::BundleConflict);
    assert_eq!(d.active_bundle_hash, c.bundle_hash);
    let rec = row(&w, &id).await.unwrap();
    assert_eq!(
        (rec.state, rec.abort_reason.as_str()),
        (ApplyState::Aborted, "conflict")
    );
}

// contract: API-007
#[tokio::test]
async fn api_007_dry_run_never_replays() {
    let w = admin();
    let id = key();
    left_staged(&w, &bundle(&["a1"]), &id).await;
    let r = ApplyBundleRequest {
        dry_run: true,
        ..req(&bundle(&["a1"]), "", &id)
    };
    let got = call(&w, &r).await.unwrap();
    assert!(got.apply_id.is_empty() && got.diff.is_some());
    assert_eq!(row(&w, &id).await.unwrap().state, ApplyState::Staged);
    assert!(w.gate.loads.lock().unwrap().is_empty());
}
