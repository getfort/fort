//! A row removed underneath a write: a project's removal deletes provider rows without the
//! provider lock, so a delete, a rotation or a registration in flight can find its row gone,
//! and its op must still end.

use std::time::Duration;

use fort_core::provider::ProviderName;
use fort_store::repos::{ProviderRepo, RuntimeOpRepo};
use fort_store::types::{OpKind, OpState, Settle, Settled, TimestampMs};

use super::super::super::provider_ops::{fresh_op, new_op};
use super::recovery::{NOW, delete_req, spawn_unary_delete, sre};
use super::rotate::{bedrock, upkeep};
use super::upkeep::row;
use super::*;

// A project's removal deletes the provider row while the API's delete awaits the gateway: the
// delete is done, and its op still ends.
#[tokio::test]
async fn prv_delete_survives_row_removed_underneath() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    f.w.runtime.set_latency(Duration::from_millis(300));
    let call = spawn_unary_delete(&f, delete_req("anthropic", &rid()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let p = sre(&f).await;
    let n = ProviderName::new("anthropic").unwrap();
    let id =
        f.w.store
            .get_by_name(&p.id, &n)
            .await
            .unwrap()
            .unwrap()
            .record
            .id;
    let removed = Settle {
        id,
        to: Settled::Deleted,
        op: None,
        rec: None,
        request: None,
        at: TimestampMs::from_millis(NOW),
    };
    f.w.store.settle(removed).await.unwrap();
    call.await.unwrap().unwrap();
    f.w.runtime.set_latency(Duration::ZERO);
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}

// An API delete op no provider row owns (the row went with a project's removal, or a crash
// came between) is ended by the cleanup once it is old; a young one is left.
#[tokio::test]
async fn prv_stranded_delete_op_is_swept() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, p) = row(&f).await;
    let removed = Settle {
        id: r.record.id,
        to: Settled::Deleted,
        op: None,
        rec: None,
        request: None,
        at: TimestampMs::from_millis(NOW),
    };
    f.w.store.settle(removed).await.unwrap();
    let (old, young) = (fresh_op().unwrap(), fresh_op().unwrap());
    let issue = |id, at: i64| {
        let n = new_op(
            &r.record,
            &p.workspace,
            id,
            OpKind::DeleteProvider,
            TimestampMs::from_millis(at),
        );
        RuntimeOpRepo::issue(&*f.w.store, n)
    };
    issue(old, 0).await.unwrap();
    issue(young, i64::MAX / 2).await.unwrap();
    upkeep(&f).cleanup_pass().await;
    let store = f.w.store.clone();
    let state = |id| {
        let store = store.clone();
        async move {
            RuntimeOpRepo::get(&*store, id)
                .await
                .unwrap()
                .unwrap()
                .state
        }
    };
    assert_eq!(state(old).await, OpState::Abandoned);
    assert_eq!(state(young).await, OpState::Issued);
}

// A project's removal deleted the provider row while a rotation (or registration) was in
// flight: the op's settlement found no row, and no pass can find the op through one. The
// cleanup ends it once it is old; a young one is left.
#[tokio::test]
async fn prv_stranded_rotation_op_is_swept() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, p) = row(&f).await;
    let removed = Settle {
        id: r.record.id,
        to: Settled::Deleted,
        op: None,
        rec: None,
        request: None,
        at: TimestampMs::from_millis(NOW),
    };
    f.w.store.settle(removed).await.unwrap();
    let (old, young) = (fresh_op().unwrap(), fresh_op().unwrap());
    for (id, kind, at) in [
        (old, OpKind::RotateProvider, 0),
        (young, OpKind::RegisterProvider, i64::MAX / 2),
    ] {
        let n = new_op(
            &r.record,
            &p.workspace,
            id,
            kind,
            TimestampMs::from_millis(at),
        );
        RuntimeOpRepo::issue(&*f.w.store, n).await.unwrap();
    }
    upkeep(&f).cleanup_pass().await;
    let state = |id| {
        let store = f.w.store.clone();
        async move {
            RuntimeOpRepo::get(&*store, id)
                .await
                .unwrap()
                .unwrap()
                .state
        }
    };
    assert_eq!(state(old).await, OpState::Abandoned);
    assert_eq!(state(young).await, OpState::Issued);
}

// A write holds its provider's lock for its whole run: an old op of a provider whose lock is
// held is never taken for stranded, however long it has run. Once the lock is free and still
// no row exists, the next pass ends it.
#[tokio::test]
async fn prv_stranded_sweep_respects_the_provider_lock() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, p) = row(&f).await;
    let removed = Settle {
        id: r.record.id,
        to: Settled::Deleted,
        op: None,
        rec: None,
        request: None,
        at: TimestampMs::from_millis(NOW),
    };
    f.w.store.settle(removed).await.unwrap();
    let op = fresh_op().unwrap();
    let new = new_op(
        &r.record,
        &p.workspace,
        op,
        OpKind::RotateProvider,
        TimestampMs::from_millis(0),
    );
    RuntimeOpRepo::issue(&*f.w.store, new).await.unwrap();
    let api = f.w.deps.providers.as_ref().unwrap();
    let held = api.inner.locks.try_lock(p.id, &r.record.name).unwrap();
    upkeep(&f).cleanup_pass().await;
    let state = || async {
        RuntimeOpRepo::get(&*f.w.store, op)
            .await
            .unwrap()
            .unwrap()
            .state
    };
    assert_eq!(state().await, OpState::Issued, "a write holds the lock");
    drop(held);
    upkeep(&f).cleanup_pass().await;
    assert_eq!(state().await, OpState::Abandoned);
}
