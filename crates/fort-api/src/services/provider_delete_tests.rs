//! `DeleteProvider`: PRV-009 against the active and staged bundles under the apply mutex, the
//! detach retry, and the delete that finishes in the background.

use std::time::Duration;

use fort_core::ledger::LedgerError;
use fort_core::ledger::payload::{EntryBody, RuntimeWrite};
use fort_core::provider::{ProfileCatalogSource as _, ProviderName, ProviderStatus};
use fort_core::runtime::{RejectReason, RuntimeError};
use fort_proto::v1::DeleteProviderResponse;
use fort_store::StoreError;
use fort_store::repos::{LedgerOutboxRepo, ProviderRepo, RuntimeOpRepo};
use fort_testkit::runtime::RuntimeMethod;
use tokio::task::JoinHandle;

use super::super::super::apply_tests::{active_hash, req, spawn_call};
use super::super::super::test_world::{Method, with_agent};
use super::rotate::{upkeep, users};
use super::*;

fn del(name: &str, id: &str) -> DeleteProviderRequest {
    DeleteProviderRequest {
        project: "sre".into(),
        name: name.into(),
        request_id: id.into(),
    }
}

async fn delete(w: &World, r: &DeleteProviderRequest) -> Result<DeleteProviderResponse, Status> {
    w.unary(DELETE, r).await
}

fn spawn_delete(
    w: &World,
    r: DeleteProviderRequest,
) -> JoinHandle<Result<DeleteProviderResponse, Status>> {
    let deps = w.deps.clone();
    tokio::spawn(async move {
        let resp = router(&deps)
            .oneshot(crate::authz::layer_tests::grpc(
                DELETE,
                &r,
                Some("Bearer 1"),
            ))
            .await
            .unwrap();
        Ok(messages(resp).await?.remove(0))
    })
}

async fn status(f: &Fx, name: &str) -> Option<ProviderStatus> {
    let p = ProjectRepo::resolve(&*f.w.store, &OrgId::default(), "sre")
        .await
        .unwrap()
        .unwrap();
    let row =
        f.w.store
            .get_by_name(&p.id, &ProviderName::new(name).unwrap())
            .await
            .unwrap();
    row.map(|r| r.record.status)
}

async fn deleted(f: &Fx) -> bool {
    let items = f.w.store.pending(500).await.unwrap();
    items
        .iter()
        .any(|i| matches!(i.draft.body(), EntryBody::ProviderDeleted(_)))
}

fn served(f: &Fx, id: &str) -> bool {
    f.catalog.snapshot().profiles.iter().any(|p| p.id == id)
}

// contract: PRV-009
#[tokio::test]
async fn prv_009_delete_referenced() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    users(&f, "anthropic", &["a1"]).await;
    let s = delete(&f.w, &del("anthropic", &rid())).await.unwrap_err();
    assert_eq!(
        (s.code(), reason(&s).as_str()),
        (Code::FailedPrecondition, "provider_referenced")
    );
    assert!(s.message().contains("sre/a1"), "{}", s.message());
    assert!(
        !f.w.runtime
            .calls()
            .methods()
            .contains(&RuntimeMethod::DeleteProvider)
    );
    assert_eq!(
        status(&f, "anthropic").await,
        Some(ProviderStatus::Ready {})
    );
}

// A delete that takes the apply mutex first wins: the apply compiled against the provider,
// and its commit's re-check then refuses it.
#[tokio::test]
async fn prv_delete_vs_apply() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    let files = with_agent(
        projects(&["sre", "fort"]),
        "sre",
        "a1",
        "providers: [anthropic]\n",
    );
    let before = active_hash(&f.w).await;
    let mutex = services(&f.w).apply.clone().lock_owned().await;
    let gone = spawn_delete(&f.w, del("anthropic", &rid()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let applied = spawn_call(&f.w.deps, 1, req(&files, &before, ""));
    tokio::time::sleep(Duration::from_millis(300)).await;
    drop(mutex);
    gone.await.unwrap().unwrap();
    let err = applied.await.unwrap().unwrap_err();
    assert_eq!(reason(&err), "provider_unavailable");
    assert_eq!(active_hash(&f.w).await, before);
    assert_eq!(status(&f, "anthropic").await, None);
}

// A staged apply that names the provider may still commit: the delete is refused (PRV-009).
#[tokio::test]
async fn prv_staged_apply_vs_delete() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    let files = with_agent(
        projects(&["sre", "fort"]),
        "sre",
        "a1",
        "providers: [anthropic]\n",
    );
    f.w.faults
        .fail_next(Method::CommitApply, 4, &StoreError::Busy);
    let err = apply(&f.w, &files, "").await.unwrap_err();
    assert_eq!(err.code(), Code::Unavailable, "left staged");
    let s = delete(&f.w, &del("anthropic", &rid())).await.unwrap_err();
    assert_eq!(reason(&s), "provider_referenced");
    assert!(s.message().contains("sre/a1"));
    assert_eq!(
        status(&f, "anthropic").await,
        Some(ProviderStatus::Ready {})
    );
}

// The client goes away during the detach wait; the task still finishes and records `{}`.
#[tokio::test]
async fn prv_delete_survives_deadline() {
    let mut f = fx().await;
    let api = f.w.deps.providers.take().unwrap();
    f.w.deps.providers = Some(api.with_detach_wait(Duration::from_millis(300)));
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    let attached = RuntimeError::Rejected {
        reason: RejectReason {
            code: "FAILED_PRECONDITION".into(),
            message: "attached".into(),
        },
    };
    f.w.runtime
        .fail_next(RuntimeMethod::DeleteProvider, attached, 1);
    let id = rid();
    let call = spawn_delete(&f.w, del("anthropic", &id));
    tokio::time::sleep(Duration::from_millis(100)).await;
    call.abort();
    for _ in 0..100 {
        if status(&f, "anthropic").await.is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(status(&f, "anthropic").await, None);
    assert!(deleted(&f).await);
    assert!(!served(&f, "arc-sre-anthropic"));
    delete(&f.w, &del("anthropic", &id)).await.unwrap();
}

#[tokio::test]
async fn prv_delete_finishes_in_background() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    let down = RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    };
    f.w.runtime
        .fail_next(RuntimeMethod::DeleteProvider, down, 1);
    let id = rid();
    let s = delete(&f.w, &del("anthropic", &id)).await.unwrap_err();
    assert_eq!(
        (s.code(), reason(&s).as_str()),
        (Code::Unavailable, "provider_delete_pending")
    );
    assert_eq!(
        status(&f, "anthropic").await,
        Some(ProviderStatus::Deleting {})
    );
    assert!(
        served(&f, "arc-sre-anthropic"),
        "its OpenShell provider still exists"
    );
    upkeep(&f).cleanup_pass().await;
    assert_eq!(status(&f, "anthropic").await, None);
    assert!(deleted(&f).await);
    assert!(!served(&f, "arc-sre-anthropic"));
    let s = delete(&f.w, &del("anthropic", &id)).await.unwrap_err();
    assert_eq!(reason(&s), "provider_delete_pending", "the stored answer");
    let s = delete(&f.w, &del("anthropic", &rid())).await.unwrap_err();
    assert_eq!(s.code(), Code::NotFound);
}

// contract: RTM-011
#[tokio::test]
async fn prv_delete_intent_durable_before_the_call() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    delete(&f.w, &del("anthropic", &rid())).await.unwrap();
    let intents: Vec<_> = f
        .ledger
        .records()
        .into_iter()
        .filter_map(|r| match r.body() {
            EntryBody::RuntimeWriteRequested(w) if w.write == RuntimeWrite::DeleteProvider => {
                Some((w.write, w.target.clone(), w.cause.clone()))
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        intents,
        [(
            RuntimeWrite::DeleteProvider,
            "anthropic".to_owned(),
            "api_delete".to_owned()
        )]
    );
    assert!(
        f.w.runtime
            .calls()
            .methods()
            .contains(&RuntimeMethod::DeleteProvider)
    );
}

// contract: RTM-011
#[tokio::test]
async fn prv_delete_ledger_failure_prevents_the_call() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    f.ledger.fail_next_durable(&LedgerError::Timeout, 1);
    let s = delete(&f.w, &del("anthropic", &rid())).await.unwrap_err();
    assert_eq!(
        (s.code(), reason(&s).as_str()),
        (Code::Unavailable, "provider_delete_pending")
    );
    let calls = f.w.runtime.calls().methods();
    assert!(!calls.contains(&RuntimeMethod::DeleteProvider), "{calls:?}");
    assert!(served(&f, "arc-sre-anthropic"));
    assert_eq!(
        status(&f, "anthropic").await,
        Some(ProviderStatus::Deleting {})
    );
    assert!(
        f.w.store.open_ops().await.unwrap().is_empty(),
        "the op ended as failed"
    );
    // The ledger is back: the upkeep finishes the delete.
    upkeep(&f).cleanup_pass().await;
    assert_eq!(status(&f, "anthropic").await, None);
}

#[tokio::test]
async fn delete_refused_once_draining() {
    // Gate 3 round 3: admission comes before the request id is reserved and the provider is
    // marked deleting, so a delete refused by shutdown's drain changes nothing.
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    assert_eq!(f.w.deps.drain.drain(Duration::from_secs(1)).await, 0);
    let id = rid();
    let s = delete(&f.w, &del("anthropic", &id)).await.unwrap_err();
    assert_eq!(s.code(), Code::Unavailable);
    assert_eq!(
        status(&f, "anthropic").await,
        Some(ProviderStatus::Ready {})
    );
    let since = fort_core::TimestampMs::from_millis(0);
    let op = id.parse().unwrap();
    let row = fort_store::repos::ApiRequestRepo::get(&*f.w.store, &op, since).await;
    assert!(row.unwrap().is_none(), "the request id was reserved");
}
