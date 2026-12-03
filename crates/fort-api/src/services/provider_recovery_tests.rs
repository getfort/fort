//! What proves a gateway provider is Fort's before anything deletes it, the request
//! reservation after an unclear rotation, a delete retry's earlier ops, a project removal
//! racing a delete, and a recreate against an in-place restart.

use std::time::Duration;

use fort_core::provider::{ProviderName, ProviderStatus};
use fort_core::runtime::{RejectReason, Runtime as _, RuntimeError};
use fort_proto::v1::{DeleteProviderResponse, SecretField};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, ProviderRepo, RuntimeOpRepo};
use fort_store::types::{
    AgentStatus, AgentTransition, OpKind, OpOutcome, OpState, Project, RestartMode, RestartRequest,
    RestartWrite, TimestampMs,
};
use fort_testkit::runtime::RuntimeMethod;
use tower::ServiceExt as _;

use super::super::super::provider_ops::{fresh_op, new_op, referencing, restart_all};
use super::rotate::{agent, bedrock, bedrock_with, rot, rotate, upkeep, users};
use super::upkeep::{begin, registering_with_op, row};
use super::*;

pub(super) const NOW: i64 = 1_700_000_000_000;

pub(super) fn down() -> RuntimeError {
    RuntimeError::Unavailable {
        retry_after: Duration::ZERO,
    }
}

pub(super) async fn sre(f: &Fx) -> Project {
    ProjectRepo::resolve(&*f.w.store, &OrgId::default(), "sre")
        .await
        .unwrap()
        .unwrap()
}

pub(super) async fn gone_from_store(f: &Fx, name: &str) -> bool {
    let p = sre(f).await;
    let n = ProviderName::new(name).unwrap();
    f.w.store.get_by_name(&p.id, &n).await.unwrap().is_none()
}

async fn at_gateway(f: &Fx, name: &str) -> bool {
    let p = sre(f).await;
    let n = ProviderName::new(name).unwrap();
    f.w.runtime.provider_status(&p.workspace, &n).await.is_ok()
}

pub(super) fn delete_req(name: &str, id: &str) -> DeleteProviderRequest {
    DeleteProviderRequest {
        project: "sre".into(),
        name: name.into(),
        request_id: id.into(),
    }
}

// A create the gateway applied but never answered: the live undo asks whose the provider is,
// finds this registration's label, and deletes it.
#[tokio::test]
async fn prv_live_unanswered_create_ours_is_deleted() {
    let f = fx().await;
    f.w.runtime
        .fail_after_apply(RuntimeMethod::RegisterProvider, down(), 1);
    let s = register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap_err();
    assert_eq!(s.code(), Code::Unavailable);
    let calls = f.w.runtime.calls().methods();
    assert!(calls.contains(&RuntimeMethod::ProviderLabels), "{calls:?}");
    assert!(calls.contains(&RuntimeMethod::DeleteProvider), "{calls:?}");
    assert!(gone_from_store(&f, "anthropic").await);
    assert!(!at_gateway(&f, "anthropic").await);
}

// The same, but the label cannot be read: the row stays `registering` and the upkeep settles
// it once the gateway answers (the provider is then proven ours and deleted).
#[tokio::test]
async fn prv_live_unanswered_create_unreadable_left_to_upkeep() {
    let f = fx().await;
    f.w.runtime
        .fail_after_apply(RuntimeMethod::RegisterProvider, down(), 1);
    f.w.runtime
        .fail_next(RuntimeMethod::ProviderLabels, down(), 1);
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap_err();
    assert!(!gone_from_store(&f, "anthropic").await, "the row is kept");
    assert!(at_gateway(&f, "anthropic").await);
    upkeep(&f).recover_at_start().await.unwrap();
    assert!(gone_from_store(&f, "anthropic").await);
    assert!(!at_gateway(&f, "anthropic").await);
}

// A create journaled as failed (a timeout, say) proves nothing: the label decides, and a
// foreign provider of that name stays.
#[tokio::test]
async fn prv_registering_failed_create_is_read_by_label() {
    let f = fx().await;
    bedrock(&f).await;
    let (_, p) = registering_with_op(&f, true).await;
    let (now, _) = row(&f).await;
    let failed = OpOutcome::Failed("timeout".to_owned());
    RuntimeOpRepo::finish(&*f.w.store, now.op, failed, TimestampMs::from_millis(NOW))
        .await
        .unwrap();
    let n = ProviderName::new("bedrock").unwrap();
    f.w.runtime
        .set_provider_labels(&p.workspace, &n, std::collections::BTreeMap::new());
    upkeep(&f).recover_at_start().await.unwrap();
    assert!(gone_from_store(&f, "bedrock").await);
    assert!(f.w.runtime.provider_status(&p.workspace, &n).await.is_ok());
}

// The create's journaled success is the proof, and later ops never move it: a refresh
// registration's row still points at it, and a compensation cut off mid-delete (its own op
// open) is finished from the same proof.
#[tokio::test]
async fn prv_creation_proof_survives_compensation_crash() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, p) = row(&f).await;
    let create = RuntimeOpRepo::get(&*f.w.store, r.op)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        (create.kind, create.state),
        (OpKind::RegisterProvider, OpState::Succeeded)
    );
    f.w.store
        .set_status(&r.record.id, ProviderStatus::Registering {}, None)
        .await
        .unwrap();
    let cut = fresh_op().unwrap();
    let new = new_op(
        &r.record,
        &p.workspace,
        cut,
        OpKind::DeleteProvider,
        TimestampMs::from_millis(NOW),
    );
    RuntimeOpRepo::issue(&*f.w.store, new).await.unwrap();
    upkeep(&f).recover_at_start().await.unwrap();
    assert!(gone_from_store(&f, "bedrock").await);
    assert!(!at_gateway(&f, "bedrock").await, "deleted on the proof");
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}

// A `registering` row with the lock free is a crash's leftover: an API delete by name must
// not touch the gateway's provider before the upkeep has settled whose it is.
#[tokio::test]
async fn prv_delete_refuses_registering_row() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, _) = row(&f).await;
    f.w.store
        .set_status(&r.record.id, ProviderStatus::Registering {}, None)
        .await
        .unwrap();
    let s =
        f.w.unary::<DeleteProviderResponse>(DELETE, &delete_req("bedrock", &rid()))
            .await
            .unwrap_err();
    assert_eq!(
        (s.code(), reason(&s).as_str()),
        (Code::Unavailable, "provider_recovery_pending")
    );
    assert!(at_gateway(&f, "bedrock").await);
    let (after, _) = row(&f).await;
    assert_eq!(after.record.status, ProviderStatus::Registering {});
}

// A static rotation the gateway may have applied keeps its reservation: the same request_id
// cannot rotate again.
#[tokio::test]
async fn prv_static_rotation_keeps_reservation_after_unclear_failure() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
    f.w.runtime
        .fail_after_apply(RuntimeMethod::RotateProvider, down(), 1);
    let same = rid();
    let msgs = rot(
        "anthropic",
        None,
        &same,
        &[(SecretField::ApiKey, b"second-key")],
    );
    rotate(&f.w, &msgs).await.unwrap_err();
    rotate(&f.w, &msgs).await.unwrap_err();
    let sent =
        f.w.runtime
            .calls()
            .methods()
            .iter()
            .filter(|m| **m == RuntimeMethod::RotateProvider)
            .count();
    assert_eq!(sent, 1, "the retry sent nothing");
}

// The first delete attempt is refused (still attached) and its failure cannot be recorded;
// the retry succeeds. The first op must end before the row goes, or nothing could find it.
#[tokio::test]
async fn prv_delete_retry_closes_earlier_op() {
    let mut f = fx().await;
    let api = f.w.deps.providers.take().unwrap();
    f.w.deps.providers = Some(api.with_detach_wait(Duration::from_millis(50)));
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
    f.w.runtime.set_latency(Duration::from_millis(300));
    let call = spawn_unary_delete(&f, delete_req("anthropic", &rid()));
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The next write is the first op's failure record.
    f.w.store.fail_next_write(StoreError::Busy);
    call.await.unwrap().unwrap();
    f.w.runtime.set_latency(Duration::ZERO);
    assert!(gone_from_store(&f, "anthropic").await);
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}

pub(super) fn spawn_unary_delete(
    f: &Fx,
    r: DeleteProviderRequest,
) -> tokio::task::JoinHandle<Result<DeleteProviderResponse, Status>> {
    let deps = f.w.deps.clone();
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

// A reconfigure's recreate is not replaced by a later in-place restart.
#[tokio::test]
async fn prv_recreate_outranks_in_place_restart() {
    let f = fx().await;
    bedrock(&f).await;
    users(&f, "bedrock", &["a1"]).await;
    let (_, p) = row(&f).await;
    let s = services(&f.w);
    let agents = referencing(&s, p.id, "bedrock").await.unwrap();
    let op = fresh_op().unwrap();
    restart_all(&s, op, &agents).await.unwrap();
    let before = agent(&f, "a1").await.restart_request.unwrap();
    assert_eq!(before.mode, RestartMode::Recreate);
    let in_place = RestartWrite {
        agent: agents[0].0,
        request: RestartRequest {
            mode: RestartMode::InPlace,
            request_id: fresh_op().unwrap(),
        },
        key: None,
        result_json: "{}".to_owned(),
        at: TimestampMs::from_millis(NOW),
        since: TimestampMs::from_millis(0),
    };
    f.w.store.request_restart(in_place).await.unwrap();
    assert_eq!(agent(&f, "a1").await.restart_request.unwrap(), before);
}

// A force-mint the gateway applied whose refresh poll then answers with a refusal is still a
// possibly applied rotation: the same request_id cannot send a second one.
#[tokio::test]
async fn prv_refresh_rotate_keeps_reservation_after_refused_poll() {
    let f = fx().await;
    bedrock(&f).await;
    let rotations = || {
        f.w.runtime
            .calls()
            .methods()
            .iter()
            .filter(|m| **m == RuntimeMethod::RotateProvider)
            .count()
    };
    let before = rotations();
    let refused = RuntimeError::Rejected {
        reason: RejectReason {
            code: "FAILED_PRECONDITION".into(),
            message: "refresh failed".into(),
        },
    };
    f.w.runtime
        .fail_after_apply(RuntimeMethod::RotateProvider, refused, 1);
    let msgs = rot("bedrock", None, &rid(), &[]);
    rotate(&f.w, &msgs).await.unwrap_err();
    rotate(&f.w, &msgs).await.unwrap_err();
    assert_eq!(rotations(), before + 1, "the retry sent nothing");
}

// A rotation whose end was not recorded keeps the provider: deleting it would strand the op
// (the upkeep finds ops through provider rows), and a re-registered name would inherit it.
#[tokio::test]
async fn prv_delete_waits_for_open_rotation() {
    let f = fx().await;
    bedrock(&f).await;
    let op = begin(&f).await;
    let s =
        f.w.unary::<DeleteProviderResponse>(DELETE, &delete_req("bedrock", &rid()))
            .await
            .unwrap_err();
    assert_eq!(
        (s.code(), reason(&s).as_str()),
        (Code::Unavailable, "provider_recovery_pending")
    );
    assert!(at_gateway(&f, "bedrock").await);
    assert!(!gone_from_store(&f, "bedrock").await);
    // Once the upkeep has resolved the rotation, the delete goes through.
    upkeep(&f).cleanup_pass().await;
    let closed = RuntimeOpRepo::get(&*f.w.store, op).await.unwrap().unwrap();
    assert_ne!(closed.state, OpState::Issued);
    f.w.unary::<DeleteProviderResponse>(DELETE, &delete_req("bedrock", &rid()))
        .await
        .unwrap();
    assert!(gone_from_store(&f, "bedrock").await);
}

// Recovery's ownership check rests on this: every provider Fort creates carries its row id.
#[tokio::test]
async fn prv_create_sets_provider_id_label() {
    let f = fx().await;
    register(&f.w, &anthropic("anthropic", &rid()))
        .await
        .unwrap();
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
    let labels =
        f.w.runtime
            .provider_labels(&p.workspace, &n)
            .await
            .unwrap()
            .unwrap();
    assert_eq!(labels.get("fort.io/provider-id"), Some(&id.to_string()));
    assert_eq!(
        labels.get("fort.io/managed").map(String::as_str),
        Some("true")
    );
}

/// Moves `name`'s agent to `status` (the reconciler's own move, for the test).
async fn move_agent(f: &Fx, name: &str, status: AgentStatus) {
    let a = agent(f, name).await;
    let t = AgentTransition {
        id: a.agent.id,
        expected_status: a.status,
        expected_generation: a.generation,
        status,
        status_reason: a.status_reason.clone(),
        failure_count: a.failure_count,
        failure_window_start: a.failure_window_start,
        next_attempt_at: a.next_attempt_at,
        restart_request: a.restart_request.clone(),
        last_restart_count: a.last_restart_count,
        stable_restart_count: a.stable_restart_count,
        stable_since: a.stable_since,
        read_restart: None,
        read_deployment: None,
        now: TimestampMs::from_millis(NOW),
    };
    f.w.store.transition(t).await.unwrap();
}

// The reconciler treats a restart requested while an agent is `creating` as satisfied by that
// very sandbox, which may have taken its credential handles before the reconfigure revoked
// them. So no restart is filed for it: the reconfigure answers "deferred", keeps the op open
// and the marker set, and the upkeep files the recreate once the agent has settled.
#[tokio::test]
async fn prv_restart_deferred_while_agent_creating() {
    let f = fx().await;
    bedrock(&f).await;
    users(&f, "bedrock", &["a1"]).await;
    move_agent(&f, "a1", AgentStatus::Creating).await;
    let s = rotate(
        &f.w,
        &rot(
            "bedrock",
            Some(bedrock_with("arn:aws:iam::123456789012:role/fort-recovery")),
            &rid(),
            &[],
        ),
    )
    .await
    .unwrap_err();
    assert_eq!(
        (s.code(), reason(&s).as_str()),
        (Code::Unavailable, "provider_restarts_deferred")
    );
    assert!(
        agent(&f, "a1").await.restart_request.is_none(),
        "nothing filed"
    );
    assert_eq!(
        f.w.store.open_ops().await.unwrap().len(),
        1,
        "the op stays open"
    );
    // Still creating: a pass changes nothing.
    upkeep(&f).cleanup_pass().await;
    assert!(agent(&f, "a1").await.restart_request.is_none());
    assert_eq!(f.w.store.open_ops().await.unwrap().len(), 1);
    // Settled: the next pass files the recreate and ends the op.
    move_agent(&f, "a1", AgentStatus::Running).await;
    upkeep(&f).cleanup_pass().await;
    let asked = agent(&f, "a1").await.restart_request.unwrap();
    assert_eq!(asked.mode, RestartMode::Recreate);
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}

// `CreateProvider` succeeds but ending its op fails: the compensation that follows must end
// that op before the row goes, since nothing finds an op without its row.
#[tokio::test]
async fn prv_compensation_ends_the_create_op() {
    let f = fx().await;
    f.w.runtime.set_latency(Duration::from_millis(300));
    let deps = f.w.deps.clone();
    let msgs = anthropic("anthropic", &rid());
    let call = tokio::spawn(async move {
        let body = msgs
            .iter()
            .flat_map(crate::authz::layer_tests::frame)
            .collect();
        let resp = router(&deps)
            .oneshot(crate::authz::layer_tests::raw(
                REGISTER,
                body,
                Some("Bearer 1"),
            ))
            .await
            .unwrap();
        messages::<fort_proto::v1::RegisterProviderResponse>(resp).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The next write is the create op's end.
    f.w.store.fail_next_write(StoreError::Busy);
    call.await.unwrap().unwrap_err();
    f.w.runtime.set_latency(Duration::ZERO);
    assert!(gone_from_store(&f, "anthropic").await);
    assert!(
        !at_gateway(&f, "anthropic").await,
        "compensated: it was ours"
    );
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}
