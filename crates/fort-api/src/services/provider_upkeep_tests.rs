//! The provider upkeep's start-up recovery (RTM-006): a reconfigure interrupted after or before
//! the gateway call.

use std::collections::BTreeMap;

use fort_core::policy_ir::EnvName;
use fort_core::provider::{
    ProviderName, ProviderParams, ProviderRotation, RefreshConfig, RefreshStrategy,
};
use fort_core::runtime::{Runtime as _, RuntimeError};
use fort_proto::v1::RotationKind;
use fort_store::repos::{AgentRepo, ApiRequestRepo, ProviderRepo, RuntimeOpRepo};
use fort_store::types::{BeginRotation, OpKind, OpOutcome, OpState, ProviderRow, TimestampMs};
use fort_testkit::runtime::RuntimeMethod;

use super::super::super::provider_ops::{
    fresh_op, new_op, owns, referencing, restart_all, restart_key,
};
use super::rotate::{agent, bedrock, bedrock_with, rot, rotate, shown, upkeep, users};
use super::*;

const NEW_ROLE: &str = "arn:aws:iam::123456789012:role/fort-crash";

pub(super) async fn row(f: &Fx) -> (ProviderRow, fort_store::types::Project) {
    let p = ProjectRepo::resolve(&*f.w.store, &OrgId::default(), "sre")
        .await
        .unwrap()
        .unwrap();
    let n = ProviderName::new("bedrock").unwrap();
    (f.w.store.get_by_name(&p.id, &n).await.unwrap().unwrap(), p)
}

/// `begin_rotation` with the new role, as a rotate does before its gateway call.
pub(super) async fn begin(f: &Fx) -> OpId {
    let (r, p) = row(f).await;
    let mut params = r.record.params.clone();
    if let ProviderParams::Bedrock { role_arn, .. } = &mut params {
        *role_arn = Some(NEW_ROLE.to_owned());
    }
    let op = fresh_op().unwrap();
    let now = TimestampMs::from_millis(1_700_000_000_000);
    let begin = BeginRotation {
        id: r.record.id,
        params,
        op: new_op(&r.record, &p.workspace, op, OpKind::RotateProvider, now),
    };
    f.w.store.begin_rotation(begin).await.unwrap();
    op
}

// contract: RTM-006
#[tokio::test]
async fn prv_reconfigure_crash_recovery() {
    let f = fx().await;
    bedrock(&f).await;
    users(&f, "bedrock", &["a1", "a2"]).await;
    let op = begin(&f).await;
    let (r, p) = row(&f).await;
    // The gateway applied the reconfigure, then fortd crashed after a1's restart request.
    let refresh = RefreshConfig {
        credential_key: EnvName::new("AWS_ACCESS_KEY_ID").unwrap(),
        strategy: RefreshStrategy::AwsStsAssumeRole,
        material: BTreeMap::new(),
        secret_material: BTreeMap::new(),
    };
    let rotation = ProviderRotation::RefreshReconfigure {
        name: r.record.name.clone(),
        refresh,
        request_id: op,
    };
    f.w.runtime
        .rotate_provider(&p.workspace, rotation, op)
        .await
        .unwrap();
    let s = services(&f.w);
    let all = referencing(&s, p.id, "bedrock").await.unwrap();
    restart_all(&s, op, &all[..1]).await.unwrap();
    let up = upkeep(&f);
    up.recover_at_start().await.unwrap();
    for a in ["a1", "a2"] {
        let rec = agent(&f, a).await;
        let key = restart_key(op, rec.agent.id);
        assert_eq!(
            rec.restart_request.unwrap().request_id,
            key.request_id,
            "{a}"
        );
        let since = TimestampMs::from_millis(0);
        assert!(
            ApiRequestRepo::get(&*f.w.store, &key.request_id, since)
                .await
                .unwrap()
                .is_some()
        );
    }
    let closed = RuntimeOpRepo::get(&*f.w.store, op).await.unwrap().unwrap();
    assert_eq!(closed.state, OpState::Failed);
    let shown = shown(&f, "bedrock").await;
    assert_eq!(
        (shown.status.as_str(), shown.recovery.as_str()),
        ("degraded", "retry")
    );
    // A second start finds nothing open and writes no second request.
    let before: Vec<_> = f.w.store.desired_all().await.unwrap();
    up.recover_at_start().await.unwrap();
    assert_eq!(f.w.store.desired_all().await.unwrap(), before);
}

// contract: RTM-006
#[tokio::test]
async fn prv_crash_before_gateway_then_poll() {
    let f = fx().await;
    bedrock(&f).await;
    let op = begin(&f).await;
    let up = upkeep(&f);
    up.recover_at_start().await.unwrap();
    let closed = RuntimeOpRepo::get(&*f.w.store, op).await.unwrap().unwrap();
    assert_eq!(closed.state, OpState::Failed);
    up.status_pass().await;
    let p = shown(&f, "bedrock").await;
    assert_eq!(
        (p.status.as_str(), p.recovery.as_str()),
        ("degraded", "retry")
    );
    let got = rotate(&f.w, &rot("bedrock", None, &rid(), &[]))
        .await
        .unwrap();
    assert_eq!(got.kind, i32::from(RotationKind::RefreshReconfigure));
    let p = shown(&f, "bedrock").await;
    assert_eq!(p.status, "ready");
    let fields = &p.params.unwrap().fields;
    let role = match &fields["role_arn"].kind {
        Some(prost_types::value::Kind::StringValue(s)) => s.clone(),
        _ => String::new(),
    };
    assert_eq!(role, NEW_ROLE, "the stored parameters were sent");
}

// A registration left `registering` by a crash is compensated at start.
#[tokio::test]
async fn prv_registering_recovered() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, _) = row(&f).await;
    let registering = fort_core::provider::ProviderStatus::Registering {};
    f.w.store
        .set_status(&r.record.id, registering, None)
        .await
        .unwrap();
    upkeep(&f).recover_at_start().await.unwrap();
    let p = ProjectRepo::resolve(&*f.w.store, &OrgId::default(), "sre")
        .await
        .unwrap()
        .unwrap();
    let n = ProviderName::new("bedrock").unwrap();
    assert!(f.w.store.get_by_name(&p.id, &n).await.unwrap().is_none());
    assert!(!f.catalog.ids().contains(&r.record.profile_id));
}

// A pass lists rows before it holds a lock: a registration that finishes in between must not
// be compensated from the stale `registering` snapshot.
#[tokio::test]
async fn prv_upkeep_rereads_under_lock() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, _) = row(&f).await;
    let mut stale = r.record.clone();
    stale.status = fort_core::provider::ProviderStatus::Registering {};
    upkeep(&f).tend(&stale).await.unwrap();
    let (after, _) = row(&f).await;
    assert_eq!(
        after.record.status, r.record.status,
        "the ready row is kept"
    );
    assert!(f.catalog.ids().contains(&r.record.profile_id));
}

// A reconfigure whose open op was not resolved at start (a store error, restarts that could
// not be filed) is resolved by a later cleanup pass.
#[tokio::test]
async fn prv_upkeep_retries_open_rotation() {
    let f = fx().await;
    bedrock(&f).await;
    let op = begin(&f).await;
    upkeep(&f).cleanup_pass().await;
    let closed = RuntimeOpRepo::get(&*f.w.store, op).await.unwrap().unwrap();
    assert_eq!(closed.state, OpState::Failed);
    let p = shown(&f, "bedrock").await;
    assert_eq!(
        (p.status.as_str(), p.recovery.as_str()),
        ("degraded", "retry")
    );
}

// The API's `DeleteProvider` op carries no project, so fort-reconciler's project settlement
// (every open `DeleteProvider` of a project) never closes it under a live delete; the upkeep
// still finds it by name and digest.
#[tokio::test]
async fn prv_delete_op_outside_project_settlement() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, p) = row(&f).await;
    let op = fresh_op().unwrap();
    let now = TimestampMs::from_millis(1_700_000_000_000);
    let new = new_op(&r.record, &p.workspace, op, OpKind::DeleteProvider, now);
    RuntimeOpRepo::issue(&*f.w.store, new).await.unwrap();
    let stored = RuntimeOpRepo::get(&*f.w.store, op).await.unwrap().unwrap();
    assert_eq!(stored.project_id, None);
    assert!(owns(&r.record, &p.workspace, &stored));
    let other = fort_core::runtime::WorkspaceRef::new("other-workspace").unwrap();
    assert!(!owns(&r.record, &other, &stored), "another workspace's op");
}

// fort-reconciler's `DeleteProvider` (a project removal; it holds no provider lock) is not the
// upkeep's to close.
#[tokio::test]
async fn prv_upkeep_leaves_reconciler_deletes() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, p) = row(&f).await;
    let op = fresh_op().unwrap();
    let now = TimestampMs::from_millis(1_700_000_000_000);
    let mut theirs = new_op(&r.record, &p.workspace, op, OpKind::DeleteProvider, now);
    theirs.project_id = Some(p.id);
    RuntimeOpRepo::issue(&*f.w.store, theirs).await.unwrap();
    let stored = RuntimeOpRepo::get(&*f.w.store, op).await.unwrap().unwrap();
    assert!(!owns(&r.record, &p.workspace, &stored));
    upkeep(&f).cleanup_pass().await;
    let after = RuntimeOpRepo::get(&*f.w.store, op).await.unwrap().unwrap();
    assert_eq!(after.state, OpState::Issued, "still the reconciler's");
}

// A delete cut off mid-cleanup of an `orphaned` row leaves its op open; the next pass ends it
// before it deletes the row, since no later pass can find an op of a deleted row.
#[tokio::test]
async fn prv_orphaned_cleanup_resolves_open_op() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, p) = row(&f).await;
    f.w.store
        .set_status(
            &r.record.id,
            fort_core::provider::ProviderStatus::Orphaned {},
            None,
        )
        .await
        .unwrap();
    let op = fresh_op().unwrap();
    let now = TimestampMs::from_millis(1_700_000_000_000);
    let cut = new_op(&r.record, &p.workspace, op, OpKind::DeleteProvider, now);
    RuntimeOpRepo::issue(&*f.w.store, cut).await.unwrap();
    upkeep(&f).cleanup_pass().await;
    let after = RuntimeOpRepo::get(&*f.w.store, op).await.unwrap().unwrap();
    assert_ne!(after.state, OpState::Issued, "the cut-off op is ended");
    let n = ProviderName::new("bedrock").unwrap();
    assert!(f.w.store.get_by_name(&p.id, &n).await.unwrap().is_none());
}

fn status_of(p: &fort_proto::v1::Provider) -> (&str, &str) {
    (p.status.as_str(), p.recovery.as_str())
}

// The gateway applied a reconfigure, then filing the restarts failed: the sticky marker is
// set at once (a retry with unchanged parameters must not become a refresh-only rotation),
// the op stays open, a new rotation waits for the upkeep, and the upkeep finishes the work.
#[tokio::test]
async fn prv_restart_failure_keeps_reconfigure_uncertain() {
    let f = fx().await;
    bedrock(&f).await;
    users(&f, "bedrock", &["a1"]).await;
    f.w.runtime
        .set_latency(std::time::Duration::from_millis(300));
    let deps = f.w.deps.clone();
    let a = rot("bedrock", Some(bedrock_with(NEW_ROLE)), &rid(), &[]);
    let held = tokio::spawn(async move {
        let body = a
            .iter()
            .flat_map(crate::authz::layer_tests::frame)
            .collect();
        let resp = crate::router(&deps)
            .oneshot(crate::authz::layer_tests::raw(
                super::ROTATE,
                body,
                Some("Bearer 1"),
            ))
            .await
            .unwrap();
        resp.status()
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    // The reservation and `begin_rotation` are written; the next write is a restart request.
    f.w.store.fail_next_write(fort_store::StoreError::Busy);
    held.await.unwrap();
    f.w.runtime.set_latency(std::time::Duration::ZERO);
    assert_eq!(
        status_of(&shown(&f, "bedrock").await),
        ("degraded", "retry")
    );
    assert_eq!(
        f.w.store.open_ops().await.unwrap().len(),
        1,
        "the op is left open"
    );
    let waits = rotate(&f.w, &rot("bedrock", None, &rid(), &[]))
        .await
        .unwrap_err();
    assert_eq!(waits.code(), tonic::Code::Unavailable);
    upkeep(&f).cleanup_pass().await;
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
    let got = rotate(&f.w, &rot("bedrock", None, &rid(), &[]))
        .await
        .unwrap();
    assert_eq!(got.kind, i32::from(RotationKind::RefreshReconfigure));
}

/// A `registering` row whose gateway side recovery cannot prove is its own.
pub(super) async fn registering_with_op(
    f: &Fx,
    journaled: bool,
) -> (ProviderRow, fort_store::types::Project) {
    let (r, p) = row(f).await;
    f.w.store
        .set_status(
            &r.record.id,
            fort_core::provider::ProviderStatus::Registering {},
            None,
        )
        .await
        .unwrap();
    let op = fresh_op().unwrap();
    let now = TimestampMs::from_millis(1_700_000_000_000);
    f.w.store.set_op(&r.record.id, op, now).await.unwrap();
    if journaled {
        let new = new_op(&r.record, &p.workspace, op, OpKind::RegisterProvider, now);
        RuntimeOpRepo::issue(&*f.w.store, new).await.unwrap();
    }
    (r, p)
}

// Crash before the create was ever journaled: nothing was created.
#[tokio::test]
async fn prv_registering_never_created_keeps_gateway_provider() {
    let f = fx().await;
    bedrock(&f).await;
    let (_, p) = registering_with_op(&f, false).await;
    upkeep(&f).recover_at_start().await.unwrap();
    let n = ProviderName::new("bedrock").unwrap();
    assert!(f.w.store.get_by_name(&p.id, &n).await.unwrap().is_none());
    assert!(f.w.runtime.provider_status(&p.workspace, &n).await.is_ok());
}

// An older op that cannot be ended keeps the row, the only way a later pass finds it.
#[tokio::test]
async fn prv_deleting_row_kept_until_old_op_closed() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, p) = row(&f).await;
    f.w.store
        .set_status(
            &r.record.id,
            fort_core::provider::ProviderStatus::Deleting {},
            None,
        )
        .await
        .unwrap();
    let op = fresh_op().unwrap();
    let now = TimestampMs::from_millis(1_700_000_000_000);
    let old = new_op(&r.record, &p.workspace, op, OpKind::DeleteProvider, now);
    RuntimeOpRepo::issue(&*f.w.store, old).await.unwrap();
    f.w.store.fail_next_write(fort_store::StoreError::Busy);
    let up = upkeep(&f);
    up.cleanup_pass().await;
    let n = ProviderName::new("bedrock").unwrap();
    assert!(
        f.w.store.get_by_name(&p.id, &n).await.unwrap().is_some(),
        "row kept"
    );
    let still = RuntimeOpRepo::get(&*f.w.store, op).await.unwrap().unwrap();
    assert_eq!(still.state, OpState::Issued);
    up.cleanup_pass().await;
    assert!(f.w.store.get_by_name(&p.id, &n).await.unwrap().is_none());
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}

// Create journaled but never answered: the gateway is asked whose the provider is. This
// registration's own label (its row id) means it made the provider, so it is deleted.
#[tokio::test]
async fn prv_registering_unproven_ours_is_deleted() {
    let f = fx().await;
    bedrock(&f).await;
    let (r, p) = registering_with_op(&f, true).await;
    upkeep(&f).recover_at_start().await.unwrap();
    let n = ProviderName::new("bedrock").unwrap();
    assert!(f.w.store.get_by_name(&p.id, &n).await.unwrap().is_none());
    assert!(!f.catalog.ids().contains(&r.record.profile_id));
    assert!(f.w.runtime.provider_status(&p.workspace, &n).await.is_err());
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}

/// A `registering` row whose gateway provider carries `labels`: recovery drops the row and
/// leaves the provider.
async fn foreign_is_kept(labels: BTreeMap<String, String>) {
    let f = fx().await;
    bedrock(&f).await;
    let (_, p) = registering_with_op(&f, true).await;
    let n = ProviderName::new("bedrock").unwrap();
    f.w.runtime.set_provider_labels(&p.workspace, &n, labels);
    upkeep(&f).recover_at_start().await.unwrap();
    assert!(f.w.store.get_by_name(&p.id, &n).await.unwrap().is_none());
    assert!(
        f.w.runtime.provider_status(&p.workspace, &n).await.is_ok(),
        "kept"
    );
}

// The provider of that name carries another registration's id: not this one's, so only
// Fort's row goes.
#[tokio::test]
async fn prv_registering_unproven_foreign_label_is_kept() {
    let id = "fort.io/provider-id".to_owned();
    foreign_is_kept(BTreeMap::from([(id, "someone-else".to_owned())])).await;
}

// No Fort label at all (an operator's own provider): the same.
#[tokio::test]
async fn prv_registering_unproven_unlabelled_is_kept() {
    foreign_is_kept(BTreeMap::new()).await;
}

// No provider of that name at the gateway: nothing was made, the row goes.
#[tokio::test]
async fn prv_registering_unproven_absent_forgets_row() {
    let f = fx().await;
    bedrock(&f).await;
    let (_, p) = registering_with_op(&f, true).await;
    let n = ProviderName::new("bedrock").unwrap();
    f.w.runtime
        .delete_provider(&p.workspace, &n, fresh_op().unwrap())
        .await
        .unwrap();
    upkeep(&f).recover_at_start().await.unwrap();
    assert!(f.w.store.get_by_name(&p.id, &n).await.unwrap().is_none());
    assert!(f.w.store.open_ops().await.unwrap().is_empty());
}

// The gateway cannot be asked: the row and its open op stay, and the next pass decides.
#[tokio::test]
async fn prv_registering_label_read_failure_keeps_row() {
    let f = fx().await;
    bedrock(&f).await;
    let (_, p) = registering_with_op(&f, true).await;
    let down = RuntimeError::Unavailable {
        retry_after: std::time::Duration::ZERO,
    };
    f.w.runtime
        .fail_next(RuntimeMethod::ProviderLabels, down, 1);
    let up = upkeep(&f);
    up.recover_at_start().await.unwrap();
    let n = ProviderName::new("bedrock").unwrap();
    assert!(
        f.w.store.get_by_name(&p.id, &n).await.unwrap().is_some(),
        "row kept"
    );
    assert_eq!(
        f.w.store.open_ops().await.unwrap().len(),
        1,
        "the create op stays open"
    );
    assert!(f.w.runtime.provider_status(&p.workspace, &n).await.is_ok());
    up.recover_at_start().await.unwrap();
    assert!(f.w.store.get_by_name(&p.id, &n).await.unwrap().is_none());
    assert!(
        f.w.runtime.provider_status(&p.workspace, &n).await.is_err(),
        "ours: deleted"
    );
}

// An op given up is no evidence of a create: an abandoned create op is read by label too, and
// a foreign provider of that name stays.
#[tokio::test]
async fn prv_abandoned_create_op_is_not_a_create() {
    let f = fx().await;
    bedrock(&f).await;
    let (_, p) = registering_with_op(&f, true).await;
    let (now_row, _) = row(&f).await;
    RuntimeOpRepo::finish(
        &*f.w.store,
        now_row.op,
        OpOutcome::Abandoned,
        TimestampMs::from_millis(1_700_000_000_001),
    )
    .await
    .unwrap();
    let n = ProviderName::new("bedrock").unwrap();
    f.w.runtime
        .set_provider_labels(&p.workspace, &n, BTreeMap::new());
    upkeep(&f).recover_at_start().await.unwrap();
    assert!(f.w.store.get_by_name(&p.id, &n).await.unwrap().is_none());
    assert!(
        f.w.runtime.provider_status(&p.workspace, &n).await.is_ok(),
        "never deleted"
    );
}
