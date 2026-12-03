//! A pre-approval is checked against its approver at use time (RBAC-005, API-013): disabled, or
//! no longer holding a permission the apply needs, kills it; the groups used are the cached ones
//! while fresh.

use std::time::Duration;

use fort_core::identity::IssuerUrl;
use fort_core::identity::{IssuerName, Permission, PrincipalKind};
use fort_core::ids::GroupKey;
use fort_core::{ActorRef, OrgId, PrincipalId, TimestampMs};
use fort_proto::v1::ApplyStepUpPurpose::Preapprove;
use fort_proto::v1::ErrorCode;
use fort_store::repos::IdentityRepo;
use fort_store::types::Principal;
use tonic::Code;

use super::enforce::{apply_naming, proved, refused};
use super::{Who, based, widened};
use crate::services::apply_proof::approver_caller;
use crate::services::apply_tests::{grant_all, key};
use crate::services::test_world::system_draft;

fn revoked(st: &tonic::Status) -> bool {
    refused(st)
        == (
            Code::PermissionDenied,
            ErrorCode::StepUpInvalid,
            "approver_revoked".to_owned(),
        )
}

// contract: API-013, RBAC-005
#[tokio::test]
async fn api_013_preapproval_dies_with_its_approver() {
    let s = based().await;
    grant_all(&s.w, 5);
    proved(&s, Who::User(1), &widened(), Preapprove).await;
    // The approver is disabled after confirming.
    let me = crate::services::apply_stepup_tests::enforce::principal_of(1);
    let now = fort_core::Clock::now(&fort_core::SystemClock);
    s.store
        .set_disabled(&me, true, now, system_draft(now))
        .await
        .unwrap();
    let st = apply_naming(&s, Who::User(5), &widened(), "", &key())
        .await
        .unwrap_err();
    assert!(revoked(&st), "{st:?}");
}

// contract: API-013, RBAC-005
#[tokio::test]
async fn api_013_preapproval_dies_when_the_approver_loses_a_permission() {
    // rbac_005_approver_permission_rechecked_at_use: each permission the apply needs is read
    // again from the authoriser just before the stage.
    for lost in [
        None,
        Some(Permission::PolicyApply),
        Some(Permission::AgentsCreate),
    ] {
        let s = based().await;
        grant_all(&s.w, 5);
        proved(&s, Who::User(1), &widened(), Preapprove).await;
        s.w.authz
            .grants
            .lock()
            .unwrap()
            .retain(|(n, p, _)| *n != 1 || lost.is_some_and(|l| *p != l));
        let st = apply_naming(&s, Who::User(5), &widened(), "", &key())
            .await
            .unwrap_err();
        assert!(revoked(&st), "{lost:?}: {st:?}");
    }
}

// contract: API-013, RBAC-005
#[tokio::test]
async fn api_013_a_preapproval_whose_approver_still_holds_everything_is_used() {
    let s = based().await;
    grant_all(&s.w, 5);
    proved(&s, Who::User(1), &widened(), Preapprove).await;
    apply_naming(&s, Who::User(5), &widened(), "", &key())
        .await
        .unwrap();
}

fn row_of(groups: Vec<GroupKey>, seen: Option<TimestampMs>) -> Principal {
    Principal {
        id: PrincipalId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        org_id: OrgId::default(),
        kind: PrincipalKind::User,
        oidc_iss: None,
        oidc_sub: None,
        name: None,
        display: "x".to_owned(),
        placeholder: false,
        disabled_at: None,
        disabled_by: None,
        groups,
        groups_observed_at: seen,
        last_seen_at: None,
        created_at: TimestampMs::from_millis(0),
        created_by: ActorRef::system(),
    }
}

// contract: API-013, RBAC-005
#[test]
fn api_013_approver_groups_are_used_only_while_fresh() {
    let issuer = IssuerName::new("corp").unwrap();
    let group = GroupKey::new(
        IssuerUrl::new("https://idp.example.com").unwrap(),
        "sre-oncall",
    )
    .unwrap();
    let max = Duration::from_hours(168);
    let now = TimestampMs::from_millis(10_000_000_000);
    let groups = |seen: Option<TimestampMs>| {
        approver_caller(&row_of(vec![group.clone()], seen), &issuer, now, max).groups
    };
    // Fresh: kept. At the limit: kept. Older, never seen, or seen in the future: none.
    assert_eq!(groups(Some(now.saturating_add(Duration::ZERO))).len(), 1);
    assert_eq!(
        groups(TimestampMs::from_millis(now.as_millis() - 604_800_000).into()).len(),
        1
    );
    assert!(
        groups(Some(TimestampMs::from_millis(
            now.as_millis() - 604_800_001
        )))
        .is_empty()
    );
    assert!(groups(None).is_empty());
    assert!(groups(Some(now.saturating_add(Duration::from_secs(1)))).is_empty());
}

fn row_with(f: impl FnOnce(&mut Principal)) -> Principal {
    let mut p = row_of(Vec::new(), None);
    f(&mut p);
    p
}

// contract: API-013, RBAC-005
#[tokio::test]
async fn api_013_unreadable_approver_fails_closed() {
    use crate::error::ApiError;
    use crate::services::apply_proof::{Invalid, StepUpRefusal, approver_row, usable_approver};
    let revoked = |r: Result<Principal, ApiError>| {
        matches!(
            r,
            Err(ApiError::StepUp(StepUpRefusal::Invalid(
                Invalid::ApproverRevoked
            )))
        )
    };
    // Missing, disabled, a placeholder and a non-human approver are never allowed.
    assert!(revoked(usable_approver(None)));
    let disabled = row_with(|p| p.disabled_at = Some(TimestampMs::from_millis(1)));
    assert!(revoked(usable_approver(Some(disabled))));
    assert!(revoked(usable_approver(Some(row_with(|p| p
        .placeholder =
        true)))));
    for kind in [PrincipalKind::ServiceAccount, PrincipalKind::LocalUser] {
        let row = row_with(|p| p.kind = kind);
        assert!(revoked(usable_approver(Some(row))), "{kind:?}");
    }
    assert!(usable_approver(Some(row_with(|_| ()))).is_ok());
    // A store error while reading the row is an error (INTERNAL), never a pass.
    let s = based().await;
    s.store.fail_next(fort_store::StoreError::Io);
    let id = crate::services::apply_stepup_tests::enforce::principal_of(1);
    let err = approver_row(&*s.store, &id).await.unwrap_err();
    assert!(matches!(err, ApiError::Internal), "{err:?}");
    // A row that is not there is refused.
    let missing = approver_row(
        &*s.store,
        &PrincipalId::from_ulid(ulid::Ulid::from_parts(9, 9)),
    )
    .await;
    assert!(revoked(missing));
}

// contract: API-013, RBAC-005
#[tokio::test]
async fn api_013_approver_with_no_cached_groups_and_no_direct_binding_is_refused() {
    // The fake authoriser reads no groups, so an approver with no direct binding holds nothing:
    // the pre-approval is refused (`approver_revoked`) and stays unspent.
    let s = based().await;
    grant_all(&s.w, 5);
    let pre = proved(&s, Who::User(1), &widened(), Preapprove).await;
    s.w.authz.grants.lock().unwrap().retain(|(n, _, _)| *n != 1);
    let before = s.active().await;
    let st = apply_naming(&s, Who::User(5), &widened(), "", &key())
        .await
        .unwrap_err();
    assert!(revoked(&st), "{st:?}");
    assert_eq!(s.active().await, before, "nothing was applied");
    assert!(
        s.row(&pre).await.consumed_at.is_none(),
        "the proof is unspent"
    );
    // A stale group cache counts as no groups (the function the check uses).
    let issuer = IssuerName::new("corp").unwrap();
    let group = GroupKey::new(
        IssuerUrl::new("https://idp.example.com").unwrap(),
        "sre-oncall",
    )
    .unwrap();
    let now = TimestampMs::from_millis(10_000_000_000);
    let stale = Some(TimestampMs::from_millis(0));
    let caller = approver_caller(
        &row_of(vec![group], stale),
        &issuer,
        now,
        Duration::from_hours(168),
    );
    assert!(caller.groups.is_empty());
}
