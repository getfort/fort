//! RBAC-005 for the apply step-up: begin needs every per-diff permission, and Get and Cancel
//! belong to the challenger.

use fort_core::identity::{Permission, Scope};
use fort_proto::v1::ApplyStepUpPurpose::Apply;
use tonic::Code;

use super::{Who, based, widened};
use crate::services::project_tests::project_id;

// contract: RBAC-005
#[tokio::test]
async fn rbac_005_pre_approver_needs_every_per_diff_permission() {
    let s = based().await;
    let sre = project_id(&s.w.store, "sre").await;
    // Caller 3 holds nothing yet; with `policy:apply` alone the diff's other requirement is
    // missing; with it too, the begin passes. A caller cannot pre-approve what they could not
    // apply.
    let st = s.begin(Who::User(3), &widened(), Apply).await.unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    s.w.authz
        .grant(3, Permission::PolicyApply, Scope::Project(sre));
    let st = s.begin(Who::User(3), &widened(), Apply).await.unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
    let missing: Vec<String> = crate::error::tests::detail_of(&st)
        .missing_permissions
        .into_iter()
        .map(|m| m.permission)
        .collect();
    assert!(missing.contains(&"agents:create".to_owned()), "{missing:?}");
    assert_eq!(s.idp.begins(), 0);
    s.w.authz
        .grant(3, Permission::AgentsCreate, Scope::Project(sre));
    s.begin(Who::User(3), &widened(), Apply).await.unwrap();
    assert_eq!(s.idp.begins(), 1);
}

// contract: RBAC-005
#[tokio::test]
async fn rbac_005_apply_step_up_get_cancel_challenger_only() {
    let s = based().await;
    let r = s.begin(Who::User(1), &widened(), Apply).await.unwrap();
    let id = r.challenge_id.as_str();
    // Another holder of `policy:apply`, break-glass, and a caller holding it nowhere are refused.
    let sre = project_id(&s.w.store, "sre").await;
    s.w.authz
        .grant(2, Permission::PolicyApply, Scope::Project(sre));
    for who in [Who::User(2), Who::BreakGlass, Who::User(4)] {
        let st = s.get(who, id, None).await.unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied, "get {who:?}");
        let st = s.cancel(who, id).await.unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied, "cancel {who:?}");
    }
    // The challenger, who holds `policy:apply` somewhere, reads and cancels; an unknown id is
    // not found.
    assert!(s.get(Who::User(1), id, None).await.is_ok());
    let st = s
        .get(Who::User(1), "01JB8Z5Q3W4X6Y7Z8A9BCDEFZZ", None)
        .await
        .unwrap_err();
    assert!(
        matches!(st.code(), Code::NotFound | Code::InvalidArgument),
        "{st:?}"
    );
    assert!(s.cancel(Who::User(1), id).await.is_ok());
}
