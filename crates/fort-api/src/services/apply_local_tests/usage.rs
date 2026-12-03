//! A local approver's pre-approval, used by `ApplyBundle` (O1, M08h5, API-013): a service account
//! or break-glass applies a widening that a local person confirmed; the approver is checked again
//! at use; the proof is spent once.

use fort_authn::local::LocalApplyConfirmation as _;
use fort_core::approval::ChallengeState;
use fort_core::identity::Permission;
use fort_core::ledger::payload::{AuthorisedKind, StepUpRecordMethod};
use fort_proto::v1::ErrorCode;
use tonic::Code;

use super::super::apply_stepup_tests::enforce::{apply_naming, authorised, refused};
use super::super::apply_stepup_tests::{Who, widened};
use super::super::apply_tests::{bundle, grant_all, key};
use super::{GOOD, Sw, local_world, local_world_blank, pw, source};

fn revoked() -> (Code, ErrorCode, String) {
    (
        Code::PermissionDenied,
        ErrorCode::StepUpInvalid,
        "approver_revoked".to_owned(),
    )
}

fn needs_one() -> (Code, ErrorCode, String) {
    (
        Code::FailedPrecondition,
        ErrorCode::StepUpRequired,
        "preapproval_required".to_owned(),
    )
}

/// The local approver `n` loses `permission`.
fn revoke(s: &Sw, n: u8, permission: Permission) {
    s.w.authz
        .grants
        .lock()
        .unwrap()
        .retain(|g| !(g.0 == n && g.1 == permission));
}

// contract: API-013, AUTH-019
#[tokio::test]
async fn api_013_local_approver_preapproval_lets_a_service_account_apply() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    // Without a pre-approval the service account is told how to get one.
    let st = apply_naming(&s, Who::User(5), &widened(), "", &key())
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::StepUpRequired,
            "preapproval_required".to_owned()
        )
    );
    assert!(
        st.message().contains("--approver"),
        "the message names the local route: {}",
        st.message()
    );
    let id = s.confirmed_for(Who::User(5), &a).await;
    let done = apply_naming(&s, Who::User(5), &widened(), "", &key())
        .await
        .unwrap();
    assert_eq!(s.active().await, done.bundle_hash);
    // Spent by this apply, and `bundle_applied` says how it was authorised: by a local person,
    // with their password (no issuer, no `auth_time`).
    let row = s.row(&id.to_string()).await;
    assert_eq!(
        row.consumed_by_apply.map(|x| x.to_string()),
        Some(done.apply_id)
    );
    let by = authorised(&s).await.expect("authorised_by");
    assert_eq!(by.kind, AuthorisedKind::Preapproval);
    assert_eq!(by.method, StepUpRecordMethod::LocalPassword);
    assert_eq!(by.principal, a.id);
    assert!(by.idp_iss.is_none() && by.auth_time.is_none());
    assert_eq!(
        by.step_up_ref,
        format!("local_password:{id}:{}", a.epoch.get())
    );
}

// contract: API-013, AUTH-019
#[tokio::test]
async fn auth_019_local_proof_single_use() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.confirmed_for(Who::User(5), &a).await;
    apply_naming(&s, Who::User(5), &widened(), "", &key())
        .await
        .unwrap();
    assert!(s.row(&id.to_string()).await.consumed_at.is_some());
    // The spent pre-approval fits no other widening and is not found again: a second apply of a
    // different widening needs a new one.
    let other = bundle(&["a", "b", "c"]);
    let st = apply_naming(&s, Who::User(5), &other, "", &key())
        .await
        .unwrap_err();
    assert_eq!(
        refused(&st),
        (
            Code::FailedPrecondition,
            ErrorCode::StepUpRequired,
            "preapproval_required".to_owned()
        )
    );
    // Naming the spent proof is refused too, never a second spend.
    let st = apply_naming(&s, Who::User(5), &other, &id.to_string(), &key())
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
}

// contract: API-013, AUTH-019
#[tokio::test]
async fn api_013_break_glass_applies_with_a_local_approvers_preapproval() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    let st = apply_naming(&s, Who::BreakGlass, &widened(), "", &key())
        .await
        .unwrap_err();
    assert_eq!(Sw::reason(&st), "preapproval_required");
    let id = s.confirmed_for(Who::BreakGlass, &a).await;
    let done = apply_naming(&s, Who::BreakGlass, &widened(), "", &key())
        .await
        .unwrap();
    assert_eq!(
        s.row(&id.to_string())
            .await
            .consumed_by_apply
            .map(|x| x.to_string()),
        Some(done.apply_id)
    );
    let by = authorised(&s).await.unwrap();
    assert_eq!(
        (by.kind, by.method),
        (
            AuthorisedKind::Preapproval,
            StepUpRecordMethod::LocalPassword
        )
    );
    assert_eq!(by.principal, a.id);
}

// contract: API-013, AUTH-019
#[tokio::test]
async fn api_013_local_approver_disabled_before_use_refuses() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.confirmed_for(Who::User(5), &a).await;
    let before = s.active().await;
    s.disable(&a).await;
    // Found by its values, a pre-approval of a disabled person is not a candidate: the caller is
    // told to get one. Named, it is refused as revoked.
    let st = apply_naming(&s, Who::User(5), &widened(), "", &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), needs_one());
    let st = apply_naming(&s, Who::User(5), &widened(), &id.to_string(), &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), revoked());
    assert_eq!(s.active().await, before, "nothing was applied");
    assert!(s.row(&id.to_string()).await.consumed_at.is_none());
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_local_proof_void_after_reset_or_disable() {
    // Between the confirmation and the use, a password reset moves the account's epoch: the
    // pre-approval is void, and so is one named explicitly.
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.confirmed_for(Who::User(5), &a).await;
    s.reset(&a).await;
    let before = s.active().await;
    for (named, want) in [("", needs_one()), (id.to_string().as_str(), revoked())] {
        let st = apply_naming(&s, Who::User(5), &widened(), named, &key())
            .await
            .unwrap_err();
        assert_eq!(refused(&st), want, "named {named:?}");
    }
    assert_eq!(s.active().await, before);
    assert!(s.row(&id.to_string()).await.consumed_at.is_none());
    // Before the confirmation: a reset after begin ends the session and moves the epoch, so the
    // confirmation is refused and the row never completes.
    let t = local_world().await;
    let b = t.local_approver(8).await;
    grant_all(&t.w, 5);
    let begun = t.begun_for(Who::User(5), &b).await;
    t.reset(&b).await;
    let got = b
        .service
        .confirm(&b.handle(), begun, &pw(GOOD), source())
        .await;
    assert!(got.is_err(), "{got:?}");
    assert_eq!(
        t.row(&begun.to_string()).await.state,
        ChallengeState::Waiting
    );
}

// contract: RBAC-005
#[tokio::test]
async fn rbac_005_local_approver_must_hold_the_per_diff_permissions_at_begin_confirm_and_use() {
    // At begin: a missing permission means no challenge.
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    revoke(&s, 7, Permission::AgentsCreate);
    let st = s
        .begin_naming(
            Who::User(5),
            &widened(),
            &a.login,
            fort_proto::v1::ApplyStepUpPurpose::Preapprove,
        )
        .await
        .unwrap_err();
    assert_eq!(Sw::reason(&st), "approver_invalid");
    // At confirm: see `confirm::auth_019_apply_confirmation_get_shows_nothing_without_authority`.
    // At use: the person loses it after confirming; the apply is refused and nothing is spent.
    let t = local_world().await;
    let b = t.local_approver(8).await;
    grant_all(&t.w, 5);
    let id = t.confirmed_for(Who::User(5), &b).await;
    revoke(&t, 8, Permission::AgentsCreate);
    let st = apply_naming(&t, Who::User(5), &widened(), "", &key())
        .await
        .unwrap_err();
    assert_eq!(refused(&st), revoked());
    assert!(t.row(&id.to_string()).await.consumed_at.is_none());
    // Restored, the same pre-approval still works: it was never spent.
    grant_all(&t.w, 8);
    apply_naming(&t, Who::User(5), &widened(), "", &key())
        .await
        .unwrap();
}

// contract: API-013, AUTH-019
#[tokio::test]
async fn api_013_local_approver_preapproval_lets_the_first_apply_through() {
    // An install with no IdP and no active bundle: the first policy widens from nothing, so it
    // needs a pre-approval too (the first apply is not exempt). The bootstrap admin (a service
    // account) begins it naming a local person, who confirms with their password; the admin
    // then applies the first policy. Break-glass does the same.
    for who in [Who::User(5), Who::BreakGlass] {
        let s = local_world_blank(None).await;
        let a = s.local_approver(7).await;
        grant_all(&s.w, 5);
        assert_eq!(s.active().await, "", "nothing is applied yet");
        let st = apply_naming(&s, who, &widened(), "", &key())
            .await
            .unwrap_err();
        assert_eq!(Sw::reason(&st), "preapproval_required", "{who:?}");
        let id = s.confirmed_for(who, &a).await;
        let row = s.row(&id.to_string()).await;
        assert!(row.base_hash.is_none(), "bound to no active bundle");
        let done = apply_naming(&s, who, &widened(), "", &key()).await.unwrap();
        assert_eq!(s.active().await, done.bundle_hash);
        let by = authorised(&s).await.unwrap();
        assert_eq!(
            (by.kind, by.method, by.principal),
            (
                AuthorisedKind::Preapproval,
                StepUpRecordMethod::LocalPassword,
                a.id
            ),
            "{who:?}"
        );
    }
}
