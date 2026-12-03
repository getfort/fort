//! What cannot complete a local apply row (AUTH-019): a row whose bound values were changed, and
//! every RPC and caller that is not the approver's own password confirmation.

use fort_authn::local::{ConfirmError, LocalApplyConfirmation as _};
use fort_core::approval::ChallengeState;
use fort_core::stepup::ApplyPurpose;
use fort_core::{BundleHash, PrincipalId};
use fort_proto::v1 as pb;

use super::super::apply_stepup_tests::Who;
use super::super::apply_tests::grant_all;
use super::{GOOD, local_world, pw, source};

// contract: AUTH-019
#[tokio::test]
async fn auth_019_local_apply_binding_swap_matrix() {
    // Each bound value of a stored row changed in turn (bundle, base, the digest of what was
    // shown, the purpose, the approver): the page shows nothing and a right password completes
    // nothing, and the row stays waiting.
    type Change = fn(&mut fort_store::types::ApplyStepUp);
    let changes: [(&str, Change); 5] = [
        ("bundle", |r| {
            r.bundle_hash = BundleHash::from_bytes([9; 32]);
        }),
        ("base", |r| r.base_hash = None),
        ("widening digest", |r| r.widening_digest = [8; 32]),
        ("purpose", |r| r.purpose = ApplyPurpose::Apply),
        ("approver", |r| {
            r.principal_id = PrincipalId::from_ulid(ulid::Ulid::from(8u128));
        }),
    ];
    for (what, change) in changes {
        let s = local_world().await;
        let a = s.local_approver(7).await;
        let _other = s.local_approver(8).await;
        grant_all(&s.w, 5);
        let id = s.begun_for(Who::User(5), &a).await;
        assert!(s.store.tamper_apply_step_up(id, change), "{what}");
        assert_eq!(
            a.service.preview(&a.handle(), id).await.unwrap_err(),
            ConfirmError::NotFound,
            "preview, {what}"
        );
        let got = a
            .service
            .confirm(&a.handle(), id, &pw(GOOD), source())
            .await;
        assert_eq!(got, Err(ConfirmError::NotFound), "confirm, {what}");
        assert_eq!(
            s.row(&id.to_string()).await.state,
            ChallengeState::Waiting,
            "{what}"
        );
    }
}

// contract: AUTH-019, APR-001
#[tokio::test]
async fn auth_019_local_cookie_bearer_and_rpc_cannot_complete_an_apply() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.begun_for(Who::User(5), &a).await;
    let text = id.to_string();
    // No RPC completes an apply row: not by its challenger, another bearer, or break-glass,
    // through the policy service or the approvals' challenge calls.
    for who in [Who::User(5), Who::User(1), Who::User(6), Who::BreakGlass] {
        let _ = s.get(who, &text, None).await;
        let _ = s.cancel(who, &text).await.map(|_| ());
        let r: Result<pb::GetChallengeResponse, _> = s
            .call(
                who,
                "/fort.v1.ApprovalService/GetChallenge",
                &pb::GetChallengeRequest {
                    challenge_id: text.clone(),
                    wait: None,
                },
            )
            .await;
        assert!(
            r.is_err(),
            "an approval's challenge call found an apply row for {who:?}"
        );
        let r: Result<pb::CancelChallengeResponse, _> = s
            .call(
                who,
                "/fort.v1.ApprovalService/CancelChallenge",
                &pb::CancelChallengeRequest {
                    challenge_id: text.clone(),
                },
            )
            .await;
        assert!(
            r.is_err(),
            "an approval's cancel found an apply row for {who:?}"
        );
    }
    let row = s.row(&text).await;
    // Cancelled by its challenger at most; never completed, and nothing is on the ledger.
    assert_ne!(row.state, ChallengeState::Completed);
    assert!(row.evidence.is_none() && row.valid_until.is_none());
}
