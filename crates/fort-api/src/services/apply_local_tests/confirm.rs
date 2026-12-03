//! The apply confirmation service (O1, M08h5): what the approver is shown, the attempt rule, the
//! evidence a confirmation leaves, and who may confirm. The page itself is `fort-console`'s.

use fort_authn::local::{
    ApplyConfirmOutcome, ConfirmError, ConfirmRefusal, LocalApplyConfirmation as _,
    LocalConfirmation as _,
};
use fort_core::approval::{ChallengeState, StepUpFailure, StepUpMethod};
use fort_core::ledger::payload::{EntryBody, StepUpRecordMethod};
use fort_core::ledger::{Actor, Via};
use fort_core::{ActorRef, ChallengeId};
use fort_proto::v1::ApplyStepUpPurpose::Preapprove;
use fort_store::repos::LedgerOutboxRepo as _;

use super::super::apply_stepup_tests::{Who, widened};
use super::super::apply_tests::grant_all;
use super::{GOOD, Sw, local_world, pw, source};
use crate::services::apply_stepup_tests::enforce::principal_of;
use crate::services::local_confirm::LocalConfirmService;

/// How many `bundle_preapproved` rows are waiting in the outbox.
async fn preapprovals(s: &Sw) -> usize {
    s.store
        .pending(10_000)
        .await
        .unwrap()
        .iter()
        .filter(|i| i.draft.kind().as_str() == "bundle_preapproved")
        .count()
}

// contract: AUTH-019, CON-003
#[tokio::test]
async fn auth_019_local_confirmation_from_stored_snapshot() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let b = s
        .begin_naming(Who::User(5), &widened(), &a.login, Preapprove)
        .await
        .unwrap();
    let id: ChallengeId = b.challenge_id.parse().unwrap();
    // The page's view is built from the stored snapshot: it is the summary begin returned.
    let view = a.service.preview(&a.handle(), id).await.unwrap();
    let shown = b.summary.unwrap();
    assert_eq!(view.approver, a.login);
    assert_eq!(view.bundle_hash, shown.bundle_hash);
    assert_eq!(view.base_hash, shown.base_bundle_hash);
    assert_eq!(view.base_ir_hash, shown.base_ir_hash);
    assert_eq!(view.new_ir_hash, shown.new_ir_hash);
    assert_eq!(view.requirements, shown.requirements);
    assert_eq!(view.widenings.len(), shown.widenings.len());
    assert!(!view.widenings.is_empty());
    for (got, want) in view.widenings.iter().zip(&shown.widenings) {
        assert_eq!(
            (&got.d_code, &got.scope, &got.subject, &got.detail),
            (&want.d_code, &want.scope, &want.subject, &want.detail)
        );
    }
    // Looking changes nothing; `Debug` prints no field of the view.
    assert_eq!(s.row(&b.challenge_id).await.state, ChallengeState::Waiting);
    let debug = format!("{view:?}");
    assert!(!debug.contains(&view.bundle_hash) && !debug.contains(&a.login));
}

// contract: AUTH-019, SEC-002
#[tokio::test]
async fn auth_019_local_preapproval_ledger_evidence() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.begun_for(Who::User(5), &a).await;
    // A wrong password counts and decides nothing; the right one records the pre-approval.
    let wrong = a
        .service
        .confirm(&a.handle(), id, &pw("not it"), source())
        .await;
    assert_eq!(wrong, Err(ConfirmError::WrongPassword { remaining: 4 }));
    assert_eq!(s.row(&id.to_string()).await.state, ChallengeState::Waiting);
    assert_eq!(preapprovals(&s).await, 0);
    let done = a
        .service
        .confirm(&a.handle(), id, &pw(GOOD), source())
        .await;
    let Ok(ApplyConfirmOutcome::Confirmed { valid_until }) = done else {
        panic!("{done:?}");
    };
    let row = s.row(&id.to_string()).await;
    assert_eq!(row.state, ChallengeState::Completed);
    assert_eq!(row.valid_until, Some(valid_until));
    assert_eq!(row.method, StepUpMethod::LocalPassword);
    let ev = row.evidence.clone().unwrap();
    assert_eq!(ev.method, "local_password");
    assert_eq!(
        ev.step_up_ref,
        format!("local_password:{id}:{}", a.epoch.get())
    );
    assert!(ev.idp_iss.is_none() && ev.auth_time.is_none() && ev.subject.is_none());
    // `bundle_preapproved`: a local-password method by the approver, challenger the service
    // account, no issuer or `auth_time`, and the actor reached Fort by password, not by OIDC.
    let outbox = s.store.pending(10_000).await.unwrap();
    let draft = &outbox
        .iter()
        .rev()
        .find(|i| i.draft.kind().as_str() == "bundle_preapproved")
        .expect("bundle_preapproved")
        .draft;
    let EntryBody::BundlePreapproved(p) = draft.body() else {
        panic!("not bundle_preapproved");
    };
    assert_eq!(p.method, StepUpRecordMethod::LocalPassword);
    assert_eq!(p.by, a.id);
    assert_eq!(p.challenger, ActorRef::principal(principal_of(5)));
    assert!(p.idp_iss.is_none() && p.auth_time.is_none());
    assert_eq!(p.step_up_ref, ev.step_up_ref);
    let Actor::Principal {
        via, principal_id, ..
    } = draft.actor()
    else {
        panic!("not a principal");
    };
    assert_eq!((*via, *principal_id), (Via::LocalPassword, a.id));
    // Nothing written holds the password or the challenge's nonce (SEC-002).
    let text = format!("{outbox:?} {ev:?}");
    assert!(!text.contains(GOOD) && !text.contains(&row.nonce), "{text}");
    // A second confirmation is refused: the challenge is used.
    let again = a
        .service
        .confirm(&a.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(
        again,
        Err(ConfirmError::Refused(ConfirmRefusal::AlreadyUsed))
    );
}

// contract: AUTH-018, AUTH-019
#[tokio::test]
async fn auth_019_five_wrong_passwords_end_the_apply_challenge() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.begun_for(Who::User(5), &a).await;
    for left in [4, 3, 2, 1] {
        let got = a
            .service
            .confirm(&a.handle(), id, &pw("nope"), source())
            .await;
        assert_eq!(got, Err(ConfirmError::WrongPassword { remaining: left }));
    }
    let last = a
        .service
        .confirm(&a.handle(), id, &pw("nope"), source())
        .await;
    assert_eq!(last, Err(ConfirmError::Refused(ConfirmRefusal::Abandoned)));
    let row = s.row(&id.to_string()).await;
    assert_eq!(
        (row.state, row.failure),
        (ChallengeState::Failed, Some(StepUpFailure::Abandoned))
    );
    // The right password no longer helps.
    let late = a
        .service
        .confirm(&a.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(late, Err(ConfirmError::Refused(ConfirmRefusal::Abandoned)));
    assert_eq!(preapprovals(&s).await, 0);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_local_confirmation_by_someone_other_than_the_named_approver_refuses() {
    let s = local_world().await;
    let (a, other) = (s.local_approver(7).await, s.local_approver(8).await);
    grant_all(&s.w, 5);
    let id = s.begun_for(Who::User(5), &a).await;
    // The other person, with the right password for their own account, sees nothing and
    // confirms nothing; the row stays waiting.
    assert_eq!(
        other
            .service
            .preview(&other.handle(), id)
            .await
            .unwrap_err(),
        ConfirmError::NotFound
    );
    let got = other
        .service
        .confirm(&other.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(got, Err(ConfirmError::NotFound));
    assert_eq!(s.row(&id.to_string()).await.state, ChallengeState::Waiting);
    // An id nobody began is the same answer.
    let unknown = ChallengeId::from_ulid(ulid::Ulid::generate());
    assert_eq!(
        a.service.preview(&a.handle(), unknown).await.unwrap_err(),
        ConfirmError::NotFound
    );
}

// contract: AUTH-019, RBAC-005
#[tokio::test]
async fn auth_019_apply_confirmation_get_shows_nothing_without_authority() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.begun_for(Who::User(5), &a).await;
    // A session that does not exist.
    let ghost = fort_core::local_auth::LocalSessionHandle::from_bytes([9; 32]);
    assert_eq!(
        a.service.preview(&ghost, id).await.unwrap_err(),
        ConfirmError::NotFound
    );
    let got = a.service.confirm(&ghost, id, &pw(GOOD), source()).await;
    assert_eq!(got, Err(ConfirmError::NotFound));
    // A permission of the diff removed since begin: nothing is shown and nothing confirmed.
    s.w.authz
        .grants
        .lock()
        .unwrap()
        .retain(|g| !(g.0 == 7 && g.1 == fort_core::identity::Permission::AgentsCreate));
    assert_eq!(
        a.service.preview(&a.handle(), id).await.unwrap_err(),
        ConfirmError::NotFound
    );
    let got = a
        .service
        .confirm(&a.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(got, Err(ConfirmError::NotFound));
    grant_all(&s.w, 7);
    a.service.preview(&a.handle(), id).await.unwrap();
    // A password reset ends the session and moves the epoch: the old session sees nothing.
    s.reset(&a).await;
    assert_eq!(
        a.service.preview(&a.handle(), id).await.unwrap_err(),
        ConfirmError::NotFound
    );
    assert_eq!(s.row(&id.to_string()).await.state, ChallengeState::Waiting);
    assert_eq!(preapprovals(&s).await, 0);
}

// contract: AUTH-019
#[tokio::test]
async fn auth_019_local_approval_confirmation_cannot_complete_an_apply_and_back() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.begun_for(Who::User(5), &a).await;
    // The approvals' confirmation service, with the same person, session and provider, has no
    // such challenge: an apply row is not one of its challenges.
    let sessions: std::sync::Arc<dyn fort_authn::local::LocalSessionVerifier> = a.auth.clone();
    let approvals = LocalConfirmService::new(&s.approvals, a.provider.clone(), sessions);
    assert_eq!(
        approvals.preview(&a.handle(), id).await.unwrap_err(),
        ConfirmError::NotFound
    );
    let got = approvals
        .confirm(&a.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(got, Err(ConfirmError::NotFound));
    assert_eq!(s.row(&id.to_string()).await.state, ChallengeState::Waiting);
    // And the apply service has no approval challenge: a random id is not found.
    let other = ChallengeId::from_ulid(ulid::Ulid::generate());
    let got = a
        .service
        .confirm(&a.handle(), other, &pw(GOOD), source())
        .await;
    assert_eq!(got, Err(ConfirmError::NotFound));
}

// contract: AUTH-018, AUTH-019
#[tokio::test]
async fn auth_019_apply_attempt_slots_fail_closed_and_are_freed_by_finished_challenges() {
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    // Four open challenges for one approver, from two challengers (three each at most).
    let mut ids = Vec::new();
    for _ in 0..3 {
        ids.push(s.begun_for(Who::User(5), &a).await);
    }
    ids.push(s.begun_for(Who::BreakGlass, &a).await);
    // One wrong password on each of the first three fills the person's attempt slots...
    for id in &ids[..3] {
        let got = a
            .service
            .confirm(&a.handle(), *id, &pw("nope"), source())
            .await;
        assert_eq!(got, Err(ConfirmError::WrongPassword { remaining: 4 }));
    }
    // ...so the fourth is `Busy`, and neither the wrong password nor the right one decides
    // anything: it fails closed. The three still wait, with their counts.
    for password in ["nope", GOOD] {
        let got = a
            .service
            .confirm(&a.handle(), ids[3], &pw(password), source())
            .await;
        assert_eq!(got, Err(ConfirmError::Busy));
    }
    assert_eq!(
        s.row(&ids[3].to_string()).await.state,
        ChallengeState::Waiting
    );
    assert_eq!(preapprovals(&s).await, 0);
    // The three are cancelled through the API, and nothing else is done: the next confirmation
    // frees their slots itself, so a replacement works with the right password.
    for id in &ids[..3] {
        s.cancel(Who::User(5), &id.to_string()).await.unwrap();
    }
    a.service.confirm_ok(&a.handle(), ids[3]).await;
    assert_eq!(preapprovals(&s).await, 1);
}

// contract: AUTH-018, AUTH-019
#[tokio::test]
async fn auth_019_an_approval_confirmation_never_frees_an_apply_challenge() {
    // The approvals' confirmation service has its own attempt table, so its cleanup of
    // challenges its store does not know can never end a waiting apply challenge's counts.
    let s = local_world().await;
    let a = s.local_approver(7).await;
    grant_all(&s.w, 5);
    let id = s.begun_for(Who::User(5), &a).await;
    let got = a
        .service
        .confirm(&a.handle(), id, &pw("nope"), source())
        .await;
    assert_eq!(got, Err(ConfirmError::WrongPassword { remaining: 4 }));
    assert_eq!(a.provider.tracked(a.id), vec![id]);
    // An approval-side confirmation (which runs its cleanup before any password check) leaves
    // the apply provider alone: it holds a different one.
    let sessions: std::sync::Arc<dyn fort_authn::local::LocalSessionVerifier> = a.auth.clone();
    let own = std::sync::Arc::new(fort_authn::local::LocalChallengeProvider::new(
        a.auth.clone(),
        s.w.deps.clock.clone(),
    ));
    let approvals = LocalConfirmService::new(&s.approvals, own, sessions);
    let other = ChallengeId::from_ulid(ulid::Ulid::generate());
    let got = approvals
        .confirm(&a.handle(), other, &pw(GOOD), source())
        .await;
    assert_eq!(got, Err(ConfirmError::NotFound));
    assert_eq!(
        a.provider.tracked(a.id),
        vec![id],
        "the apply challenge still holds its slot"
    );
    // And its next wrong password counts on from the first.
    let got = a
        .service
        .confirm(&a.handle(), id, &pw("nope"), source())
        .await;
    assert_eq!(got, Err(ConfirmError::WrongPassword { remaining: 3 }));
}
