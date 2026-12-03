//! Local confirmations through the real book and stores (M25c): begin, preview, confirm, the
//! attempt rule, authority, and the refusals. The page itself is `fort-console`'s.
#![allow(clippy::many_single_char_names, reason = "test fixture")]

use std::sync::atomic::Ordering;

use fort_authn::local::{ConfirmError, ConfirmOutcome, ConfirmRefusal, LocalConfirmation as _};
use fort_core::approval::{ApprovalState, ChallengeState, StepUpFailure, StepUpMethod, StepUpVia};
use fort_core::identity::Permission;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{ApprovalId, ChallengeId};
use fort_proto::v1 as pb;
use fort_store::repos::{ApprovalRepo, GrantRepo as _, LedgerOutboxRepo as _};

use super::local::{GOOD, Local, pw, source};
use super::support::{World, user};

fn begin(a: ApprovalId, comment: &str) -> pb::BeginDecisionRequest {
    pb::BeginDecisionRequest {
        comment: comment.to_owned(),
        ..World::begin_request(a)
    }
}

async fn begun(w: &World, l: &Local, a: ApprovalId, comment: &str) -> ChallengeId {
    let resp: pb::BeginDecisionResponse = w
        .call_local(l.verified.clone(), "BeginDecision", &begin(a, comment))
        .await
        .unwrap();
    assert_eq!(
        resp.local_confirmation_uri,
        format!("/auth/local/confirm/{}", resp.challenge_id),
        "a relative path on this origin"
    );
    assert!(
        resp.verification_uri.is_empty()
            && resp.verification_uri_complete.is_empty()
            && resp.user_code.is_empty(),
        "no OIDC device flow"
    );
    resp.challenge_id.parse().unwrap()
}

// contract: APR-001, APR-006, AUTH-014
#[tokio::test]
async fn apr_001_local_begin_then_fresh_password_decides() {
    let w = World::new().await;
    let l = w.local_person(5).await;
    let a = w.open(0).await;
    // The longest comment `BeginDecision` allows: 512 four-byte characters, 2,048 bytes.
    let comment = "\u{1D11E}".repeat(512);
    let id = begun(&w, &l, a, &comment).await;
    let row = w.row(id).await.unwrap();
    assert_eq!(row.method, StepUpMethod::LocalPassword);
    assert_eq!(row.local_credential_epoch, Some(l.epoch));
    assert_eq!(row.state, ChallengeState::Waiting);
    assert_eq!(
        row.expires_at.as_millis() - row.created_at.as_millis(),
        120_000
    );

    // The page shows what was begun, from the stored call, with the comment unchanged.
    let view = l.service.preview(&l.handle(), id).await.unwrap();
    assert_eq!(view.comment.as_deref(), Some(comment.as_str()));
    assert_eq!(view.approval_id, a);
    assert!(view.quorum.is_none() && !view.truncated);

    // A wrong password counts and decides nothing; the right one decides.
    let wrong = l
        .service
        .confirm(&l.handle(), id, &pw("not it"), source())
        .await;
    assert_eq!(wrong, Err(ConfirmError::WrongPassword { remaining: 4 }));
    assert_eq!(w.approval(a).await.state, ApprovalState::Pending);
    let done = l
        .service
        .confirm(&l.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(done, Ok(ConfirmOutcome::Approved));
    assert_eq!(w.approval(a).await.state, ApprovalState::Approved);
    assert_eq!(w.row(id).await.unwrap().state, ChallengeState::Completed);
    let (_, rows) = ApprovalRepo::get(&*w.store, a).await.unwrap().unwrap();
    assert_eq!(rows[0].via, StepUpVia::LocalPassword);
    assert_eq!(rows[0].comment.as_deref(), Some(comment.as_str()));
    assert_eq!(rows[0].decided_by, fort_core::ActorRef::principal(l.id));
    // Nothing written to the evidence ledger holds the password or the challenge's nonce (SEC-002).
    let outbox = format!("{:?}", w.store.pending(1000).await.unwrap());
    assert!(
        !outbox.contains(GOOD) && !outbox.contains(&row.nonce),
        "{outbox}"
    );
    // The challenge's owner reads it as completed; a second confirmation is refused.
    let shown: pb::GetChallengeResponse = w
        .call_local(
            l.verified.clone(),
            "GetChallenge",
            &pb::GetChallengeRequest {
                challenge_id: id.to_string(),
                wait: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(shown.state(), pb::ChallengeState::Completed);
    let again = l
        .service
        .confirm(&l.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(
        again,
        Err(ConfirmError::Refused(ConfirmRefusal::AlreadyUsed))
    );
}

// contract: AUTH-018
#[tokio::test]
async fn auth_018_finished_challenges_free_their_attempt_slots() {
    let w = World::new().await;
    let l = w.local_person(5).await;
    // A challenge that stays waiting keeps its counts across the others' endings.
    let waiting_approval = w.open(0).await;
    let waiting = begun(&w, &l, waiting_approval, "").await;
    for left in [4, 3] {
        let got = l
            .service
            .confirm(&l.handle(), waiting, &pw("nope"), source())
            .await;
        assert_eq!(got, Err(ConfirmError::WrongPassword { remaining: left }));
    }
    // A second one is cancelled after a wrong password (it holds a slot until the store says so).
    let cancelled_approval = w.open(0).await;
    let cancelled = begun(&w, &l, cancelled_approval, "").await;
    let wrong = l
        .service
        .confirm(&l.handle(), cancelled, &pw("nope"), source())
        .await;
    assert!(wrong.is_err());
    let _: pb::CancelChallengeResponse = w
        .call_local(
            l.verified.clone(),
            "CancelChallenge",
            &pb::CancelChallengeRequest {
                challenge_id: cancelled.to_string(),
            },
        )
        .await
        .unwrap();
    // Four sequential confirmations inside the 120 s: each begins, confirms and finishes, and
    // none is refused as Busy for slots held by finished challenges.
    for n in 0..4 {
        let a = w.open(0).await;
        let id = begun(&w, &l, a, "").await;
        let done = l
            .service
            .confirm(&l.handle(), id, &pw(GOOD), source())
            .await;
        assert_eq!(done, Ok(ConfirmOutcome::Approved), "confirmation {n}");
        // Only the waiting challenge is still counted at the end of each round.
        let held = l.provider.tracked(l.id);
        assert!(held.len() <= 2, "round {n}: {held:?}");
    }
    // The waiting challenge's two wrong passwords were kept: it has three attempts left.
    let third = l
        .service
        .confirm(&l.handle(), waiting, &pw("nope"), source())
        .await;
    assert_eq!(third, Err(ConfirmError::WrongPassword { remaining: 2 }));
}

// contract: AUTH-018
#[tokio::test]
async fn auth_018_fifth_wrong_password_abandons_the_challenge() {
    let w = World::new().await;
    let l = w.local_person(5).await;
    let a = w.open(0).await;
    let id = begun(&w, &l, a, "").await;
    for left in [4, 3, 2, 1] {
        let got = l
            .service
            .confirm(&l.handle(), id, &pw("nope"), source())
            .await;
        assert_eq!(got, Err(ConfirmError::WrongPassword { remaining: left }));
    }
    let fifth = l
        .service
        .confirm(&l.handle(), id, &pw("nope"), source())
        .await;
    assert_eq!(fifth, Err(ConfirmError::Refused(ConfirmRefusal::Abandoned)));
    let row = w.row(id).await.unwrap();
    assert_eq!(
        (row.state, row.failure),
        (ChallengeState::Failed, Some(StepUpFailure::Abandoned))
    );
    // Spent: even the right password decides nothing.
    let after = l
        .service
        .confirm(&l.handle(), id, &pw(GOOD), source())
        .await;
    assert!(matches!(after, Err(ConfirmError::Refused(_))));
    assert_eq!(w.approval(a).await.state, ApprovalState::Pending);
}

// contract: AUTH-017, CON-009
#[tokio::test]
async fn auth_017_no_authority_is_one_answer_and_reads_no_call() {
    let w = World::new().await;
    let (ann, ben) = (w.local_person(5).await, w.local_person(6).await);
    let a = w.open(0).await;
    let id = begun(&w, &ann, a, "").await;
    let gets = w.api_repo.get_calls.load(Ordering::SeqCst);
    // Another person, and a person who lost `approvals:read`, learn nothing.
    let other = ben.service.preview(&ben.handle(), id).await.unwrap_err();
    assert_eq!(other, ConfirmError::NotFound);
    w.revoke(5, 0);
    w.grant(5, Permission::ApprovalsDecide, 0);
    let lost = ann.service.preview(&ann.handle(), id).await.unwrap_err();
    let unknown = ChallengeId::from_ulid(ulid::Ulid::from(77));
    let gone = ann
        .service
        .preview(&ann.handle(), unknown)
        .await
        .unwrap_err();
    assert_eq!(
        (lost, gone),
        (ConfirmError::NotFound, ConfirmError::NotFound)
    );
    let guess = ann
        .service
        .confirm(&ann.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(guess, Err(ConfirmError::NotFound));
    // No stored call was read for any of them: only the project was looked up.
    assert_eq!(w.api_repo.get_calls.load(Ordering::SeqCst), gets);
    assert_eq!(w.approval(a).await.state, ApprovalState::Pending);
    // A revoked session is the same answer.
    w.grant(5, Permission::ApprovalsRead, 0);
    ann.auth.revoke_principal(&ann.id);
    let ended = ann.service.preview(&ann.handle(), id).await.unwrap_err();
    assert_eq!(ended, ConfirmError::NotFound);
}

// contract: APR-020, AUTH-014
#[tokio::test]
async fn apr_020_local_begin_refused_when_oidc_is_required() {
    let w = World::new().await;
    let l = w.local_person(5).await;
    let a = w.open_step_up(0, StepUpRequirement::Oidc).await;
    let st = w
        .call_local::<pb::BeginDecisionResponse>(l.verified.clone(), "BeginDecision", &begin(a, ""))
        .await
        .unwrap_err();
    assert_eq!(st.code(), tonic::Code::FailedPrecondition, "{st:?}");
    assert_eq!(
        w.api_repo.creates.load(Ordering::SeqCst),
        0,
        "nothing stored"
    );
}

// contract: APR-019
#[tokio::test]
async fn apr_019_fourth_open_local_challenge_is_refused() {
    let w = World::new().await;
    let l = w.local_person(5).await;
    for _ in 0..3 {
        let a = w.open(0).await;
        begun(&w, &l, a, "c").await;
    }
    let a = w.open(0).await;
    let st = w
        .call_local::<pb::BeginDecisionResponse>(
            l.verified.clone(),
            "BeginDecision",
            &begin(a, "c"),
        )
        .await
        .unwrap_err();
    assert_eq!(st.code(), tonic::Code::ResourceExhausted, "{st:?}");
    // The refused begin kept no comment: only the three open challenges hold one.
    assert_eq!(w.api.inner.local_comments.len(), 3);
}

// contract: APR-019
#[tokio::test]
async fn apr_019_cancel_ends_a_local_challenge() {
    let w = World::new().await;
    let l = w.local_person(5).await;
    let a = w.open(0).await;
    let id = begun(&w, &l, a, "kept").await;
    let _: pb::CancelChallengeResponse = w
        .call_local(
            l.verified.clone(),
            "CancelChallenge",
            &pb::CancelChallengeRequest {
                challenge_id: id.to_string(),
            },
        )
        .await
        .unwrap();
    let row = w.row(id).await.unwrap();
    assert_eq!(row.state, ChallengeState::Cancelled);
    assert_eq!(
        row.local_credential_epoch,
        Some(l.epoch),
        "the epoch is kept"
    );
    let got = l
        .service
        .confirm(&l.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(got, Err(ConfirmError::Refused(ConfirmRefusal::Cancelled)));
    assert_eq!(w.approval(a).await.state, ApprovalState::Pending);
    assert_eq!(
        w.api.inner.local_comments.len(),
        0,
        "the comment went with it"
    );
}

// contract: APR-017, APR-008
#[tokio::test]
async fn apr_017_a_cut_call_cannot_be_confirmed_here() {
    let w = World::new().await;
    let l = w.local_person(5).await;
    let huge = format!(
        r#"{{"arguments":{{"x":"{}"}},"server":"ops","tool":"restart"}}"#,
        "a".repeat(20_000)
    );
    let a = w.open_with(0, Some(huge), None).await;
    let id = begun(&w, &l, a, "").await;
    let view = l.service.preview(&l.handle(), id).await.unwrap();
    assert!(
        view.truncated,
        "the page says so and offers no password field"
    );
    let got = l
        .service
        .confirm(&l.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(got, Err(ConfirmError::Refused(ConfirmRefusal::NotAllowed)));
    // The password was never checked: no attempt was spent, the approval is untouched.
    assert_eq!(w.approval(a).await.state, ApprovalState::Pending);
    assert_eq!(w.row(id).await.unwrap().state, ChallengeState::Waiting);
}

// contract: APR-025
#[tokio::test]
async fn apr_025_the_page_shows_quorum_progress() {
    let w = World::new().await;
    let l = w.local_person(5).await;
    w.grant(1, Permission::ApprovalsDecide, 0);
    let a = w.open_quorum(0, 2).await;
    let approval = w.approval(a).await;
    // User 1 approves first (an OIDC person).
    let c = w.begin_once(1, a).await;
    let digest = fort_core::stepup::StepUpBinding {
        approval_id: a,
        grant_hash: approval.grant_hash,
        decision: fort_core::approval::Decision::Approve,
        grant_scope: fort_core::approval::GrantScope::Once,
        principal: user(1),
    }
    .digest();
    let input = fort_warden_approvals::DecisionInput {
        approval_id: a,
        decision: fort_core::approval::Decision::Approve,
        scope: fort_core::approval::GrantScope::Once,
        comment: None,
        proof: super::fakes::proof(&c, digest, w.now()),
        expected: c.binding_digest,
        now: w.now(),
    };
    w.book.decide(input).await.unwrap();
    let id = begun(&w, &l, a, "").await;
    let view = l.service.preview(&l.handle(), id).await.unwrap();
    let q = view.quorum.unwrap();
    assert_eq!((q.required, q.votes.len()), (2, 1));
    assert!(q.votes[0].counts && q.votes[0].approver == "User 1");
    // The second approve reaches the quorum.
    let done = l
        .service
        .confirm(&l.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(done, Ok(ConfirmOutcome::Approved));
}

// contract: APR-024, APR-022
#[tokio::test]
async fn apr_024_local_deny_needs_fresh_password_and_ends_a_quorum() {
    let w = World::new().await;
    let l = w.local_person(5).await;
    w.grant(1, Permission::ApprovalsDecide, 0);
    // Two approvers are needed and one approve is already recorded (an OIDC person).
    let a = w.open_quorum(0, 2).await;
    let approval = w.approval(a).await;
    let c = w.begin_once(1, a).await;
    let digest = fort_core::stepup::StepUpBinding {
        approval_id: a,
        grant_hash: approval.grant_hash,
        decision: fort_core::approval::Decision::Approve,
        grant_scope: fort_core::approval::GrantScope::Once,
        principal: user(1),
    }
    .digest();
    let input = fort_warden_approvals::DecisionInput {
        approval_id: a,
        decision: fort_core::approval::Decision::Approve,
        scope: fort_core::approval::GrantScope::Once,
        comment: None,
        proof: super::fakes::proof(&c, digest, w.now()),
        expected: c.binding_digest,
        now: w.now(),
    };
    w.book.decide(input).await.unwrap();
    // The local person begins a DENY.
    let req = pb::BeginDecisionRequest {
        decision: pb::Decision::Deny.into(),
        ..begin(a, "no")
    };
    let resp: pb::BeginDecisionResponse = w
        .call_local(l.verified.clone(), "BeginDecision", &req)
        .await
        .unwrap();
    let id: ChallengeId = resp.challenge_id.parse().unwrap();
    // Without the password nothing happens: wrong passwords leave the approval pending.
    for left in [4, 3] {
        let got = l
            .service
            .confirm(&l.handle(), id, &pw("nope"), source())
            .await;
        assert_eq!(got, Err(ConfirmError::WrongPassword { remaining: left }));
        assert_eq!(w.approval(a).await.state, ApprovalState::Pending);
    }
    // The right one denies, despite the recorded approve: no grant, one more decision row.
    let done = l
        .service
        .confirm(&l.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(done, Ok(ConfirmOutcome::Denied));
    assert_eq!(w.approval(a).await.state, ApprovalState::Denied);
    assert!(w.store.for_approval(a).await.unwrap().is_none(), "no grant");
    let (_, rows) = ApprovalRepo::get(&*w.store, a).await.unwrap().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().any(|r| {
        r.decision == fort_core::approval::Decision::Deny
            && r.via == StepUpVia::LocalPassword
            && r.comment.as_deref() == Some("no")
    }));
}

// contract: AUTH-016
#[tokio::test]
async fn auth_016_a_reset_between_begin_and_confirm_refuses() {
    let w = World::new().await;
    let l = w.local_person(5).await;
    let a = w.open(0).await;
    let id = begun(&w, &l, a, "").await;
    // An administrator resets the credential: the session, the page and the challenge all end.
    l.auth.revoke_principal(&l.id);
    let got = l
        .service
        .confirm(&l.handle(), id, &pw(GOOD), source())
        .await;
    assert_eq!(got, Err(ConfirmError::NotFound));
    assert_eq!(w.approval(a).await.state, ApprovalState::Pending);
}
