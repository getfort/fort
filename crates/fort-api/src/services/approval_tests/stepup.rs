//! `BeginDecision`, `GetChallenge` and `CancelChallenge`: who may read or end a challenge, what
//! a proof is bound to, the challenge cap and lifetime, the evidence each change leaves, and
//! every refusal before the IdP is asked.

use std::time::Duration;

use fort_core::ActorRef;
use fort_core::approval::{
    ApprovalState, ChallengeState, Decision, GrantScope, StepUpFailure, StopSwitch as _,
    StopTarget, StopVia,
};
use fort_core::identity::{CallerPrincipal, Permission};
use fort_core::stepup::{StepUpBinding, StepUpError};
use fort_proto::v1::ChallengeState as Shown;
use fort_proto::v1::ErrorCode::{self, RateLimited, SelfApproval};
use fort_store::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::Principal;
use fort_testkit::{PrincipalFixture, RbacFixture};
use fort_warden_approvals::{BookError, DecisionInput};
use tonic::Code;

use super::fakes::proof;
use super::seed;
use super::support::{Who, World, assert_refused, refused, user};
use crate::authz::test_support::caller;
use crate::convert::common::ts;

/// A world where user 1 (and 2, 3) may decide `alpha`'s approvals, and 1 reads them.
async fn deciders() -> World {
    let w = World::new().await;
    for n in 1..=3 {
        w.grant(n, Permission::ApprovalsDecide, 0);
        w.grant(n, Permission::ApprovalsDecide, 1);
    }
    w.grant(1, Permission::ApprovalsRead, 0);
    w
}

// contract: APR-001 (S13: only the challenger reads or cancels a challenge, break-glass
// included; S14: bearer calls alone never complete one — it waits, then fails at expiry)
#[tokio::test(start_paused = true)]
async fn apr_001_bearer_alone_never_decides() {
    let w = deciders().await;
    let a = w.open(0).await;
    let c = w.begin_once(1, a).await;
    for who in [Who::User(2), Who::BreakGlass] {
        let st = w.challenge(who, c.id, None).await.unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied, "{who:?} reads");
        let st = w.cancel(who, c.id).await.unwrap_err();
        assert_eq!(st.code(), Code::PermissionDenied, "{who:?} cancels");
    }
    assert_eq!(w.row(c.id).await.unwrap().state, ChallengeState::Waiting);
    let mut seen = Vec::new();
    loop {
        let wait = Some(Duration::from_secs(25));
        let r = w.challenge(Who::User(1), c.id, wait).await.unwrap();
        seen.push((r.state(), r.failure.clone()));
        if r.state() != Shown::Waiting {
            break;
        }
        assert!(seen.len() < 100, "never ends");
    }
    let (last, waiting) = seen.split_last().unwrap();
    assert!(waiting.iter().all(|s| s.0 == Shown::Waiting) && !waiting.is_empty());
    assert_eq!(*last, (Shown::Failed, "expired".to_owned()));
    assert!(w.now() >= c.expires_at);
    assert_eq!(w.state_of(a).await, ApprovalState::Pending);
    assert_eq!(w.decided(a).await, 0, "no approval_decided");
}

// contract: APR-011 (a proof decides only what its challenge names: bound to another
// approval, to DENY or to RUN, it is refused and nothing is decided)
#[tokio::test(start_paused = true)]
async fn apr_011_challenge_bound_to_decision() {
    let w = deciders().await;
    let (a, b) = (w.open(0).await, w.open(0).await);
    let (ra, rb) = (w.approval(a).await, w.approval(b).await);
    let bound = |id, grant_hash, decision, grant_scope| {
        StepUpBinding {
            approval_id: id,
            grant_hash,
            decision,
            grant_scope,
            principal: user(1),
        }
        .digest()
    };
    let replays = [
        bound(b, rb.grant_hash, Decision::Approve, GrantScope::Once),
        bound(a, ra.grant_hash, Decision::Deny, GrantScope::Once),
        bound(a, ra.grant_hash, Decision::Approve, GrantScope::Run),
    ];
    let mut challenges = Vec::new();
    for digest in replays {
        let c = w.begin_once(1, a).await;
        w.idp.resolve(c.id, Ok(proof(&c, digest, w.now())));
        challenges.push(c);
    }
    for c in &challenges {
        let ended = w.ended(c.id).await;
        assert_eq!(ended.failure, Some(StepUpFailure::Ineligible), "{ended:?}");
    }
    // The genuine proof of A's challenge, replayed on B at the book.
    let c = &challenges[0];
    let input = DecisionInput {
        approval_id: b,
        decision: Decision::Approve,
        scope: GrantScope::Once,
        comment: None,
        proof: proof(c, c.binding_digest, w.now()),
        expected: c.binding_digest,
        now: w.now(),
    };
    assert!(matches!(
        w.book.decide(input).await,
        Err(BookError::BindingMismatch)
    ));
    for id in [a, b] {
        assert_eq!(w.state_of(id).await, ApprovalState::Pending);
        assert_eq!(w.decided(id).await, 0);
    }
}

// contract: APR-019 (at most three waiting challenges per principal; the fourth is refused
// and its device code dropped; each lives until the earliest of the IdP's `expires_in`,
// `challenge_max_ttl` and the approval's expiry)
#[tokio::test(start_paused = true)]
async fn apr_019_three_open_challenges() {
    let w = deciders().await;
    let t0 = w.now();
    let cases = [
        (300, None, t0.saturating_add(Duration::from_mins(5))),
        (1_800, None, t0.saturating_add(Duration::from_mins(10))),
        (1_800, Some(60), t0.saturating_add(Duration::from_mins(1))),
    ];
    for (idp, ttl, want) in cases {
        *w.idp.expires_in.lock().unwrap() = Duration::from_secs(idp);
        let a = w.open_with(0, None, ttl.map(Duration::from_secs)).await;
        let r = w.begin(Who::User(1), a).await.unwrap();
        assert_eq!(r.expires_time, Some(ts(want)), "IdP {idp} s, ttl {ttl:?}");
        assert_eq!(w.row(w.idp.last().id).await.unwrap().expires_at, want);
    }
    let a = w.open(0).await;
    let st = w.begin(Who::User(1), a).await.unwrap_err();
    let fourth = w.idp.last();
    assert_refused(&st, Code::ResourceExhausted, RateLimited, "open_challenges");
    assert!(!w.idp.holds(fourth.id), "the device code is dropped");
    assert!(w.row(fourth.id).await.is_none());
    assert!(w.evidence(fourth.id).await.is_empty());
}

// contract: LED-017 (design/03 §6.2: begin, fail, cancel, stop and restart-abandon each leave
// exactly one entry; completion leaves only `approval_decided`)
#[tokio::test(start_paused = true)]
async fn step_up_evidence_recorded() {
    let w = deciders().await;
    let done = w.open(0).await;
    let completed = w.begin_once(1, done).await;
    w.idp.approve(&completed);
    assert_eq!(w.ended(completed.id).await.state, ChallengeState::Completed);
    let failed = w.begin_once(1, w.open(0).await).await;
    w.idp.resolve(failed.id, Err(StepUpError::IdpDenied));
    w.ended(failed.id).await;
    let cancelled = w.begin_once(1, w.open(0).await).await;
    let r = w.cancel(Who::User(1), cancelled.id).await.unwrap();
    assert_eq!(r.state(), Shown::Cancelled);
    let stopped = w.begin_once(1, w.open(1).await).await;
    let by = ActorRef::principal(user(3));
    let target = StopTarget::Agent(w.agents[1].id);
    w.stops.stop(target, &by, StopVia::Api, None).await.unwrap();
    let abandoned = w.begin_once(2, w.open(0).await).await;
    w.api.drain().await;
    w.book.rebuild(w.now()).await.unwrap();
    assert_eq!(w.shown(2, abandoned.id).await.0, Shown::Cancelled);
    w.advance(Duration::from_mins(11)).await;
    let want = [
        (&completed, &[][..]),
        (&failed, &["access_denied"][..]),
        (&cancelled, &["cancelled"][..]),
        (&stopped, &["agent_stopped"][..]),
        (&abandoned, &["abandoned"][..]),
    ];
    for (c, ends) in want {
        let mut all = vec!["started"];
        all.extend_from_slice(ends);
        assert_eq!(w.evidence(c.id).await, all, "{:?}", c.id);
    }
    assert_eq!(w.decided(done).await, 1);
}

#[tokio::test(start_paused = true)]
async fn begin_precheck_refuses_before_idp() {
    let w = deciders().await;
    // User 1 made alpha's last policy change, so may not decide its asks (APR-003).
    seed::change_alpha_rules(&w.store, 2, &ActorRef::principal(user(1)), w.now()).await;
    let a = w.open(0).await;
    let st = w.begin(Who::User(1), a).await.unwrap_err();
    assert_refused(&st, Code::PermissionDenied, SelfApproval, "self_approval");
    assert_eq!(w.idp.begins(), 0, "the IdP is never asked");
    let c = w.begin_once(2, a).await;
    w.idp.approve(&c);
    w.ended(c.id).await;
    let st = w.begin(Who::User(3), a).await.unwrap_err();
    let (code, not_pending) = (Code::FailedPrecondition, ErrorCode::ApprovalNotPending);
    assert_refused(&st, code, not_pending, "not_pending");
    assert_eq!(w.idp.begins(), 1, "only user 2's step-up reached the IdP");
}

#[tokio::test(start_paused = true)]
async fn begin_without_oidc_identity_refused() {
    let w = deciders().await;
    // User 5 signs in with a local token: a user row with no OIDC identity.
    let one = w.store.get_principal(&user(1)).await.unwrap().unwrap();
    let local = Principal {
        id: user(5),
        oidc_iss: None,
        oidc_sub: None,
        display: "Local 5".to_owned(),
        ..one
    };
    let fx = RbacFixture {
        projects: Vec::new(),
        roles: Vec::new(),
        principals: vec![PrincipalFixture {
            name: "local",
            principal: Some(local),
            caller: caller(5),
            bindings: Vec::new(),
        }],
    };
    w.store.seed(&fx).unwrap();
    w.grant(5, Permission::ApprovalsDecide, 0);
    assert!(matches!(
        caller(5).principal,
        CallerPrincipal::Principal { .. }
    ));
    let a = w.open(0).await;
    for who in [Who::User(5), Who::BreakGlass] {
        let st = w.begin(who, a).await.unwrap_err();
        let (code, ec) = (Code::FailedPrecondition, ErrorCode::StepUpRequired);
        assert_refused(&st, code, ec, "step_up_unavailable");
    }
    assert_eq!(w.idp.begins(), 0, "the IdP is untouched");
}

#[tokio::test(start_paused = true)]
async fn begin_idp_unavailable_no_row() {
    let w = deciders().await;
    let a = w.open(0).await;
    w.idp.fail_begin(StepUpError::IdpUnavailable);
    let st = w.begin(Who::User(1), a).await.unwrap_err();
    assert_eq!(refused(&st).0, Code::Unavailable);
    assert_eq!(refused(&st).1, ErrorCode::IdpUnavailable);
    let c = w.idp.last();
    assert!(w.row(c.id).await.is_none(), "no challenge row");
    assert!(w.evidence(c.id).await.is_empty(), "no evidence");
    assert!(!w.idp.holds(c.id));
}

#[tokio::test(start_paused = true)]
async fn begin_store_error_forgets_device_code() {
    let w = deciders().await;
    let a = w.open(0).await;
    w.store.fail_next_write(StoreError::Busy);
    let st = w.begin(Who::User(1), a).await.unwrap_err();
    assert_eq!(refused(&st).1, ErrorCode::StoreBusy);
    let c = w.idp.last();
    assert!(!w.idp.holds(c.id), "the device code is forgotten");
    assert!(w.row(c.id).await.is_none());
    assert!(!w.polling(c.id), "no poller");
    assert_eq!(w.idp.awaited(), 0);
}

#[tokio::test(start_paused = true)]
async fn begin_nonce_error_refuses() {
    let w = deciders().await;
    let a = w.open(0).await;
    w.nonce_fails
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let st = w.begin(Who::User(1), a).await.unwrap_err();
    assert_eq!(st.code(), Code::Internal);
    assert_eq!(w.idp.begins(), 0, "refused before the IdP");
}

#[tokio::test(start_paused = true)]
async fn begin_rate_limited() {
    let w = deciders().await;
    let a = w.open(0).await;
    for _ in 0..10 {
        let c = w.begin_once(1, a).await;
        w.cancel(Who::User(1), c.id).await.unwrap();
    }
    let st = w.begin(Who::User(1), a).await.unwrap_err();
    assert_refused(&st, Code::ResourceExhausted, RateLimited, "begin_rate");
    assert_eq!(w.idp.begins(), 10, "the IdP is not called");
    w.advance(Duration::from_secs(61)).await;
    w.begin_once(1, a).await;
}

#[tokio::test(start_paused = true)]
async fn begin_cap_forgets_device_code() {
    let w = deciders().await;
    let a = w.open(0).await;
    let mut open = Vec::new();
    for _ in 0..3 {
        open.push(w.begin_once(1, a).await);
    }
    let st = w.begin(Who::User(1), a).await.unwrap_err();
    assert_eq!(refused(&st).2, "open_challenges");
    let fourth = w.idp.last();
    assert!(!w.idp.holds(fourth.id), "the device code is dropped");
    assert!(open.iter().all(|c| w.idp.holds(c.id)));
}

// SPA-403 item 5: on an approval that needs two people, the second person's `BeginDecision`
// response shows the first person's decision, as `GetApproval` does.
#[tokio::test(start_paused = true)]
async fn begin_decision_shows_first_approvers_decision() {
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsDecide, 0);
    w.grant(2, Permission::ApprovalsDecide, 0);
    let a = w.open_quorum(0, 2).await;
    let first = w.begin_once(1, a).await;
    w.idp.approve(&first);
    w.ended(first.id).await;
    let resp = w.begin(Who::User(2), a).await.unwrap();
    let shown = resp.approval.unwrap();
    assert_eq!(shown.decisions.len(), 1, "{shown:?}");
    let by = shown.decisions[0].principal.as_ref().unwrap();
    assert_eq!(by.id, user(1).to_string());
    assert_eq!(shown.approvals_counted, 1);
}
