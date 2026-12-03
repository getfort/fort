//! fortd's step-up pollers: store faults while deciding, cancels racing completion, repeated
//! begins, lost writes, and shutdown at every stage, including a client that goes away while
//! its challenge is being created.

use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::ActorRef;
use fort_core::approval::{
    ApprovalState, ChallengeState, StepUpFailure, StopSwitch as _, StopTarget, StopVia,
};
use fort_core::identity::Permission;
use fort_core::stepup::StepUpError;
use fort_proto::v1::ChallengeState as Shown;
use fort_store::StoreError;
use tower::ServiceExt as _;

use super::support::{Who, World, settle, until, user};
use crate::router;

async fn world() -> World {
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsDecide, 0);
    w
}

/// `drain()`, which must return with no time passing.
async fn drain_now(w: &World) {
    let before = tokio::time::Instant::now();
    let drained = tokio::time::timeout(Duration::from_hours(1), w.api.drain()).await;
    assert!(drained.is_ok(), "drain returned");
    let after = tokio::time::Instant::now();
    assert_eq!(after, before, "drain waited on paused time");
}

#[tokio::test(start_paused = true)]
async fn decide_store_busy_retries_then_expires() {
    let w = world().await;
    let decides = || w.book_repo.decides.load(Ordering::SeqCst);
    // Transient: the retry a second later completes it.
    let a = w.open(0).await;
    let c = w.begin_once(1, a).await;
    w.book_repo.decide_busy.store(true, Ordering::SeqCst);
    w.idp.approve(&c);
    until("first decide", || decides() == 1).await;
    w.book_repo.decide_busy.store(false, Ordering::SeqCst);
    w.advance(Duration::from_secs(1)).await;
    assert_eq!(w.ended(c.id).await.state, ChallengeState::Completed);
    assert_eq!((decides(), w.decided(a).await), (2, 1));
    // Persistent: it ends at expiry, the approval still pending.
    let a = w.open(0).await;
    let c = w.begin_once(1, a).await;
    w.book_repo.decide_busy.store(true, Ordering::SeqCst);
    w.idp.approve(&c);
    until("decide", || decides() == 3).await;
    w.advance(Duration::from_secs(5)).await;
    assert!(decides() > 3, "retried");
    assert_eq!(w.row(c.id).await.unwrap().state, ChallengeState::Waiting);
    w.advance(Duration::from_mins(10)).await;
    assert_eq!(w.ended(c.id).await.failure, Some(StepUpFailure::Expired));
    assert_eq!(w.state_of(a).await, ApprovalState::Pending);
    assert_eq!(w.evidence(c.id).await, ["started", "expired"], "one entry");
}

#[tokio::test(start_paused = true)]
async fn cancel_races_completion_one_terminal_state() {
    let w = world().await;
    // Cancel first: the proof is in, `decide` is parked in its eligibility reads.
    let a = w.open(0).await;
    let c = w.begin_once(1, a).await;
    w.book_repo.get_gate.arm();
    w.idp.approve(&c);
    w.book_repo.get_gate.entered().await;
    let r = w.cancel(Who::User(1), c.id).await.unwrap();
    assert_eq!(r.state(), Shown::Cancelled);
    w.book_repo.get_gate.release(None);
    settle().await;
    assert_eq!(w.row(c.id).await.unwrap().state, ChallengeState::Cancelled);
    assert_eq!(w.state_of(a).await, ApprovalState::Pending);
    assert_eq!(w.decided(a).await, 0, "no decision");
    assert_eq!(w.evidence(c.id).await, ["started", "cancelled"]);
    // Decide first: the cancel finds it completed and writes nothing.
    let a = w.open(0).await;
    let c = w.begin_once(1, a).await;
    w.idp.approve(&c);
    assert_eq!(w.ended(c.id).await.state, ChallengeState::Completed);
    let r = w.cancel(Who::User(1), c.id).await.unwrap();
    assert_eq!(r.state(), Shown::Completed);
    assert_eq!(w.evidence(c.id).await, ["started"]);
    assert_eq!(w.decided(a).await, 1);
}

#[tokio::test(start_paused = true)]
async fn cancel_is_idempotent() {
    let w = world().await;
    let c = w.begin_once(1, w.open(0).await).await;
    for _ in 0..2 {
        let r = w.cancel(Who::User(1), c.id).await.unwrap();
        assert_eq!(r.state(), Shown::Cancelled);
    }
    settle().await;
    let evidence = w.evidence(c.id).await;
    assert_eq!(evidence, ["started", "cancelled"], "one entry");
    assert!(!w.polling(c.id), "poller gone");
    assert!(!w.idp.holds(c.id));
}

#[tokio::test(start_paused = true)]
async fn repeated_begin_is_harmless() {
    let w = world().await;
    let a = w.open(0).await;
    let (c1, c2) = (w.begin_once(1, a).await, w.begin_once(1, a).await);
    w.idp.approve(&c1);
    w.idp.approve(&c2);
    let mut ends = [w.ended(c1.id).await, w.ended(c2.id).await];
    ends.sort_by_key(|c| c.state != ChallengeState::Completed);
    assert_eq!(ends[0].state, ChallengeState::Completed);
    assert_eq!(ends[1].state, ChallengeState::Failed);
    assert_eq!(ends[1].failure, Some(StepUpFailure::NotPending));
    assert_eq!(w.decided(a).await, 1, "one approval_decided");
}

#[tokio::test(start_paused = true)]
async fn waiting_past_expiry_reports_failed() {
    let w = world().await;
    let c = w.begin_once(1, w.open(0).await).await;
    w.api_repo.fail_busy.store(true, Ordering::SeqCst);
    w.advance(Duration::from_mins(11)).await;
    assert!(!w.polling(c.id), "the poller gave up");
    let state = w.row(c.id).await.unwrap().state;
    assert_eq!(state, ChallengeState::Waiting, "lost write");
    let shown = w.shown(1, c.id).await;
    assert_eq!(shown, (Shown::Failed, "expired".to_owned()));
}

#[tokio::test(start_paused = true)]
async fn shutdown_aborts_pollers() {
    let w = world().await;
    let c1 = w.begin_once(1, w.open(0).await).await;
    let c2 = w.begin_once(1, w.open(0).await).await;
    drain_now(&w).await;
    for c in [&c1, &c2] {
        assert!(!w.idp.holds(c.id), "code forgotten");
        assert!(!w.polling(c.id));
        assert_eq!(w.row(c.id).await.unwrap().state, ChallengeState::Waiting);
    }
    w.book.rebuild(w.now()).await.unwrap();
    for c in [&c1, &c2] {
        assert_eq!(w.shown(1, c.id).await.0, Shown::Cancelled);
        assert_eq!(w.evidence(c.id).await, ["started", "abandoned"]);
    }
}

#[tokio::test(start_paused = true)]
async fn shutdown_during_decide_retries() {
    // In the retries of a decide the store keeps refusing.
    let w = world().await;
    let decides = || w.book_repo.decides.load(Ordering::SeqCst);
    let c = w.begin_once(1, w.open(0).await).await;
    w.book_repo.decide_busy.store(true, Ordering::SeqCst);
    w.idp.approve(&c);
    until("decide", || decides() == 1).await;
    w.advance(Duration::from_millis(2_500)).await;
    let before = decides();
    drain_now(&w).await;
    assert!(w.now() < c.expires_at);
    tokio::time::advance(Duration::from_secs(10)).await;
    settle().await;
    assert_eq!(decides(), before, "no further decide call");
    assert!(!w.idp.holds(c.id), "code forgotten");
    assert_eq!(w.evidence(c.id).await, ["started"]);
    // In the wait until expiry after an error that does not end the challenge.
    let w = world().await;
    let c = w.begin_once(1, w.open(0).await).await;
    w.idp.resolve(c.id, Err(StepUpError::Internal));
    settle().await;
    drain_now(&w).await;
    assert!(!w.idp.holds(c.id), "code forgotten");
    assert_eq!(w.row(c.id).await.unwrap().state, ChallengeState::Waiting);
    assert_eq!(w.evidence(c.id).await, ["started"]);
}

#[tokio::test(start_paused = true)]
async fn shutdown_inside_decide() {
    let w = world().await;
    let a = w.open(0).await;
    let c = w.begin_once(1, a).await;
    w.book_repo.get_gate.arm();
    w.idp.approve(&c);
    w.book_repo.get_gate.entered().await;
    drain_now(&w).await;
    assert!(!w.idp.holds(c.id), "code forgotten");
    let state = w.state_of(a).await;
    assert_eq!(state, ApprovalState::Pending, "nothing decided");
    assert_eq!(w.decided(a).await, 0);
    w.book_repo.get_gate.release(None);
    settle().await;
    assert_eq!(w.book_repo.decides.load(Ordering::SeqCst), 0);
}

/// User 1's `BeginDecision` for a new alpha approval, dropped once its challenge is parked
/// in `create`.
async fn dropped_begin(w: &World) -> fort_core::approval::StepUpChallenge {
    let a = w.open(0).await;
    w.api_repo.create_gate.arm();
    let req = World::request(Who::User(1), "BeginDecision", &World::begin_request(a));
    let router = router(&w.deps);
    let call = tokio::spawn(async move { router.oneshot(req).await });
    w.api_repo.create_gate.entered().await;
    call.abort();
    let gone = call.await.unwrap_err().is_cancelled();
    assert!(gone, "the client went away");
    let c = w.idp.last();
    assert!(w.row(c.id).await.is_none(), "still parked");
    c
}

#[tokio::test(start_paused = true)]
async fn begin_dropped_during_create() {
    let w = world().await;
    let c = dropped_begin(&w).await;
    w.api_repo.create_gate.release(None);
    settle().await;
    assert_eq!(w.row(c.id).await.unwrap().state, ChallengeState::Waiting);
    assert!(w.polling(c.id) && w.idp.holds(c.id), "a live poller");
    w.advance(Duration::from_mins(11)).await;
    assert_eq!(w.ended(c.id).await.failure, Some(StepUpFailure::Expired));
    assert!(!w.idp.holds(c.id), "then the code is forgotten");
    assert_eq!(w.evidence(c.id).await, ["started", "expired"]);
    // The create fails after the client went away: no row, no code.
    let c = dropped_begin(&w).await;
    w.api_repo.create_gate.release(Some(StoreError::Busy));
    settle().await;
    assert!(w.row(c.id).await.is_none());
    assert!(!w.idp.holds(c.id), "the code is forgotten");
    assert!(w.evidence(c.id).await.is_empty());
}

// SPA-403 item 1: a stop ends user 1's waiting challenge in the store (refused, `agent_stopped`).
// Its poller is cancelled at once: the device code is released, and a `GetChallenge` already
// waiting returns then, not at the challenge's expiry.
#[tokio::test(start_paused = true)]
async fn poller_ends_when_challenge_ends_elsewhere() {
    let w = world().await;
    let a = w.open(0).await;
    let c = w.begin_once(1, a).await;
    assert!(w.polling(c.id) && w.idp.holds(c.id));
    let started = tokio::time::Instant::now();
    let waiting = w.challenge(Who::User(1), c.id, Some(Duration::from_mins(5)));
    let stop = async {
        settle().await;
        let target = StopTarget::Agent(w.agents[0].id);
        let by = ActorRef::principal(user(3));
        w.stops.stop(target, &by, StopVia::Api, None).await.unwrap();
    };
    let (r, ()) = tokio::join!(waiting, stop);
    assert_eq!(r.unwrap().state(), Shown::Failed);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "woke at the stop"
    );
    settle().await;
    assert!(!w.polling(c.id), "poller cancelled");
    assert!(!w.idp.holds(c.id), "device code released");
    assert_eq!(
        w.ended(c.id).await.failure,
        Some(StepUpFailure::AgentStopped)
    );
}

// SPA-403 item 1's guard: on an approval that needs two people, the first decision leaves the
// second person's challenge waiting in the store, so its poller stays, and its proof decides.
#[tokio::test(start_paused = true)]
async fn second_approver_poller_survives_first_decision() {
    let w = world().await;
    w.grant(2, Permission::ApprovalsDecide, 0);
    let a = w.open_quorum(0, 2).await;
    let first = w.begin_once(1, a).await;
    let second = w.begin_once(2, a).await;
    w.idp.approve(&first);
    assert_eq!(w.ended(first.id).await.state, ChallengeState::Completed);
    settle().await;
    assert_eq!(w.state_of(a).await, ApprovalState::Pending, "one of two");
    assert!(
        w.polling(second.id) && w.idp.holds(second.id),
        "second still polls"
    );
    w.idp.approve(&second);
    assert_eq!(w.ended(second.id).await.state, ChallengeState::Completed);
    assert_eq!(w.state_of(a).await, ApprovalState::Approved);
}

// SPA-403 item 2: a proof that arrives once the challenge has expired (the IdP's 60 s is shorter
// than the approval's TTL) loses to the store's expiry check and is recorded `expired`. A wrong
// binding before the expiry stays `ineligible`.
#[tokio::test(start_paused = true)]
async fn binding_mismatch_after_expiry_records_expired() {
    let w = world().await;
    *w.idp.expires_in.lock().unwrap() = Duration::from_mins(1);
    let late = w.begin_once(1, w.open(0).await).await;
    w.clock.jump(Duration::from_mins(1));
    w.idp.approve(&late);
    assert_eq!(w.ended(late.id).await.failure, Some(StepUpFailure::Expired));
    assert_eq!(w.evidence(late.id).await, ["started", "expired"]);
    let wrong = w.begin_once(1, w.open(0).await).await;
    let other = fort_core::approval::BindingDigest::from_bytes([9; 32]);
    w.idp
        .resolve(wrong.id, Ok(super::fakes::proof(&wrong, other, w.now())));
    let failure = w.ended(wrong.id).await.failure;
    assert_eq!(failure, Some(StepUpFailure::Ineligible));
}
