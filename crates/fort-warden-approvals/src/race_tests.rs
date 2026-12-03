//! Races between a write in flight and the paths that must not interleave with it.

use std::sync::Arc;

use fort_core::approval::{
    ApprovalState, Decision, GenerationListener, GrantKey, GrantScope, GrantState,
};
use fort_core::mcp::CanonicalCall;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{AgentId, Generation};
use fort_store::repos::GrantRepo;

use crate::book::{CurrentAsk, CurrentAskResult, DecideOutcome, OpenOutcome};
use crate::test_world::World;

struct NoAsk;
impl CurrentAsk for NoAsk {
    fn ask_options(&self, _: AgentId, _: Generation, _: &CanonicalCall) -> CurrentAskResult {
        CurrentAskResult::NoAsk
    }
}

fn key(a: &fort_core::approval::Approval) -> GrantKey {
    GrantKey {
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
    }
}

/// Yields until `done` holds, or panics.
async fn eventually(mut done: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("never happened");
}

// contract: APR-014
#[tokio::test]
async fn a_cancelled_caller_still_lands_the_decision_in_the_index() {
    let w = Arc::new(World::new().await);
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let held = w.stall.arm();
    let input = w.slack(&a, alice, Decision::Approve, GrantScope::Once);
    let caller = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.book.decide(input).await })
    };
    held.entered.notified().await;
    caller.abort();
    held.release.notify_one();
    let k = key(&a);
    eventually(|| w.book.lookup_grant(&k, w.now()).is_some()).await;
    assert!(w.book.pending.get(a.id).is_none());
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Approved);
}

// contract: APR-020
#[tokio::test]
async fn a_rebase_waits_for_a_decision_in_flight_and_then_revokes_its_grant() {
    let w = Arc::new(World::new().await);
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let held = w.stall.arm();
    let input = w.slack(&a, alice, Decision::Approve, GrantScope::Once);
    let decision = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.book.decide(input).await })
    };
    held.entered.notified().await;
    let rebase = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.book.rebase(&NoAsk, w.now()).await })
    };
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(
        !rebase.is_finished(),
        "the rebase waits for the decision's barrier"
    );
    held.release.notify_one();
    let Ok(DecideOutcome::Approved { grant }) = decision.await.unwrap() else {
        panic!("not approved");
    };
    let report = rebase.await.unwrap().unwrap();
    assert_eq!(report.revoked, [grant]);
    assert!(w.book.lookup_grant(&key(&a), w.now()).is_none());
    let g = w.store.for_approval(a.id).await.unwrap().unwrap();
    assert_eq!(g.state, GrantState::Revoked);
}

// contract: APR-020
#[tokio::test]
async fn a_rebase_covers_an_agents_first_open_in_flight() {
    let w = Arc::new(World::new().await);
    let held = w.stall.arm();
    let open = {
        let w = Arc::clone(&w);
        let req = w.ask(1, true, StepUpRequirement::Any);
        tokio::spawn(async move { w.book.open_or_reuse(req, w.now()).await })
    };
    held.entered.notified().await;
    let rebase = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.book.rebase(&NoAsk, w.now()).await })
    };
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    held.release.notify_one();
    let Ok(OpenOutcome::Opened(id)) = open.await.unwrap() else {
        panic!("not opened");
    };
    let report = rebase.await.unwrap().unwrap();
    assert_eq!(report.refused, [id]);
    assert!(w.book.pending.get(id).is_none());
}

// contract: APR-016
#[tokio::test]
async fn a_supersede_racing_a_decision_leaves_no_grant_behind() {
    let w = Arc::new(World::new().await);
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, true, StepUpRequirement::Any).await;
    let held = w.stall.arm();
    let input = w.slack(&a, alice, Decision::Approve, GrantScope::Run);
    let decision = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.book.decide(input).await })
    };
    held.entered.notified().await;
    // The decision is past its re-check; the listener forgets generation 1 meanwhile.
    GenerationListener::superseded(&*w.book, w.agent, Generation::FIRST);
    held.release.notify_one();
    assert!(matches!(
        decision.await.unwrap(),
        Ok(DecideOutcome::Approved { .. })
    ));
    // The background refusal forgets again under the barrier and revokes it in the store.
    let k = key(&a);
    eventually(|| w.book.lookup_grant(&k, w.now()).is_none()).await;
    for _ in 0..1000 {
        let g = w.store.for_approval(a.id).await.unwrap().unwrap();
        if g.state == GrantState::Revoked {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the grant was never revoked in the store");
}

/// Starts a decision of `first` that holds the agent's barrier inside its store write, then a
/// decision `input` that passes its checks and waits behind it; returns both tasks and the hold.
async fn queue_behind(
    w: &Arc<World>,
    first: crate::book::DecisionInput,
    input: crate::book::DecisionInput,
) -> (
    tokio::task::JoinHandle<Result<DecideOutcome, crate::book::BookError>>,
    tokio::task::JoinHandle<Result<DecideOutcome, crate::book::BookError>>,
    Arc<crate::test_stall::Held>,
) {
    let held = w.stall.arm();
    let holder = {
        let w = Arc::clone(w);
        tokio::spawn(async move { w.book.decide(first).await })
    };
    held.entered.notified().await;
    let waiter = {
        let w = Arc::clone(w);
        tokio::spawn(async move { w.book.decide(input).await })
    };
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(
        !waiter.is_finished(),
        "the second decision waits for the barrier"
    );
    (holder, waiter, held)
}

// contract: APR-005
#[tokio::test]
async fn an_approval_that_expires_while_its_decision_waits_is_not_granted() {
    let w = Arc::new(World::new().await);
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let b = w.open(2, false, StepUpRequirement::Any).await;
    let first = w.slack(&a, alice, Decision::Approve, GrantScope::Once);
    let late = w.slack(&b, alice, Decision::Approve, GrantScope::Once);
    let (holder, waiter, held) = queue_behind(&w, first, late).await;
    // The approval's 15 minutes run out while the decision waits.
    w.clock.advance(std::time::Duration::from_mins(16));
    held.release.notify_one();
    assert!(holder.await.unwrap().is_ok());
    assert!(matches!(
        waiter.await.unwrap(),
        Err(crate::book::BookError::Expired)
    ));
    let (row, decisions) = w.stored(b.id).await;
    assert_eq!((row.state, decisions.len()), (ApprovalState::Pending, 0));
    assert!(w.book.lookup_grant(&key(&b), w.now()).is_none());
}

// contract: APR-019
#[tokio::test]
async fn a_challenge_that_expires_while_its_decision_waits_is_not_consumed() {
    let w = Arc::new(World::new().await);
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let b = w.open(2, false, StepUpRequirement::Oidc).await;
    let first = w.slack(&a, alice, Decision::Approve, GrantScope::Once);
    // The challenge lives 10 minutes, the approval 15.
    let late = w.oidc(&b, alice, Decision::Approve, GrantScope::Once).await;
    let (holder, waiter, held) = queue_behind(&w, first, late).await;
    w.clock.advance(std::time::Duration::from_mins(11));
    held.release.notify_one();
    assert!(holder.await.unwrap().is_ok());
    assert!(matches!(
        waiter.await.unwrap(),
        Err(crate::book::BookError::BindingMismatch)
    ));
    let (row, decisions) = w.stored(b.id).await;
    assert_eq!((row.state, decisions.len()), (ApprovalState::Pending, 0));
    assert!(w.book.lookup_grant(&key(&b), w.now()).is_none());
}

// contract: APR-020
#[tokio::test]
async fn an_open_queued_behind_a_rebase_fails_instead_of_keeping_old_options() {
    // Codex P1 on #55: the gate evaluated this call under the old bundle; its open waits for
    // the agent's barrier while the rebase holds it, and must not land with the old options.
    let w = Arc::new(World::new().await);
    w.open(1, true, StepUpRequirement::Any).await;
    let held = w.stall.arm();
    let rebase = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.book.rebase(&NoAsk, w.now()).await })
    };
    held.entered.notified().await;
    let open = {
        let w = Arc::clone(&w);
        let req = w.ask(2, true, StepUpRequirement::Any);
        tokio::spawn(async move { w.book.open_or_reuse(req, w.now()).await })
    };
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert!(
        !open.is_finished(),
        "the open waits for the rebase's barrier"
    );
    held.release.notify_one();
    assert_eq!(rebase.await.unwrap().unwrap().refused.len(), 1);
    assert!(matches!(
        open.await.unwrap(),
        Err(crate::book::BookError::Internal)
    ));
    assert!(w.book.pending_snapshot(&all()).is_empty());
    // The retry, evaluated under the new bundle, opens normally.
    let again = w
        .book
        .open_or_reuse(w.ask(2, true, StepUpRequirement::Any), w.now())
        .await;
    assert!(matches!(again, Ok(OpenOutcome::Opened(_))));
}

fn all() -> fort_store::types::ApprovalFilter {
    fort_store::types::ApprovalFilter {
        org: fort_core::OrgId::default(),
        project: None,
        agent: None,
        state: None,
    }
}

// contract: APR-002
#[tokio::test]
async fn a_principal_unbound_or_disabled_while_its_decision_waits_is_refused() {
    for disable in [false, true] {
        let w = Arc::new(World::new().await);
        let alice = w.user(1, Some(w.in_project())).await;
        let bob = w.user(2, Some(w.in_project())).await;
        let a = w.open(1, false, StepUpRequirement::Any).await;
        let b = w.open(2, false, StepUpRequirement::Any).await;
        let first = w.slack(&a, alice, Decision::Approve, GrantScope::Once);
        let late = w.slack(&b, bob, Decision::Approve, GrantScope::Once);
        let (holder, waiter, held) = queue_behind(&w, first, late).await;
        // Bob passed checks 7–8 already; while he waits he is disabled or loses the binding.
        if disable {
            w.disable(bob).await;
        } else {
            w.perms.0.lock().unwrap().remove(&bob);
        }
        held.release.notify_one();
        assert!(holder.await.unwrap().is_ok());
        let want = if disable {
            crate::book::Ineligibility::ServiceAccount
        } else {
            crate::book::Ineligibility::NoPermission
        };
        assert!(
            matches!(waiter.await.unwrap(), Err(crate::book::BookError::Ineligible(why)) if why == want),
            "disable={disable}"
        );
        let (row, decisions) = w.stored(b.id).await;
        assert_eq!((row.state, decisions.len()), (ApprovalState::Pending, 0));
    }
}

// contract: APR-020
// contract: APR-018
#[tokio::test]
async fn a_refusal_still_being_written_cannot_be_reopened_or_decided() {
    let w = Arc::new(World::new().await);
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    // The rebase's refusal write fails: memory refuses `a`, the store still holds it pending.
    w.store.fail_next_write(fort_store::StoreError::Io);
    let r = w.book.rebase(&NoAsk, w.now()).await.unwrap();
    assert_eq!(r.refused, [a.id]);
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Pending);
    // The agent retries the identical call: the store answers `Existing`, and the repair must
    // not put the refused approval back.
    let again = w
        .book
        .open_or_reuse(w.ask(1, false, StepUpRequirement::Any), w.now())
        .await;
    assert!(matches!(again, Ok(OpenOutcome::Reused(id)) if id == a.id));
    assert!(w.book.pending.get(a.id).is_none());
    // Nor does a rebuild, and nobody can decide it.
    w.book.rebuild(w.now()).await.unwrap();
    assert!(w.book.pending.get(a.id).is_none());
    let got = w
        .book
        .decide(w.slack(&a, alice, Decision::Approve, GrantScope::Once))
        .await;
    assert!(matches!(
        got,
        Err(crate::book::BookError::NotPending(ApprovalState::Refused))
    ));
    // Once the background retry lands, the call opens a fresh approval.
    for _ in 0..30 {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if w.stored(a.id).await.0.state == ApprovalState::Refused {
            break;
        }
    }
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Refused);
    assert!(!w.book.pending.is_refusing(a.id));
    let fresh = w
        .book
        .open_or_reuse(w.ask(1, false, StepUpRequirement::Any), w.now())
        .await;
    assert!(matches!(fresh, Ok(OpenOutcome::Opened(id)) if id != a.id));
}

// contract: APR-005
#[tokio::test]
async fn an_approval_that_expires_during_the_last_eligibility_check_is_not_granted() {
    let w = Arc::new(World::new().await);
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    // The approval's 15 minutes run out during the permission check under the barrier (the
    // second check of this decision), after the barrier and liveness were passed.
    let clock = Arc::clone(&w.clock);
    *w.perms.1.lock().unwrap() = Some(crate::test_perms::Hook {
        skip: 1,
        run: Box::new(move || clock.advance(std::time::Duration::from_mins(16))),
    });
    let got = w
        .book
        .decide(w.slack(&a, alice, Decision::Approve, GrantScope::Once))
        .await;
    assert!(matches!(got, Err(crate::book::BookError::Expired)));
    let (row, decisions) = w.stored(a.id).await;
    assert_eq!((row.state, decisions.len()), (ApprovalState::Pending, 0));
}

// contract: APR-020
#[tokio::test]
async fn a_cancelled_rebase_still_lands_its_refusal() {
    let w = Arc::new(World::new().await);
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let held = w.stall.arm();
    let rebase = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.book.rebase(&NoAsk, w.now()).await })
    };
    held.entered.notified().await;
    // The apply that called it goes away while the refusal is being written.
    rebase.abort();
    held.release.notify_one();
    for _ in 0..1000 {
        if w.stored(a.id).await.0.state == ApprovalState::Refused {
            assert!(!w.book.pending.is_refusing(a.id));
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("the refusal was dropped with the cancelled rebase");
}

// contract: APR-020
#[tokio::test]
async fn a_rebase_cancelled_while_reading_a_new_grant_leaves_nothing_half_refused() {
    let w = Arc::new(World::new().await);
    let alice = w.user(1, Some(w.in_project())).await;
    let stale = w.open(1, false, StepUpRequirement::Any).await;
    let a = w.open(2, false, StepUpRequirement::Any).await;
    let held = w.stall.arm();
    let input = w.slack(&a, alice, Decision::Approve, GrantScope::Once);
    let decision = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.book.decide(input).await })
    };
    held.entered.notified().await;
    // The rebase finds no grant yet, then waits for the decision's barrier.
    let rebase = {
        let w = Arc::clone(&w);
        tokio::spawn(async move { w.book.rebase(&NoAsk, w.now()).await })
    };
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    let read = w.stall.arm_read();
    held.release.notify_one();
    assert!(matches!(
        decision.await.unwrap(),
        Ok(DecideOutcome::Approved { .. })
    ));
    // It reads the new grant's approval, and the apply that called it goes away there.
    read.entered.notified().await;
    rebase.abort();
    read.release.notify_one();
    assert!(rebase.await.unwrap_err().is_cancelled());
    // Nothing left memory without its refusal being written: the stale approval is still
    // indexed and decidable, and the next rebase refuses it.
    assert!(!w.book.pending.is_refusing(stale.id));
    assert!(w.book.pending.get(stale.id).is_some());
    let report = w.book.rebase(&NoAsk, w.now()).await.unwrap();
    assert!(report.refused.contains(&stale.id));
    assert_eq!(w.stored(stale.id).await.0.state, ApprovalState::Refused);
}

// contract: APR-003
#[tokio::test]
async fn a_queued_deny_by_someone_who_just_changed_the_agent_is_refused() {
    let w = Arc::new(World::new().await);
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let b = w.open(2, false, StepUpRequirement::Any).await;
    let first = w.slack(&a, alice, Decision::Approve, GrantScope::Once);
    let late = w.slack(&b, bob, Decision::Deny, GrantScope::Once);
    let (holder, waiter, held) = queue_behind(&w, first, late).await;
    // While Bob's deny waits, Bob applies a rules change to the worker: rule (a) now binds him.
    w.apply_rules(9, 9, &fort_core::ActorRef::principal(bob))
        .await;
    held.release.notify_one();
    // The approve in flight is refused too: its unit expected the old `policy_apply_id`.
    assert!(matches!(
        holder.await.unwrap(),
        Err(crate::book::BookError::Ineligible(
            crate::book::Ineligibility::AppliedBundle
        ))
    ));
    assert!(matches!(
        waiter.await.unwrap(),
        Err(crate::book::BookError::Ineligible(
            crate::book::Ineligibility::AppliedBundle
        ))
    ));
    let (row, decisions) = w.stored(b.id).await;
    assert_eq!((row.state, decisions.len()), (ApprovalState::Pending, 0));
}
