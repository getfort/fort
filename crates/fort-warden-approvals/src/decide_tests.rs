use fort_core::approval::{
    ApprovalState, ChallengeState, Decision, GrantKey, GrantScope, RefusalReason, StepUpVia,
};
use fort_core::ledger::payload::EntryKind;
use fort_core::ledger::{DecisionVerdict, StreamRef};
use fort_core::notify::ApprovalEvent;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{ActorRef, Generation};
use fort_store::repos::{GrantRepo, LedgerOutboxRepo, StepUpRepo};
use fort_store::types::DecideRow;
use ulid::Ulid;

use std::time::Duration;

use super::*;
use crate::test_proofs::binding;
use crate::test_world::World;

const ONCE: GrantScope = GrantScope::Once;
const APPROVE: Decision = Decision::Approve;

fn key(a: &Approval) -> GrantKey {
    GrantKey {
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
    }
}

/// The approval and grant entries in the outbox, oldest first.
async fn approval_items(w: &World) -> Vec<fort_store::types::OutboxItem> {
    let items = w.store.pending(1000).await.unwrap();
    let mine = |k: EntryKind| {
        matches!(
            k,
            EntryKind::ApprovalOpened | EntryKind::ApprovalDecided | EntryKind::GrantCreated
        )
    };
    items.into_iter().filter(|i| mine(i.draft.kind())).collect()
}

use crate::book::OpenOutcome;

// contract: APR-006
#[tokio::test]
async fn apr_006_decision_unit_contents() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, true, StepUpRequirement::Any).await;
    let input = w.oidc(&a, alice, APPROVE, GrantScope::Run).await;
    let challenge = input.proof.challenge.unwrap();
    let Ok(DecideOutcome::Approved { grant }) = w.book.decide(input).await else {
        panic!("not approved");
    };
    // The decision row: the principal, via OIDC, the proof's step-up ref.
    let (stored, decisions) = w.stored(a.id).await;
    assert_eq!(stored.state, ApprovalState::Approved);
    let [rec] = decisions.as_slice() else {
        panic!("one decision")
    };
    assert_eq!(rec.decided_by, ActorRef::principal(alice));
    assert_eq!((rec.via, rec.scope), (StepUpVia::Oidc, GrantScope::Run));
    assert!(rec.step_up_ref.starts_with(&format!("oidc:{challenge}:")));
    // The grant: the index holds the same one the store inserted.
    let stored_grant = w.store.for_approval(a.id).await.unwrap().unwrap();
    assert_eq!(stored_grant.id, grant);
    assert_eq!(stored_grant.max_uses, w.book.deps.config.run_grant_max_uses);
    let found = w.book.lookup_grant(&key(&a), w.now()).unwrap();
    assert_eq!((found.id, found.scope), (grant, GrantScope::Run));
    assert!(w.book.pending.get(a.id).is_none());
    // The outbox: approval_decided (an allow) and grant_created on the agent's stream.
    let mine = approval_items(&w).await;
    let agent_stream = StreamRef::Agent(a.agent_id).id();
    assert!(mine.iter().all(|i| *i.draft.stream_id() == agent_stream));
    let kinds: Vec<_> = mine.iter().map(|i| i.draft.kind()).collect();
    assert_eq!(
        kinds,
        [
            EntryKind::ApprovalOpened,
            EntryKind::ApprovalDecided,
            EntryKind::GrantCreated
        ]
    );
    let decided = mine[1].draft.decision().unwrap();
    assert_eq!(decided.verdict, DecisionVerdict::Allow);
    assert_eq!(decided.grant_ids, [grant]);
    // The challenge was consumed with the decision (single use, APR-019).
    let chal = StepUpRepo::get(&*w.store, challenge)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(chal.state, ChallengeState::Completed);
    assert!(matches!(
        w.notes.0.lock().unwrap().last(),
        Some(ApprovalEvent::Decided {
            decision: Decision::Approve,
            ..
        })
    ));
}

// contract: APR-006
// contract: ENF-018
#[tokio::test]
async fn apr_006_deny_unit_has_no_grant_and_starts_the_cooldown() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let got = w
        .book
        .decide(w.slack(&a, alice, Decision::Deny, ONCE))
        .await;
    assert!(matches!(got, Ok(DecideOutcome::Denied)));
    assert!(w.store.for_approval(a.id).await.unwrap().is_none());
    assert_eq!(w.book.declined(&key(&a), w.now()), Some(a.id));
    let items = approval_items(&w).await;
    let kinds: Vec<_> = items.iter().map(|i| i.draft.kind()).collect();
    assert_eq!(
        kinds,
        [EntryKind::ApprovalOpened, EntryKind::ApprovalDecided]
    );
    let entry = items[1].draft.decision().unwrap();
    assert_eq!(entry.verdict, DecisionVerdict::Deny);
    assert_eq!(
        entry.reason_code,
        Some(fort_core::ReasonCode::declined(a.id))
    );
}

// contract: APR-011
#[tokio::test]
async fn apr_011_swap_attempts() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let a = w.open(1, true, StepUpRequirement::Any).await;
    let b = w.open(2, true, StepUpRequirement::Any).await;
    let mismatch =
        |r: Result<DecideOutcome, BookError>| matches!(r, Err(BookError::BindingMismatch));
    // A step-up for A used on B.
    let mut on_b = w.slack(&a, alice, APPROVE, ONCE);
    on_b.approval_id = b.id;
    assert!(mismatch(w.book.decide(on_b).await));
    // Approve confirmed, deny applied; once confirmed, run applied.
    let mut flipped = w.slack(&a, alice, APPROVE, ONCE);
    flipped.decision = Decision::Deny;
    assert!(mismatch(w.book.decide(flipped).await));
    let mut widened = w.slack(&a, alice, APPROVE, ONCE);
    widened.scope = GrantScope::Run;
    assert!(mismatch(w.book.decide(widened).await));
    // Slack value of card A pressed on card B: the expected digest is B's.
    let mut card = w.slack(&a, alice, APPROVE, ONCE);
    card.expected = binding(b.id, b.grant_hash, APPROVE, ONCE, alice);
    assert!(mismatch(w.book.decide(card).await));
    // Another principal's proof.
    let mut stolen = w.slack(&a, alice, APPROVE, ONCE);
    stolen.proof.principal = bob;
    assert!(mismatch(w.book.decide(stolen).await));
    // An OIDC proof without its challenge.
    let mut bare = w.oidc(&a, alice, APPROVE, ONCE).await;
    bare.proof.challenge = None;
    assert!(mismatch(w.book.decide(bare).await));
    // R103: the challenge row is bound to another decision. The proof and the expected digest
    // agree, so only the store's re-check can refuse; nothing changes.
    let other = binding(b.id, b.grant_hash, APPROVE, ONCE, alice);
    let chal = w.challenge(&a, alice, APPROVE, ONCE, other).await;
    let digest = binding(a.id, a.grant_hash, APPROVE, ONCE, alice);
    let input = w.oidc_with(&a, alice, (APPROVE, ONCE), chal, digest);
    assert!(mismatch(w.book.decide(input).await));
    assert!(w.book.pending.get(a.id).is_some());
    assert!(w.book.lookup_grant(&key(&a), w.now()).is_none());
    let (stored, decisions) = w.stored(a.id).await;
    assert_eq!((stored.state, decisions.len()), (ApprovalState::Pending, 0));
    // The intended decision still goes through.
    let ok = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    assert!(matches!(ok, Ok(DecideOutcome::Approved { .. })));
}

// contract: APR-019
#[tokio::test]
async fn apr_019_challenge_limits() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Oidc).await;
    // A challenge past its expiry no longer completes anything (R36: its lifetime is capped).
    let digest = binding(a.id, a.grant_hash, APPROVE, ONCE, alice);
    let chal = w.challenge(&a, alice, APPROVE, ONCE, digest).await;
    let input = w.oidc_with(&a, alice, (APPROVE, ONCE), chal, digest);
    w.clock.advance(std::time::Duration::from_mins(11));
    let mut late = input.clone();
    late.now = w.now();
    assert!(matches!(
        w.book.decide(late).await,
        Err(BookError::BindingMismatch)
    ));
    // At most `max_open_challenges_per_principal` (3) waiting per principal; one is waiting.
    let max = w.book.deps.config.max_open_challenges_per_principal;
    for _ in 1..max {
        w.challenge(&a, alice, APPROVE, ONCE, digest).await;
    }
    let mut fourth = StepUpRepo::get(&*w.store, chal).await.unwrap().unwrap();
    fourth.id = fort_core::ChallengeId::from_ulid(crate::test_world::fresh_ulid());
    let refused = StepUpRepo::create(&*w.store, &fourth, max).await;
    assert!(refused.is_err());
    // A challenge completes one decision only: a replay finds nothing pending.
    let bob = w.user(2, Some(w.in_project())).await;
    let fresh = w.oidc(&a, bob, APPROVE, ONCE).await;
    assert!(w.book.decide(fresh.clone()).await.is_ok());
    assert!(matches!(
        w.book.decide(fresh).await,
        Err(BookError::NotPending(ApprovalState::Approved))
    ));
}

#[tokio::test]
async fn checks_refuse_in_order_before_the_store() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    // Check 5: run without `widen_allowed`; check 6: Slack on an OIDC-only ask.
    let narrow = w.open(1, false, StepUpRequirement::Oidc).await;
    let run = w.slack(&narrow, alice, APPROVE, GrantScope::Run);
    assert!(matches!(
        w.book.decide(run).await,
        Err(BookError::Ineligible(Ineligibility::WidenNotAllowed))
    ));
    let slack = w.slack(&narrow, alice, APPROVE, ONCE);
    assert!(matches!(
        w.book.decide(slack).await,
        Err(BookError::Ineligible(Ineligibility::NotHuman))
    ));
    // Check 6 holds for a deny too: a Slack user cannot decide an OIDC-only ask either way.
    let deny = w.slack(&narrow, alice, Decision::Deny, ONCE);
    assert!(matches!(
        w.book.decide(deny).await,
        Err(BookError::Ineligible(Ineligibility::NotHuman))
    ));
    // Check 3: a stop; check 1: not pending (check 2 is `apr_005_expiry_clock`).
    let a = w.open(2, false, StepUpRequirement::Any).await;
    w.stops.agents.lock().unwrap().insert(a.agent_id);
    let input = w.slack(&a, alice, APPROVE, ONCE);
    assert!(matches!(
        w.book.decide(input.clone()).await,
        Err(BookError::Stopped)
    ));
    w.stops.agents.lock().unwrap().clear();
    // `input.now` is advisory: a time at the expiry neither refuses nor stretches the grant.
    let mut future = input.clone();
    future.now = a.expires_at;
    assert!(w.book.decide(future).await.is_ok());
    let g = w.store.for_approval(a.id).await.unwrap().unwrap();
    assert_eq!(g.created_at, w.now());
    let again = w.book.decide(input).await;
    assert!(matches!(
        again,
        Err(BookError::NotPending(ApprovalState::Approved))
    ));
    // An approval of the probe project takes no human decision.
    let b = w.open(3, false, StepUpRequirement::Any).await;
    w.book.set_probe_project(Some(b.project_id));
    let probe = w.slack(&b, alice, APPROVE, ONCE);
    assert!(matches!(
        w.book.decide(probe).await,
        Err(BookError::Ineligible(Ineligibility::ProbeOnly))
    ));
}

#[tokio::test]
async fn decide_fails_closed_on_store_errors_and_before_rebuild() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    w.store.fail_next_write(fort_store::StoreError::Io);
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    assert!(matches!(got, Err(BookError::Store(_))));
    assert!(w.book.pending.get(a.id).is_some());
    assert!(w.book.lookup_grant(&key(&a), w.now()).is_none());
    w.book.set_ready(false);
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    assert!(matches!(got, Err(BookError::Internal)));
}

#[tokio::test]
async fn every_store_refusal_maps_to_its_error() {
    let w = World::new().await;
    let id = ApprovalId::from_ulid(Ulid::from_parts(1, 1));
    let cases = [
        (DecideRow::Expired, "Expired"),
        (DecideRow::Stopped, "Stopped"),
        (DecideRow::AlreadyDecided, "Ineligible(AlreadyDecided)"),
        (DecideRow::ChallengeMismatch, "BindingMismatch"),
        (DecideRow::NotProbe, "Ineligible(NotProbe)"),
        (DecideRow::ProbeOnly, "Ineligible(ProbeOnly)"),
        (DecideRow::PolicyApplyMoved, "Ineligible(AppliedBundle)"),
        (
            DecideRow::NotPending(ApprovalState::Denied),
            "NotPending(Denied)",
        ),
        (DecideRow::Denied, "Internal"),
    ];
    for (row, want) in cases {
        let land = Landing {
            pending: Arc::clone(&w.book.pending),
            grants: Arc::clone(&w.book.grants),
            declined: Arc::clone(&w.book.declined),
            publisher: w.book.publisher.clone(),
            cooldown: Duration::ZERO,
            notify: true,
        };
        assert_eq!(format!("{:?}", land.refusal(id, row)), want);
    }
}

// contract: APR-016
#[tokio::test]
async fn apr_016_supersede() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let old = w.open(1, true, StepUpRequirement::Any).await;
    let granted = w.open(2, true, StepUpRequirement::Any).await;
    let run = w.slack(&granted, alice, APPROVE, GrantScope::Run);
    let Ok(DecideOutcome::Approved { grant }) = w.book.decide(run).await else {
        panic!("not approved");
    };
    let mut next = w.ask(3, true, StepUpRequirement::Any);
    next.generation = Generation::new(2).unwrap();
    let OpenOutcome::Opened(new) = w.book.open_or_reuse(next, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    let gen2 = Generation::new(2).unwrap();
    w.book.supersede(w.agent, gen2, w.now()).await.unwrap();
    assert!(w.book.pending.get(old.id).is_none());
    assert!(
        w.book.pending.get(new).is_some(),
        "the new generation's approval stays"
    );
    assert!(w.book.lookup_grant(&key(&granted), w.now()).is_none());
    let (stored, _) = w.stored(old.id).await;
    assert_eq!(stored.state, ApprovalState::Refused);
    assert_eq!(stored.refusal_reason, Some(RefusalReason::Superseded));
    let stored_grant = w.store.for_approval(granted.id).await.unwrap().unwrap();
    assert_eq!(
        (stored_grant.id, stored_grant.revoked_reason),
        (grant, Some(RefusalReason::Superseded))
    );
    let refused = ApprovalEvent::Refused {
        id: old.id,
        reason: RefusalReason::Superseded,
    };
    assert!(w.notes.0.lock().unwrap().contains(&refused));
    // Removal refuses every generation.
    w.book.remove_agent(w.agent, w.now()).await.unwrap();
    let (stored, _) = w.stored(new).await;
    assert_eq!(stored.refusal_reason, Some(RefusalReason::AgentRemoved));
}

// contract: APR-016
#[tokio::test]
async fn apr_016_generation_listener_supersedes_in_the_background() {
    let w = World::new().await;
    let a = w.open(1, true, StepUpRequirement::Any).await;
    GenerationListener::superseded(&*w.book, w.agent, Generation::FIRST);
    // Out of memory at once; refused in the store shortly after.
    assert!(w.book.pending.get(a.id).is_none());
    for _ in 0..100 {
        let (stored, _) = w.stored(a.id).await;
        if stored.state == ApprovalState::Refused {
            assert_eq!(stored.refusal_reason, Some(RefusalReason::Superseded));
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("never refused in the store");
}

struct NoAsk;
impl crate::book::CurrentAsk for NoAsk {
    fn ask_options(
        &self,
        _: fort_core::AgentId,
        _: Generation,
        _: &fort_core::mcp::CanonicalCall,
    ) -> crate::book::CurrentAskResult {
        crate::book::CurrentAskResult::NoAsk
    }
}

// contract: APR-020
// contract: ENF-011
#[tokio::test]
async fn a_refusal_still_being_written_is_not_decidable() {
    // A rebase whose store write failed has taken the approval out of memory; the store still
    // says pending. A decision must not fall back to the store.
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    w.store.fail_next_write(fort_store::StoreError::Io);
    let r = w.book.rebase(&NoAsk, w.now()).await.unwrap();
    assert_eq!(r.refused, [a.id]);
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    assert!(matches!(
        got,
        Err(BookError::NotPending(ApprovalState::Refused))
    ));
    let (row, decisions) = w.stored(a.id).await;
    assert!(decisions.is_empty());
    assert_ne!(row.state, ApprovalState::Approved);
}

#[tokio::test]
async fn a_stale_input_time_does_not_revive_an_expired_approval() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let input = w.slack(&a, alice, APPROVE, ONCE);
    w.clock.advance(Duration::from_mins(16));
    assert!(matches!(
        w.book.decide(input).await,
        Err(BookError::Expired)
    ));
}
