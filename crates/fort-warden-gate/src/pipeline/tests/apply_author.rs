//! An approval the gate opens records the apply that made its bundle active, so that apply's
//! author cannot decide it (APR-003 rule b); a bundle swap waits for an open in flight, so no
//! approval opens across one (design/03 §3.10.1).

use std::future::poll_fn;
use std::sync::{Arc, Mutex};
use std::task::Poll;

use async_trait::async_trait;
use fort_core::approval::{ApprovalState, Decision, GrantScope, GrantState};
use fort_core::gate::{GateDecision, GateRegistry, ToolCallGate};
use fort_core::identity::{AuthVia, Caller, CallerPrincipal, IssuerName, PrincipalKind};
use fort_core::ledger::payload::AgentChange;
use fort_core::reason::codes;
use fort_core::runtime::ApplyId;
use fort_core::signal::{DecisionContext, Signal, SignalId, SignalOutcome};
use fort_core::{ActorRef, PrincipalId};
use fort_store::repos::{ApprovalRepo, GrantRepo};
use fort_warden_approvals::{BookError, DecideOutcome, Ineligibility};
use fort_warden_policy::ReferenceEngine;
use ulid::Ulid;

use super::book::{self, slack_input};
use super::grants::restart_rule;
use super::support::{World, hash, post, restart};
use crate::state::{Gate, LoadedBundle};
use crate::test_support::{AllowDecide, apply_id, ids_of, sre};

fn caller(p: PrincipalId) -> Caller {
    Caller {
        principal: CallerPrincipal::Principal {
            id: p,
            kind: PrincipalKind::User,
        },
        via: AuthVia::Oidc {
            issuer: "idp".parse::<IssuerName>().unwrap(),
        },
        groups: Vec::new(),
        credential_expires_at: None,
    }
}

fn apply(n: u128) -> ApplyId {
    ApplyId::from_ulid(Ulid::from_parts(8, n))
}

fn ineligible(r: Result<impl std::fmt::Debug, BookError>) -> Ineligibility {
    match r {
        Err(BookError::Ineligible(why)) => why,
        other => panic!("not ineligible: {other:?}"),
    }
}

// contract: APR-003 (rule b, through an approval the gate opened: B made the last change to the
// agent, then A made an unrelated apply active, so only rule b can bind A)
#[tokio::test]
async fn apr_003_gate_opened_approval_binds_the_applier() {
    let w = World::build_with(Vec::new(), |_| {}, Arc::new(AllowDecide)).await;
    let (b, a, c) = (
        book::user(&w.store, 2).await,
        book::user(&w.store, 3).await,
        book::user(&w.store, 4).await,
    );
    // B changes the agent's rules: rule a binds B (`agents.policy_apply_id` is B's apply).
    let (bundle_b, apply_b) = (restart_rule(0xb1, |_| {}), apply(2));
    book::apply_by(
        &w.store,
        apply_b,
        bundle_b.bundle_hash,
        Some(AgentChange::Changed),
        ActorRef::principal(b),
    )
    .await;
    w.gate
        .load_bundle(bundle_b.bundle_hash, apply_b, bundle_b, ids_of(&sre()))
        .await
        .unwrap();
    // A makes an unrelated apply active (the agent's rows are unchanged): rule a still names B.
    let (bundle_a, apply_a) = (restart_rule(0xa1, |_| {}), apply(3));
    book::apply_by(
        &w.store,
        apply_a,
        bundle_a.bundle_hash,
        None,
        ActorRef::principal(a),
    )
    .await;
    w.gate
        .load_bundle(
            bundle_a.bundle_hash,
            apply_a,
            Arc::clone(&bundle_a),
            ids_of(&sre()),
        )
        .await
        .unwrap();
    // The gate opens the approval, under A's bundle and apply.
    let id = w.ask(post(1, &restart("api"))).await;
    let stored = w.approval(id).await;
    assert_eq!(
        (stored.bundle_hash, stored.opening_apply),
        (bundle_a.bundle_hash, Some(apply_a))
    );
    let book = &w.gate.deps().book;
    // Before anyone decides, the pre-sign-in check agrees: A and B may not, C may.
    let precheck = |p| async move {
        book.precheck(id, Decision::Approve, GrantScope::Once, &caller(p))
            .await
    };
    assert_eq!(ineligible(precheck(a).await), Ineligibility::AppliedBundle);
    assert_eq!(ineligible(precheck(b).await), Ineligibility::AppliedBundle);
    precheck(c).await.unwrap();
    // Real decisions: A (rule b) and B (rule a) are refused and leave nothing behind.
    for who in [a, b] {
        let input = slack_input(&stored, who, Decision::Approve, GrantScope::Once);
        assert_eq!(
            ineligible(book.decide(input).await),
            Ineligibility::AppliedBundle
        );
    }
    let (row, decisions) = ApprovalRepo::get(&*w.store, id).await.unwrap().unwrap();
    assert_eq!((row.state, decisions.len()), (ApprovalState::Pending, 0));
    assert!(w.store.for_approval(id).await.unwrap().is_none());
    // An independent principal's approval creates the grant.
    let input = slack_input(&stored, c, Decision::Approve, GrantScope::Once);
    let Ok(DecideOutcome::Approved { grant }) = book.decide(input).await else {
        panic!("C's approval was not accepted");
    };
    assert_eq!(w.approval(id).await.state, ApprovalState::Approved);
    let g = w.store.for_approval(id).await.unwrap().unwrap();
    assert_eq!((g.id, g.state), (grant, GrantState::Active));
}

// contract: ENF-023 (design/03 §3.10.1: a bundle swap waits for a decision's approval open, so no
// approval opens across a swap)
#[tokio::test]
async fn enf_023_swap_waits_for_an_open_in_flight() {
    let w = World::build(Vec::new(), |c| {
        c.store_timeout = std::time::Duration::from_secs(5);
        c.deadline = std::time::Duration::from_secs(10);
    })
    .await;
    let old = hash();
    // A call's approval open is written, then held inside the decision's swap read guard.
    let release = w.approvals.stall_open();
    let gate = w.gate.clone();
    let call = tokio::spawn(async move { gate.evaluate(post(1, &restart("api"))).await });
    w.approvals.entered.notified().await;
    assert!(
        w.gate.state.swap.try_write().is_err(),
        "the read guard is held"
    );
    // A swap to another bundle cannot finish while it is.
    let (ir2, id2) = (restart_rule(0xc2, |_| {}), apply(5));
    let new = ir2.bundle_hash;
    book::apply(&w.store, id2, new, AgentChange::Changed).await;
    let gate = w.gate.clone();
    let mut load = Box::pin(async move { gate.load_bundle(new, id2, ir2, ids_of(&sre())).await });
    for _ in 0..64 {
        let polled = poll_fn(|cx| Poll::Ready(load.as_mut().poll(cx))).await;
        assert!(
            polled.is_pending(),
            "the swap finished with an open in flight"
        );
        assert_eq!(w.gate.active().map(|a| a.0), Some(old));
        tokio::task::yield_now().await;
    }
    // Released, the open finishes under the old bundle and only then the swap goes through.
    release.notify_one();
    let GateDecision::Ask { approval } = call.await.unwrap() else {
        panic!("the call did not ask");
    };
    load.await.unwrap();
    assert_eq!(w.gate.active().map(|a| a.0), Some(new));
    let stored = w.approval(approval).await;
    assert_eq!(
        (stored.bundle_hash, stored.opening_apply),
        (old, Some(apply_id()))
    );
}

/// Replaces the active bundle, without the swap lock, the first time it assesses a request: the
/// request's snapshot is stale by the time its approval would open.
struct SwapSignal {
    gate: Mutex<Option<Gate>>,
    next: Arc<LoadedBundle>,
}

#[async_trait]
impl Signal for SwapSignal {
    fn id(&self) -> SignalId {
        SignalId::new("swap").unwrap()
    }
    async fn assess(&self, _: &DecisionContext) -> SignalOutcome {
        if let Some(gate) = self.gate.lock().unwrap().take() {
            gate.state.active.store(Some(Arc::clone(&self.next)));
        }
        SignalOutcome::None
    }
}

// contract: ENF-023
// A defensive test: the swap lock (above) keeps a snapshot current for a whole decision, so this
// forces the fallback in `grant::settle` (a snapshot that is no longer the active bundle opens
// nothing and answers `arc_fail_store`) by breaking the lock's promise.
#[tokio::test]
async fn defensive_stale_snapshot_open_is_denied() {
    let (ir2, id2) = (restart_rule(0xd2, |_| {}), apply(7));
    let next = LoadedBundle::build(
        &ReferenceEngine,
        ir2.bundle_hash,
        Some(id2),
        ir2,
        &ids_of(&sre()),
    )
    .unwrap();
    let signal = Arc::new(SwapSignal {
        gate: Mutex::new(None),
        next: Arc::new(next),
    });
    let w = World::build(vec![Arc::clone(&signal) as Arc<dyn Signal>], |_| {}).await;
    *signal.gate.lock().unwrap() = Some(w.gate.clone());
    let answer = w.eval(post(1, &restart("api"))).await;
    assert_eq!(answer, codes::FAIL_STORE.as_str());
    assert!(w.approvals().await.is_empty(), "nothing was opened");
    assert!(signal.gate.lock().unwrap().is_none(), "the signal ran");
}
