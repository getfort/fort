use std::sync::Arc;
use std::time::Duration;

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{ApprovalState, GrantKey};
use fort_core::identity::{GroupKey, IssuerUrl};
use fort_core::ledger::LedgerDraft;
use fort_core::ledger::payload::EntryKind;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{ActorRef, EngineId};
use fort_store::repos::{GrantRepo, IdentityRepo, LedgerOutboxRepo};
use fort_store::types::UserSeen;

use super::*;
use crate::book::{DecideOutcome, OpenOutcome};
use crate::decide::human_unit;
use crate::eligibility::Eligible;
use crate::test_world::World;

const ONCE: GrantScope = GrantScope::Once;
const RUN: GrantScope = GrantScope::Run;
const APPROVE: Decision = Decision::Approve;
const DENY: Decision = Decision::Deny;
const ANY: StepUpRequirement = StepUpRequirement::Any;

/// Opens an approval for `call` whose rule asks for `need` approvers.
async fn open(w: &World, call: u8, need: u8) -> Approval {
    let mut req = w.ask(call, true, ANY);
    req.required_approvals = need;
    let OpenOutcome::Opened(id) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    (*w.book.pending.get(id).unwrap()).clone()
}

fn key(a: &Approval) -> GrantKey {
    GrantKey {
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
    }
}

/// The kinds of the approval and decision entries in the outbox, oldest first.
async fn kinds(w: &World) -> Vec<EntryKind> {
    let decided = |k: &EntryKind| {
        matches!(
            k,
            EntryKind::ApprovalDecided
                | EntryKind::ApprovalDecisionRecorded
                | EntryKind::ApprovalDecisionVoided
                | EntryKind::GrantCreated
        )
    };
    let items = w.store.pending(1000).await.unwrap();
    items
        .iter()
        .map(|i| i.draft.kind())
        .filter(decided)
        .collect()
}

/// The approval's decisions: who, and the void reason if voided.
async fn decisions(w: &World, a: &Approval) -> Vec<(PrincipalId, Option<VoidReason>)> {
    let (_, d) = w.stored(a.id).await;
    d.iter()
        .map(|d| (d.principal_id.unwrap(), d.voided.map(|v| v.1)))
        .collect()
}

fn recorded(have: u8, need: u8) -> DecideOutcome {
    DecideOutcome::Recorded { have, need }
}

fn why<T>(got: &Result<T, BookError>) -> Option<Ineligibility> {
    match got {
        Err(BookError::Ineligible(i)) => Some(*i),
        _ => None,
    }
}

// contract: APR-021
#[tokio::test]
async fn apr_021_distinct_approvers() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let a = open(&w, 1, 2).await;
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    assert_eq!(got.unwrap(), recorded(1, 2));
    // Pending, no grant, and only the below-quorum entry written.
    assert!(w.book.pending.get(a.id).is_some());
    assert_eq!(w.book.lookup_grant(&key(&a), w.now()), None);
    assert_eq!(kinds(&w).await, [EntryKind::ApprovalDecisionRecorded]);
    // Alice again, by the other channel: refused, nothing written.
    let again = w.book.decide(w.oidc(&a, alice, APPROVE, ONCE).await).await;
    assert_eq!(why(&again), Some(Ineligibility::AlreadyDecided));
    assert_eq!(decisions(&w, &a).await, [(alice, None)]);
    assert_eq!(kinds(&w).await, [EntryKind::ApprovalDecisionRecorded]);
    // Bob reaches the quorum: one grant, `approval_decided` and `grant_created`.
    let Ok(DecideOutcome::Approved { grant }) =
        w.book.decide(w.slack(&a, bob, APPROVE, ONCE)).await
    else {
        panic!("not approved");
    };
    assert_eq!(w.book.lookup_grant(&key(&a), w.now()).unwrap().id, grant);
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Approved);
    let want = [
        EntryKind::ApprovalDecisionRecorded,
        EntryKind::ApprovalDecided,
        EntryKind::GrantCreated,
    ];
    assert_eq!(kinds(&w).await, want);
}

// contract: APR-022
// contract: APR-002
// contract: APR-003
// contract: APR-011
#[tokio::test]
async fn apr_022_each_decider_checked() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let eve = w.user(5, Some(w.in_project())).await;
    let frank = w.user(6, None).await;
    let bob = w.user(2, Some(w.in_project())).await;
    // Eve makes the bundle active that the approval opens under (rule b).
    w.apply_unrelated(2, 2, &ActorRef::principal(eve)).await;
    let a = open(&w, 1, 2).await;
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    assert_eq!(got.unwrap(), recorded(1, 2));
    let by_eve = w.book.decide(w.slack(&a, eve, APPROVE, ONCE)).await;
    assert_eq!(why(&by_eve), Some(Ineligibility::AppliedBundle));
    let by_frank = w.book.decide(w.slack(&a, frank, APPROVE, ONCE)).await;
    assert_eq!(why(&by_frank), Some(Ineligibility::NoPermission));
    // Bob presenting the binding Alice's step-up proved.
    let mut borrowed = w.slack(&a, bob, APPROVE, ONCE);
    let alices = w.slack(&a, alice, APPROVE, ONCE);
    borrowed.proof.binding_digest = alices.proof.binding_digest;
    borrowed.expected = alices.expected;
    let got = w.book.decide(borrowed).await;
    assert!(matches!(got, Err(BookError::BindingMismatch)), "{got:?}");
    // Alice's approve is the only one, still counting.
    assert_eq!(decisions(&w, &a).await, [(alice, None)]);
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Pending);
}

/// What makes Alice's earlier approve stop counting.
#[derive(Clone, Copy, Debug)]
enum Lapse {
    Disabled,
    Unbound,
    AppliedRules,
}

// contract: APR-022
#[tokio::test]
async fn apr_022_stale_approver_revalidated() {
    for (lapse, reason) in [
        (Lapse::Disabled, VoidReason::Disabled),
        (Lapse::Unbound, VoidReason::NoPermission),
        (Lapse::AppliedRules, VoidReason::AppliedBundle),
    ] {
        let w = World::new().await;
        let alice = w.user(1, Some(w.in_project())).await;
        let bob = w.user(2, Some(w.in_project())).await;
        let carol = w.user(3, Some(w.in_project())).await;
        let a = open(&w, 1, 2).await;
        let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
        assert_eq!(got.unwrap(), recorded(1, 2), "{lapse:?}");
        match lapse {
            Lapse::Disabled => w.disable(alice).await,
            Lapse::Unbound => drop(w.perms.0.lock().unwrap().remove(&alice)),
            // The agent's last rules change, which a rebase would keep (rule a).
            Lapse::AppliedRules => drop(w.apply_rules(2, 2, &ActorRef::principal(alice)).await),
        }
        let got = w.book.decide(w.slack(&a, bob, APPROVE, ONCE)).await;
        assert_eq!(got.unwrap(), recorded(1, 2), "{lapse:?}");
        let want = [(alice, Some(reason)), (bob, None)];
        assert_eq!(decisions(&w, &a).await, want, "{lapse:?}");
        assert_eq!(w.book.lookup_grant(&key(&a), w.now()), None);
        // The store wrote the void; the book supplied none (see `led_006_book_supplies_no_void`).
        let voided = kinds(&w).await;
        let n = voided
            .iter()
            .filter(|k| **k == EntryKind::ApprovalDecisionVoided);
        assert_eq!(n.count(), 1, "{lapse:?}");
        let got = w.book.decide(w.slack(&a, carol, APPROVE, ONCE)).await;
        assert!(
            matches!(got, Ok(DecideOutcome::Approved { .. })),
            "{lapse:?}"
        );
    }
}

// contract: APR-022
#[tokio::test]
async fn apr_022_stale_groups_bound() {
    let max_age = Duration::from_mins(5);
    for (after, counts) in [
        (Duration::from_secs(299), true),
        (Duration::from_secs(301), false),
    ] {
        let w = World::build(ApprovalsConfig::default(), max_age).await;
        let issuer = IssuerUrl::new("https://idp.example.com").unwrap();
        let sre = GroupKey::new(issuer, "sre").unwrap();
        w.perms
            .2
            .lock()
            .unwrap()
            .insert(sre.clone(), w.in_project());
        // Alice holds `approvals:decide` only through `sre`, observed now.
        let alice = w.user(1, None).await;
        let seen = UserSeen {
            at: w.now(),
            groups: Some(vec![sre.clone()]),
        };
        IdentityRepo::touch_user(&*w.store, &alice, &seen)
            .await
            .unwrap();
        let bob = w.user(2, Some(w.in_project())).await;
        let a = open(&w, 1, 2).await;
        let mut input = w.slack(&a, alice, APPROVE, ONCE);
        input.proof.groups = vec![sre];
        assert_eq!(w.book.decide(input).await.unwrap(), recorded(1, 2));
        w.clock.advance(after);
        let got = w
            .book
            .decide(w.slack(&a, bob, APPROVE, ONCE))
            .await
            .unwrap();
        if counts {
            assert!(matches!(got, DecideOutcome::Approved { .. }), "{got:?}");
            assert_eq!(decisions(&w, &a).await, [(alice, None), (bob, None)]);
        } else {
            // Stale groups are left out, so only direct bindings count, and Alice has none.
            assert_eq!(got, recorded(1, 2));
            let want = [(alice, Some(VoidReason::NoPermission)), (bob, None)];
            assert_eq!(decisions(&w, &a).await, want);
            assert!(w.book.pending.get(a.id).is_some());
        }
    }
}

// contract: APR-023
// contract: APR-005
#[tokio::test]
async fn apr_023_no_grant_below_quorum() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let a = open(&w, 1, 2).await;
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    assert_eq!(got.unwrap(), recorded(1, 2));
    // No grant for the gate, and the agent's retry gets the same approval.
    assert_eq!(w.book.lookup_grant(&key(&a), w.now()), None);
    assert!(w.store.for_approval(a.id).await.unwrap().is_none());
    let mut retry = w.ask(1, true, ANY);
    retry.required_approvals = 2;
    let again = w.book.open_or_reuse(retry, w.now()).await.unwrap();
    assert_eq!(again, OpenOutcome::Reused(a.id));
    // Alice fixed the scope: Bob's `run` is refused before a step-up and at decision time.
    let caller = Caller {
        principal: CallerPrincipal::Principal {
            id: bob,
            kind: PrincipalKind::User,
        },
        via: AuthVia::Oidc {
            issuer: crate::test_world::issuer(),
        },
        groups: Vec::new(),
        credential_expires_at: None,
    };
    let pre = w.book.precheck(a.id, APPROVE, RUN, &caller).await;
    assert_eq!(why(&pre), Some(Ineligibility::ScopeMismatch));
    let got = w.book.decide(w.slack(&a, bob, APPROVE, RUN)).await;
    assert_eq!(why(&got), Some(Ineligibility::ScopeMismatch));
    assert_eq!(decisions(&w, &a).await, [(alice, None)]);
    // A recorded approve never extends the approval: it expires at its original time.
    let (stored, _) = w.stored(a.id).await;
    assert_eq!(stored.expires_at, a.expires_at);
    w.clock
        .advance(a.expires_at.duration_since(w.now()).unwrap());
    let swept = w.book.sweep(w.now()).await.unwrap();
    assert_eq!(swept.expired, [a.id]);
    let (stored, decided) = w.stored(a.id).await;
    assert_eq!((stored.state, decided.len()), (ApprovalState::Expired, 1));
}

// contract: APR-024
// contract: ENF-018
#[tokio::test]
async fn apr_024_one_deny_ends_quorum() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let a = open(&w, 1, 3).await;
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    assert_eq!(got.unwrap(), recorded(1, 3));
    let got = w.book.decide(w.slack(&a, bob, DENY, ONCE)).await;
    assert!(matches!(got, Ok(DecideOutcome::Denied)), "{got:?}");
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Denied);
    assert!(w.store.for_approval(a.id).await.unwrap().is_none());
    assert!(w.book.pending.get(a.id).is_none());
    assert_eq!(w.book.declined(&key(&a), w.now()), Some(a.id));
}

// contract: APR-021
#[tokio::test]
async fn apr_quorum_floor_raises() {
    let cfg = ApprovalsConfig {
        required_approvals: 2,
        ..ApprovalsConfig::default()
    };
    let w = World::with(cfg).await;
    // R114: the larger of the rule's quorum and the floor.
    assert_eq!(open(&w, 1, 1).await.required_approvals, 2);
    assert_eq!(open(&w, 2, 3).await.required_approvals, 3);
    // R113: a `fort-probe` approval needs one, whatever the floor.
    let (probe, bundle) = w.probe_agent().await;
    w.book.set_probe_project(Some(probe.project_id));
    let mut req = w.ask(3, true, ANY);
    (req.project_id, req.agent_id, req.bundle_hash) = (probe.project_id, probe.id, bundle);
    req.opening_apply = None;
    req.origin.sandbox_id = fort_core::SandboxId::new("sbx-2").unwrap();
    req.required_approvals = 3;
    let OpenOutcome::Opened(id) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    assert_eq!(w.book.pending.get(id).unwrap().required_approvals, 1);
}

// contract: LED-006
// contract: APR-022
#[tokio::test]
async fn led_006_book_supplies_no_void() {
    // R116: only the store writes `approval_decision_voided`; no unit the book builds carries one,
    // below or at the quorum, approve or deny.
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    for need in [1, 2] {
        let a = Arc::new(open(&w, need, need).await);
        for (decision, scope) in [(APPROVE, ONCE), (DENY, ONCE)] {
            let eligible = Eligible {
                expected_policy_apply: None,
                engine_id: EngineId::new("cedar@4.14.0").unwrap(),
                decided: Vec::new(),
            };
            let input = w.slack(&a, alice, decision, scope);
            let build = human_unit(Arc::clone(&a), input, eligible);
            let unit = build(w.now(), &w.book.deps.config).unwrap();
            let kinds: Vec<_> = unit.outbox.iter().map(LedgerDraft::kind).collect();
            assert!(
                !kinds.contains(&EntryKind::ApprovalDecisionVoided),
                "{need} {decision}: {kinds:?}"
            );
            assert!(unit.void.is_empty());
        }
    }
}
