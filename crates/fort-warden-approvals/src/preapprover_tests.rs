//! APR-003 and APR-022 for the human who pre-approved a widening apply (SPA-626, owner decision
//! "Bar it for now"): they are barred from deciding that agent's approvals exactly like the
//! apply's applier, in both rules, at decide time and in the quorum re-check.

use fort_core::approval::{Approval, Decision, GrantScope, VoidReason};
use fort_core::ledger::payload::{
    AuthorisedBy, AuthorisedKind, BundleApplied, BundleDiff, EntryBody, StepUpRecordMethod,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamId, Via};
use fort_core::policy_ir::StepUpRequirement;
use fort_core::runtime::ApplyId;
use fort_core::{ActorRef, BundleHash, EngineId, PrincipalId};

use crate::book::{BookError, DecideOutcome, Ineligibility, OpenOutcome};
use crate::test_world::{World, at};

const ONCE: GrantScope = GrantScope::Once;
const APPROVE: Decision = Decision::Approve;
const DENY: Decision = Decision::Deny;
const T0: i64 = 1_700_000_000_000;

/// A `bundle_applied` record of bundle `[b; 32]` that `pre` pre-approved.
fn preapproved(b: u8, pre: PrincipalId) -> LedgerDraft {
    let diff = BundleDiff {
        projects_added: vec![],
        projects_removed: vec![],
        agents_added: vec![],
        agents_changed: vec!["proj/worker".to_owned()],
        agents_removed: vec![],
        tools_added: vec![],
        tools_changed: vec![],
        tools_removed: vec![],
    };
    let body = EntryBody::BundleApplied(
        BundleApplied {
            bundle_hash: BundleHash::from_bytes([b; 32]),
            previous_bundle_hash: None,
            schema_version: 1,
            engine_id: EngineId::new("cedar@4.14.0").unwrap(),
            diff,
            authorised_by: Some(AuthorisedBy {
                kind: AuthorisedKind::Preapproval,
                principal: pre,
                method: StepUpRecordMethod::OidcDevice,
                idp_iss: None,
                auth_time: None,
                step_up_ref: format!("pre-{b}"),
            }),
        }
        .into(),
    );
    let actor = Actor::Principal {
        principal_id: PrincipalId::from_ulid(ulid::Ulid::from_parts(8, 8)),
        via: Via::Cli,
        display: None,
    };
    let stream = StreamId::new("system").unwrap();
    LedgerDraft::new(stream, at(T0), actor, None, body).unwrap()
}

/// Opens an approval on `call` asking for `need` approvers, with `opening` as the apply in
/// force when it opened.
async fn open(w: &World, call: u8, need: u8, b: u8, opening: ApplyId) -> Approval {
    let mut req = w.ask(call, true, StepUpRequirement::Any);
    req.required_approvals = need;
    req.bundle_hash = BundleHash::from_bytes([b; 32]);
    req.opening_apply = Some(opening);
    let OpenOutcome::Opened(id) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    (*w.book.pending.get(id).unwrap()).clone()
}

/// `who` deciding `a` is refused as an applier and leaves it pending, by Slack and by OIDC.
async fn barred(w: &World, a: &Approval, who: PrincipalId, decision: Decision) {
    for oidc in [false, true] {
        let input = if oidc {
            w.oidc(a, who, decision, ONCE).await
        } else {
            w.slack(a, who, decision, ONCE)
        };
        let got = w.book.decide(input).await;
        assert!(
            matches!(
                got,
                Err(BookError::Ineligible(Ineligibility::AppliedBundle))
            ),
            "{decision:?} oidc={oidc}: {got:?}"
        );
        assert!(w.book.pending.get(a.id).is_some(), "kept pending");
    }
}

// contract: APR-003 (rule a: the pre-approver of the agent's last rules change can neither
// approve nor deny its approvals; another eligible approver still can)
#[tokio::test]
async fn apr_003_preapprover_of_policy_apply_cannot_decide() {
    let w = World::new().await;
    let pre = w.user(1, Some(w.in_project())).await;
    let other = w.user(2, Some(w.in_project())).await;
    let robot = ActorRef::principal(w.service_account(3).await);
    let apply = w.apply_recorded(2, 2, &robot, preapproved(2, pre)).await;
    let a = open(&w, 1, 1, 2, apply).await;
    barred(&w, &a, pre, APPROVE).await;
    barred(&w, &a, pre, DENY).await;
    let got = w.book.decide(w.slack(&a, other, APPROVE, ONCE)).await;
    assert!(matches!(got, Ok(DecideOutcome::Approved { .. })), "{got:?}");
}

// contract: APR-003 (rule b: the pre-approver of the apply in force when the approval opened is
// barred even after someone else changed the agent's rules)
#[tokio::test]
async fn apr_003_preapprover_of_opening_apply_cannot_decide() {
    let w = World::new().await;
    let pre = w.user(1, Some(w.in_project())).await;
    let current = w.user(2, Some(w.in_project())).await;
    let other = w.user(3, Some(w.in_project())).await;
    let robot = ActorRef::principal(w.service_account(4).await);
    let opening = w.apply_recorded(2, 2, &robot, preapproved(2, pre)).await;
    w.apply_rules(3, 3, &ActorRef::principal(current)).await;
    let a = open(&w, 1, 1, 2, opening).await;
    barred(&w, &a, pre, APPROVE).await;
    barred(&w, &a, pre, DENY).await;
    let got = w.book.decide(w.slack(&a, other, DENY, ONCE)).await;
    assert!(matches!(got, Ok(DecideOutcome::Denied)), "{got:?}");
}

// contract: APR-022 (the quorum re-check voids the approve of someone who has since pre-approved
// a change to the agent's rules, and no grant is created on it)
#[tokio::test]
async fn apr_022_quorum_voids_a_preapprovers_approve() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let carol = w.user(3, Some(w.in_project())).await;
    let robot = ActorRef::principal(w.service_account(4).await);
    let opening = w.apply_rules(2, 2, &ActorRef::system()).await;
    let a = open(&w, 1, 2, 2, opening).await;
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    let one = DecideOutcome::Recorded { have: 1, need: 2 };
    assert_eq!(got.unwrap(), one);
    w.apply_recorded(3, 3, &robot, preapproved(3, alice)).await;
    let got = w.book.decide(w.slack(&a, bob, APPROVE, ONCE)).await;
    assert_eq!(got.unwrap(), one, "alice's approve no longer counts");
    let (_, d) = w.stored(a.id).await;
    let voids: Vec<_> = d
        .iter()
        .map(|d| (d.principal_id.unwrap(), d.voided.map(|v| v.1)))
        .collect();
    assert_eq!(
        voids,
        [(alice, Some(VoidReason::AppliedBundle)), (bob, None)]
    );
    let got = w.book.decide(w.slack(&a, carol, APPROVE, ONCE)).await;
    assert!(matches!(got, Ok(DecideOutcome::Approved { .. })), "{got:?}");
}

// contract: APR-003 (an apply with no pre-approval bars only its applier, as before: a person
// who pre-approved nothing decides)
#[tokio::test]
async fn apr_003_apply_without_preapproval_bars_only_its_applier() {
    let w = World::new().await;
    let applier = w.user(1, Some(w.in_project())).await;
    let other = w.user(2, Some(w.in_project())).await;
    let apply = w.apply_rules(2, 2, &ActorRef::principal(applier)).await;
    let a = open(&w, 1, 1, 2, apply).await;
    barred(&w, &a, applier, APPROVE).await;
    let got = w.book.decide(w.slack(&a, other, APPROVE, ONCE)).await;
    assert!(matches!(got, Ok(DecideOutcome::Approved { .. })), "{got:?}");
}

// contract: APR-003 (rule a′, SPA-636 owner decision 1A: a later apply that widens nothing does
// not lift the bar on whoever made or pre-approved the agent's last widening, whether they
// pre-approved it for a service account or applied it themselves)
#[tokio::test]
async fn apr_003_non_widening_apply_does_not_lift_preapprover_bar() {
    for own in [false, true] {
        let w = World::new().await;
        let alice = w.user(1, Some(w.in_project())).await;
        let carol = w.user(2, Some(w.in_project())).await;
        let robot = ActorRef::principal(w.service_account(3).await);
        let by = if own {
            ActorRef::principal(alice)
        } else {
            robot.clone()
        };
        w.apply_recorded(2, 2, &by, preapproved(2, alice)).await;
        let later = w.apply_rules(3, 3, &robot).await;
        let a = open(&w, 1, 1, 3, later).await;
        barred(&w, &a, alice, APPROVE).await;
        barred(&w, &a, alice, DENY).await;
        let got = w.book.decide(w.slack(&a, carol, APPROVE, ONCE)).await;
        assert!(
            matches!(got, Ok(DecideOutcome::Approved { .. })),
            "own={own}: {got:?}"
        );
    }
}

// contract: APR-003 (rule a′ moves only with another widening: once Bob's widening of the agent
// is its last, Alice, who made the earlier one, may decide again)
#[tokio::test]
async fn apr_003_a_later_widening_by_someone_else_moves_the_bar() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let robot = ActorRef::principal(w.service_account(3).await);
    w.apply_recorded(2, 2, &robot, preapproved(2, alice)).await;
    w.apply_recorded(3, 3, &robot, preapproved(3, bob)).await;
    let later = w.apply_rules(4, 4, &robot).await;
    let a = open(&w, 1, 1, 4, later).await;
    barred(&w, &a, bob, APPROVE).await;
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    assert!(matches!(got, Ok(DecideOutcome::Approved { .. })), "{got:?}");
}

// contract: APR-003 (an agent made before schema 13: the upgrade could not tell whether Alice's
// widening or Bob's later project-level one changed it, so it keeps both; each stays barred, and a
// third person decides)
#[tokio::test]
async fn apr_003_upgrade_keeps_every_possible_widener_barred() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let carol = w.user(4, Some(w.in_project())).await;
    let robot = ActorRef::principal(w.service_account(3).await);
    let alices = w.apply_recorded(2, 2, &robot, preapproved(2, alice)).await;
    w.apply_recorded(3, 3, &robot, preapproved(3, bob)).await;
    let later = w.apply_rules(4, 4, &robot).await;
    // The backfill's other widener of the agent: Alice's apply, beside Bob's as the last.
    w.store.set_legacy_wideners(w.agent, vec![alices]);
    let a = open(&w, 1, 1, 4, later).await;
    barred(&w, &a, alice, APPROVE).await;
    barred(&w, &a, bob, APPROVE).await;
    let got = w.book.decide(w.slack(&a, carol, APPROVE, ONCE)).await;
    assert!(matches!(got, Ok(DecideOutcome::Approved { .. })), "{got:?}");
}

// contract: APR-022 (the quorum re-check bars the last widener too: Alice approved first, then
// pre-approved a widening that a later non-widening apply followed; her approve is void)
#[tokio::test]
async fn apr_022_quorum_voids_the_last_wideners_approve() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let robot = ActorRef::principal(w.service_account(3).await);
    let opening = w.apply_rules(2, 2, &ActorRef::system()).await;
    let a = open(&w, 1, 2, 2, opening).await;
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    let one = DecideOutcome::Recorded { have: 1, need: 2 };
    assert_eq!(got.unwrap(), one);
    w.apply_recorded(3, 3, &robot, preapproved(3, alice)).await;
    w.apply_rules(4, 4, &robot).await;
    let got = w.book.decide(w.slack(&a, bob, APPROVE, ONCE)).await;
    assert_eq!(got.unwrap(), one, "alice's approve no longer counts");
    let (_, d) = w.stored(a.id).await;
    let alice_void = d
        .iter()
        .find(|d| d.principal_id == Some(alice))
        .and_then(|d| d.voided.map(|v| v.1));
    assert_eq!(alice_void, Some(VoidReason::AppliedBundle));
}

// contract: APR-003 (SPA-636, Codex P0 on #441, round 2: Alice pre-approved a widening through
// local account A before the upgrade, and root truthfully records her on account B while A stays
// unattested. B is barred, and so is every local account, until root records A; an OIDC user is
// not. Once A is recorded, the bar is A's person)
#[tokio::test]
async fn apr_003_an_unattested_barred_account_bars_every_local_decider() {
    let w = World::new().await;
    let (alice_a, _) = w.unattested_local_user(11, None).await;
    let (alice_b, b_epoch) = w.unattested_local_user(12, Some(w.in_project())).await;
    w.attest_local(alice_b, "alice@example.com").await;
    let (dave, dave_epoch) = w.local_user(13, Some(w.in_project())).await;
    let carol = w.user(4, Some(w.in_project())).await;
    let robot = ActorRef::principal(w.service_account(3).await);
    w.apply_recorded(2, 2, &robot, preapproved(2, alice_a))
        .await;
    let later = w.apply_rules(3, 3, &robot).await;
    let first = open(&w, 1, 1, 3, later).await;
    for (who, epoch) in [(alice_b, b_epoch), (dave, dave_epoch)] {
        let input = w.local(&first, who, epoch, (APPROVE, ONCE)).await;
        let got = w.book.decide(input).await;
        assert!(
            matches!(
                got,
                Err(BookError::Ineligible(Ineligibility::AppliedBundle))
            ),
            "{who}: {got:?}"
        );
    }
    let got = w.book.decide(w.slack(&first, carol, APPROVE, ONCE)).await;
    assert!(
        matches!(got, Ok(DecideOutcome::Approved { .. })),
        "OIDC: {got:?}"
    );
    w.attest_local(alice_a, "erin@example.com").await;
    let second = open(&w, 2, 1, 3, later).await;
    let input = w.local(&second, dave, dave_epoch, (APPROVE, ONCE)).await;
    let got = w.book.decide(input).await;
    assert!(matches!(got, Ok(DecideOutcome::Approved { .. })), "{got:?}");
}

// contract: APR-003 (coordinator decision on #441: a book that cannot read local persons refuses
// every local decider, barred account or not; an OIDC user still decides)
#[tokio::test]
async fn apr_003_a_book_without_local_accounts_refuses_local_deciders() {
    let w = World::without_local_accounts().await;
    let (dave, epoch) = w.local_user(13, Some(w.in_project())).await;
    let carol = w.user(4, Some(w.in_project())).await;
    let robot = ActorRef::principal(w.service_account(3).await);
    let later = w.apply_rules(3, 3, &robot).await;
    let a = open(&w, 1, 1, 3, later).await;
    let got = w
        .book
        .decide(w.local(&a, dave, epoch, (APPROVE, ONCE)).await)
        .await;
    assert!(
        matches!(
            got,
            Err(BookError::Ineligible(Ineligibility::AppliedBundle))
        ),
        "{got:?}"
    );
    let got = w.book.decide(w.slack(&a, carol, APPROVE, ONCE)).await;
    assert!(matches!(got, Ok(DecideOutcome::Approved { .. })), "{got:?}");
}
