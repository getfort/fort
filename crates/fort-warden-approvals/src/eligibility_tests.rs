//! APR-002/APR-003: RBAC and anti-self-approval through `ApprovalBook::decide`.

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{Approval, ApprovalState, Decision, GrantScope, RefusalReason};
use fort_core::identity::{AuthVia, Caller, CallerPrincipal, ProjectSet};
use fort_core::policy_ir::StepUpRequirement;
use fort_core::runtime::ApplyId;
use fort_core::{ActorRef, BundleHash, ProjectId};
use fort_store::repos::LedgerOutboxRepo;
use ulid::Ulid;

use crate::book::{BookError, DecideOutcome, Ineligibility, OpenOutcome};
use crate::test_world::World;

const ONCE: GrantScope = GrantScope::Once;
const APPROVE: Decision = Decision::Approve;

fn roomy() -> ApprovalsConfig {
    ApprovalsConfig {
        open_rate_per_agent_per_min: 1000,
        ..ApprovalsConfig::default()
    }
}

/// Opens an approval on call `call` that records bundle `[b; 32]`, made active by `apply`, as
/// in force when opened.
async fn open_under(w: &World, call: u8, b: u8, apply: ApplyId) -> Approval {
    let mut req = w.ask(call, true, StepUpRequirement::Any);
    req.bundle_hash = BundleHash::from_bytes([b; 32]);
    req.opening_apply = Some(apply);
    let OpenOutcome::Opened(id) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    (*w.book.pending.get(id).unwrap()).clone()
}

// contract: APR-002
// contract: APR-003
#[tokio::test]
async fn apr_rbac_self_approval_matrix() {
    let w = World::with(roomy()).await;
    let opener = w.user(1, Some(w.in_project())).await;
    let current = w.user(2, Some(w.in_project())).await;
    let approver = w.user(3, Some(w.in_project())).await;
    let other = ProjectSet::Some([ProjectId::from_ulid(Ulid::from_parts(9, 9))].into());
    let elsewhere = w.user(4, Some(other)).await;
    let viewer = w.user(5, None).await;
    let robot = w.service_account(6).await;
    let admin = w.user(7, Some(ProjectSet::All)).await;
    // Bundle 2, applied by `opener`, is in force when the approvals open; bundle 3, applied by
    // `current`, then changes the worker's rules, so it holds `agents.policy_apply_id`.
    let opening = w.apply_rules(2, 2, &ActorRef::principal(opener)).await;
    w.apply_rules(3, 3, &ActorRef::principal(current)).await;
    let cases = [
        (opener, Err(Ineligibility::AppliedBundle)),
        (current, Err(Ineligibility::AppliedBundle)),
        (approver, Ok(())),
        (elsewhere, Err(Ineligibility::NoPermission)),
        (viewer, Err(Ineligibility::NoPermission)),
        (robot, Err(Ineligibility::ServiceAccount)),
        (admin, Ok(())),
    ];
    let mut call = 0u8;
    for (who, want) in cases {
        for oidc in [false, true] {
            call += 1;
            let a = open_under(&w, call, 2, opening).await;
            let input = if oidc {
                w.oidc(&a, who, APPROVE, ONCE).await
            } else {
                w.slack(&a, who, APPROVE, ONCE)
            };
            let got = w.book.decide(input).await;
            match (&want, got) {
                (Ok(()), Ok(DecideOutcome::Approved { .. })) => {}
                (Err(why), Err(BookError::Ineligible(got))) if *why == got => {
                    assert!(
                        w.book.pending.get(a.id).is_some(),
                        "refusal kept it pending"
                    );
                }
                (want, got) => panic!("{who} oidc={oidc}: want {want:?}, got {got:?}"),
            }
        }
    }
}

// contract: APR-003
#[tokio::test]
async fn apr_003_rules_only_change_blocks_author() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let carol = w.user(3, Some(w.in_project())).await;
    // B2 only turns a rule from deny into ask; B3 is unrelated to the worker.
    w.apply_rules(2, 2, &ActorRef::principal(alice)).await;
    w.apply_unrelated(3, 3, &ActorRef::principal(bob)).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    assert_eq!(a.bundle_hash, BundleHash::from_bytes([3; 32]));
    for who in [alice, bob] {
        let got = w.book.decide(w.slack(&a, who, APPROVE, ONCE)).await;
        assert!(matches!(
            got,
            Err(BookError::Ineligible(Ineligibility::AppliedBundle))
        ));
    }
    let got = w.book.decide(w.slack(&a, carol, APPROVE, ONCE)).await;
    assert!(matches!(got, Ok(DecideOutcome::Approved { .. })));
}

// contract: APR-003
#[tokio::test]
async fn apr_003_reapplier_stays_blocked_after_an_unrelated_apply() {
    // Codex P1 on #55: Alice applies bundle 2; Bob re-applies it without changing the worker,
    // so `policy_apply_id` stays Alice's and the bundle's creator is Alice; the approval opens
    // under Bob's apply; Carol's unrelated apply then makes bundle 3 active.
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let bob = w.user(2, Some(w.in_project())).await;
    let carol = w.user(3, Some(w.in_project())).await;
    w.apply_rules(2, 2, &ActorRef::principal(alice)).await;
    let reapply = w.apply_unrelated(3, 2, &ActorRef::principal(bob)).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    assert_eq!(a.opening_apply, Some(reapply));
    w.apply_unrelated(4, 3, &ActorRef::principal(carol)).await;
    let refused = |r: Result<DecideOutcome, BookError>| {
        matches!(r, Err(BookError::Ineligible(Ineligibility::AppliedBundle)))
    };
    assert!(refused(
        w.book.decide(w.slack(&a, bob, APPROVE, ONCE)).await
    ));
    // After a restart the approval is reloaded from the store with its opening apply.
    w.book.rebuild(w.now()).await.unwrap();
    assert_eq!(
        w.book.pending.get(a.id).unwrap().opening_apply,
        Some(reapply)
    );
    assert!(refused(
        w.book.decide(w.slack(&a, bob, APPROVE, ONCE)).await
    ));
    assert!(refused(
        w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await
    ));
    // Carol applied neither the opening bundle nor the worker's last change.
    let ok = w.book.decide(w.slack(&a, carol, APPROVE, ONCE)).await;
    assert!(matches!(ok, Ok(DecideOutcome::Approved { .. })));
}

// contract: APR-003
// contract: ENF-011
#[tokio::test]
async fn an_approval_without_its_opening_apply_is_not_decidable() {
    let w = World::new().await;
    let alice = w.user(1, Some(w.in_project())).await;
    let mut req = w.ask(1, false, StepUpRequirement::Any);
    req.opening_apply = None;
    let OpenOutcome::Opened(id) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    let a = (*w.book.pending.get(id).unwrap()).clone();
    let got = w.book.decide(w.slack(&a, alice, APPROVE, ONCE)).await;
    assert!(matches!(got, Err(BookError::Internal)));
}

// contract: APR-003
// contract: APR-014
#[tokio::test]
async fn approvals_from_before_schema_2_are_refused_at_rebuild() {
    // An approval opened before `approvals.opening_apply` existed cannot be checked against
    // rule (b); the start-up rebuild refuses it so the retry opens a decidable one.
    let w = World::new().await;
    let mut req = w.ask(1, false, StepUpRequirement::Any);
    req.opening_apply = None;
    let OpenOutcome::Opened(old) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    w.book.rebuild(w.now()).await.unwrap();
    assert!(w.book.pending.get(old).is_none());
    let (row, _) = w.stored(old).await;
    assert_eq!(row.state, ApprovalState::Refused);
    assert_eq!(row.refusal_reason, Some(RefusalReason::PolicyChanged));
    let again = w
        .book
        .open_or_reuse(w.ask(1, false, StepUpRequirement::Any), w.now())
        .await;
    assert!(matches!(again, Ok(OpenOutcome::Opened(id)) if id != old));
}

// contract: APR-003
#[tokio::test]
async fn a_deny_whose_author_applies_while_it_is_written_is_refused() {
    // The apply commits after the deny's last check under the barrier: only the store's
    // re-check inside the decision's transaction can catch it.
    let w = std::sync::Arc::new(World::new().await);
    let bob = w.user(2, Some(w.in_project())).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let held = w.stall.arm();
    let input = w.slack(&a, bob, Decision::Deny, ONCE);
    let deny = {
        let w = std::sync::Arc::clone(&w);
        tokio::spawn(async move { w.book.decide(input).await })
    };
    held.entered.notified().await;
    w.apply_rules(9, 9, &ActorRef::principal(bob)).await;
    held.release.notify_one();
    let got = deny.await.unwrap();
    assert!(
        matches!(
            got,
            Err(BookError::Ineligible(Ineligibility::AppliedBundle))
        ),
        "{got:?}"
    );
    let (row, decisions) = w.stored(a.id).await;
    assert_eq!((row.state, decisions.len()), (ApprovalState::Pending, 0));
}

/// The caller an API session of `p` would carry.
fn caller(p: fort_core::PrincipalId, kind: fort_core::identity::PrincipalKind) -> Caller {
    Caller {
        principal: CallerPrincipal::Principal { id: p, kind },
        via: AuthVia::Oidc {
            issuer: crate::test_world::issuer(),
        },
        groups: Vec::new(),
        credential_expires_at: None,
    }
}

// contract: APR-002
// contract: APR-003
#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one walk through checks 1-10 in order"
)]
async fn precheck_runs_checks_in_order() {
    use fort_core::identity::PrincipalKind::{ServiceAccount, User};
    let w = World::with(roomy()).await;
    let approver = w.user(3, Some(w.in_project())).await;
    let author = w.user(1, Some(w.in_project())).await;
    let viewer = w.user(5, None).await;
    let robot = w.service_account(6).await;
    w.apply_rules(2, 2, &ActorRef::principal(author)).await;
    let a = w.open(1, false, StepUpRequirement::Any).await;
    let before = w.store.pending(500).await.unwrap();
    let pre = |who, kind, decision, scope| {
        let book = std::sync::Arc::clone(&w.book);
        async move {
            book.precheck(a.id, decision, scope, &caller(who, kind))
                .await
        }
    };
    let why = |r: Result<crate::PrecheckOk, BookError>| match r {
        Err(BookError::Ineligible(i)) => Some(i),
        Ok(_) => None,
        Err(e) => panic!("unexpected {e:?}"),
    };
    // Checks 5, 7, 8 and rule (a), each first among what fails.
    let run = GrantScope::Run;
    assert_eq!(
        why(pre(approver, User, APPROVE, run).await),
        Some(Ineligibility::WidenNotAllowed)
    );
    let deny_run = pre(approver, User, Decision::Deny, run).await;
    assert_eq!(why(deny_run), Some(Ineligibility::WidenNotAllowed));
    assert_eq!(
        why(pre(robot, ServiceAccount, APPROVE, ONCE).await),
        Some(Ineligibility::ServiceAccount)
    );
    assert_eq!(
        why(pre(robot, User, APPROVE, ONCE).await),
        Some(Ineligibility::ServiceAccount)
    );
    assert_eq!(
        why(pre(viewer, User, APPROVE, ONCE).await),
        Some(Ineligibility::NoPermission)
    );
    assert_eq!(
        why(pre(author, User, APPROVE, ONCE).await),
        Some(Ineligibility::AppliedBundle)
    );
    let ok = pre(approver, User, APPROVE, ONCE).await.unwrap();
    assert_eq!(ok.approval.id, a.id);
    // Break-glass never decides.
    let glass = Caller {
        principal: CallerPrincipal::BreakGlass,
        ..caller(approver, User)
    };
    let got = w.book.precheck(a.id, APPROVE, ONCE, &glass).await;
    assert_eq!(why(got), Some(Ineligibility::ServiceAccount));
    // Check 3 (a stop) answers before the caller is looked at; then check 2 (expiry).
    w.stops.agents.lock().unwrap().insert(a.agent_id);
    assert!(matches!(
        pre(viewer, User, APPROVE, ONCE).await,
        Err(BookError::Stopped)
    ));
    w.stops.agents.lock().unwrap().clear();
    w.clock.advance(std::time::Duration::from_hours(24));
    assert!(matches!(
        pre(viewer, User, APPROVE, ONCE).await,
        Err(BookError::Expired)
    ));
    // Check 1: an unknown approval.
    let unknown = fort_core::ApprovalId::from_ulid(Ulid::from_parts(7, 7));
    let got = w
        .book
        .precheck(unknown, APPROVE, ONCE, &caller(approver, User))
        .await;
    assert!(matches!(got, Err(BookError::Store(_))));
    // Nothing was written.
    assert_eq!(w.store.pending(500).await.unwrap(), before);
    assert_eq!(w.stored(a.id).await.1, vec![]);
}

#[test]
fn auth_014_local_proof_gives_a_local_caller() {
    // contract: AUTH-014, AUTH-017
    use fort_core::approval::{BindingDigest, ChallengeId, StepUpMethod};
    use fort_core::identity::{AuthVia, CallerPrincipal, PrincipalKind};
    use fort_core::local_auth::CredentialEpoch;
    use fort_core::stepup::{StepUpEvidence, StepUpProof};
    let mut proof = StepUpProof {
        challenge: Some(ChallengeId::from_ulid(Ulid(1))),
        method: StepUpMethod::LocalPassword,
        principal: fort_core::PrincipalId::from_ulid(Ulid(2)),
        binding_digest: BindingDigest::from_bytes([1; 32]),
        verified_at: fort_core::TimestampMs::from_millis(1),
        auth_time: None,
        groups: Vec::new(),
        evidence: StepUpEvidence::LocalPassword {
            credential_epoch: CredentialEpoch::new(7).unwrap(),
        },
    };
    assert!(proof.is_consistent());
    let c = super::caller_of(&proof).unwrap();
    // A local user at the proof's epoch, with no groups and no credential expiry: never an
    // OIDC user (design/18 §4).
    assert!(matches!(
        c.principal,
        CallerPrincipal::Principal {
            kind: PrincipalKind::LocalUser,
            ..
        }
    ));
    assert!(matches!(
        c.via,
        AuthVia::LocalSession { credential_epoch, .. } if credential_epoch.get() == 7
    ));
    assert!(c.groups.is_empty() && c.credential_expires_at.is_none());
    // Without a challenge there is nothing to stand in for the session: denied.
    proof.challenge = None;
    assert!(matches!(
        super::caller_of(&proof),
        Err(BookError::Ineligible(Ineligibility::NoPermission))
    ));
}
