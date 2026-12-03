//! The book with local (password) deciders (M25c, design/18 §4): eligibility, binding, the
//! OIDC-only refusal, the epoch checks and mixed quorums. The proofs come from the test world;
//! the password check itself is `fort-authn`'s.

use fort_core::approval::{Approval, ApprovalState, Decision, GrantScope, VoidReason};
use fort_core::identity::{AuthVia, Caller, CallerPrincipal, PrincipalKind};
use fort_core::local_auth::LocalSessionId;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{ActorRef, PrincipalId};
use fort_store::repos::{GrantRepo as _, StepUpRepo};

use crate::book::{BookError, DecideOutcome, DecisionInput, Ineligibility, OpenOutcome};
use crate::test_world::World;

const ONCE: GrantScope = GrantScope::Once;
const APPROVE: Decision = Decision::Approve;
const DENY: Decision = Decision::Deny;
const ANY: StepUpRequirement = StepUpRequirement::Any;

async fn open(w: &World, call: u8, need: u8, step_up: StepUpRequirement) -> Approval {
    let mut req = w.ask(call, true, step_up);
    req.required_approvals = need;
    let OpenOutcome::Opened(id) = w.book.open_or_reuse(req, w.now()).await.unwrap() else {
        panic!("not opened");
    };
    (*w.book.pending.get(id).unwrap()).clone()
}

fn why<T>(got: &Result<T, BookError>) -> Option<Ineligibility> {
    match got {
        Err(BookError::Ineligible(i)) => Some(*i),
        _ => None,
    }
}

/// The caller a signed-in local person has through the console.
fn session(p: PrincipalId, epoch: fort_core::local_auth::CredentialEpoch) -> Caller {
    Caller {
        principal: CallerPrincipal::Principal {
            id: p,
            kind: PrincipalKind::LocalUser,
        },
        via: AuthVia::LocalSession {
            session: LocalSessionId::from_ulid(ulid::Ulid::from_parts(9, 9)),
            credential_epoch: epoch,
        },
        groups: Vec::new(),
        credential_expires_at: None,
    }
}

// contract: APR-001, AUTH-014
#[tokio::test]
async fn apr_001_local_precheck_and_decision() {
    let w = World::new().await;
    let (lu, epoch) = w.local_user(1, Some(w.in_project())).await;
    let a = open(&w, 1, 1, ANY).await;
    let ok = w
        .book
        .precheck(a.id, APPROVE, ONCE, &session(lu, epoch))
        .await;
    assert!(ok.is_ok());
    let input = w.local(&a, lu, epoch, (APPROVE, ONCE)).await;
    let got = w.book.decide(input).await.unwrap();
    assert!(matches!(got, DecideOutcome::Approved { .. }));
    let (stored, rows) = w.stored(a.id).await;
    assert_eq!(stored.state, ApprovalState::Approved);
    assert_eq!(rows[0].via, fort_core::approval::StepUpVia::LocalPassword);
    assert!(rows[0].step_up_ref.starts_with("local_password:"));
}

// contract: APR-020, AUTH-014
#[tokio::test]
async fn apr_020_local_refused_when_oidc_required() {
    let w = World::new().await;
    let (lu, epoch) = w.local_user(1, Some(w.in_project())).await;
    let a = open(&w, 1, 1, StepUpRequirement::Oidc).await;
    let pre = w
        .book
        .precheck(a.id, APPROVE, ONCE, &session(lu, epoch))
        .await;
    assert_eq!(why(&pre), Some(Ineligibility::NotHuman));
    // The store refuses a local challenge on an OIDC-only approval too (a second layer).
    let made = w.try_local(&a, lu, epoch, (APPROVE, ONCE)).await;
    assert!(matches!(
        made,
        Err(fort_store::StoreError::Constraint("local_challenge"))
    ));
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Pending);
}

// contract: APR-002
#[tokio::test]
async fn apr_002_local_permission_removed() {
    let w = World::new().await;
    let (lu, epoch) = w.local_user(1, Some(w.in_project())).await;
    let a = open(&w, 1, 1, ANY).await;
    let input = w.local(&a, lu, epoch, (APPROVE, ONCE)).await;
    w.perms.0.lock().unwrap().remove(&lu);
    let got = w.book.decide(input).await;
    assert_eq!(why(&got), Some(Ineligibility::NoPermission));
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Pending);
    assert!(w.book.lookup_grant(&grant_key(&a), w.now()).is_none());
}

fn grant_key(a: &Approval) -> fort_core::approval::GrantKey {
    fort_core::approval::GrantKey {
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
    }
}

// contract: APR-003, APR-021
#[tokio::test]
async fn apr_003_local_self_approval_and_distinct_people() {
    let w = World::new().await;
    let (applier, e1) = w.local_user(1, Some(w.in_project())).await;
    let (other, e2) = w.local_user(2, Some(w.in_project())).await;
    // The applier of the active bundle never decides it (rule a/b).
    let by = ActorRef::principal(applier);
    let apply = w.apply_rules(11, 7, &by).await;
    *w.active_apply.lock().unwrap() = Some(apply);
    let a = open(&w, 1, 1, ANY).await;
    let own = w
        .book
        .decide(w.local(&a, applier, e1, (APPROVE, ONCE)).await)
        .await;
    assert_eq!(why(&own), Some(Ineligibility::AppliedBundle));
    // A second person may, and cannot decide twice.
    let b = open(&w, 2, 2, ANY).await;
    let first = w
        .book
        .decide(w.local(&b, other, e2, (APPROVE, ONCE)).await)
        .await;
    assert_eq!(first.unwrap(), DecideOutcome::Recorded { have: 1, need: 2 });
    let again = w
        .book
        .decide(w.local(&b, other, e2, (APPROVE, ONCE)).await)
        .await;
    assert_eq!(why(&again), Some(Ineligibility::AlreadyDecided));
}

/// The caller a service account's bearer token gives (the operational account's).
fn token_caller(p: PrincipalId) -> Caller {
    Caller {
        principal: CallerPrincipal::Principal {
            id: p,
            kind: PrincipalKind::ServiceAccount,
        },
        via: AuthVia::LocalToken {
            token: fort_core::identity::TokenId::from_ulid(ulid::Ulid::from_parts(8, 8)),
        },
        groups: Vec::new(),
        credential_expires_at: None,
    }
}

// contract: APR-003
#[tokio::test]
async fn apr_003_local_operational_sa_keeps_self_approval_rules() {
    // APR-003's "their own service account requested" is, in v0, "a service account never
    // decides" (design/03 §3.8 rule c, I-7). The operational account is one: here it holds
    // `approvals:decide` on every project, the strongest case (the provisioner preset holds none)
    // and it applied the bundle that asks. Every route an approval can take is closed to it, and
    // the same approval is still decidable by a distinct local person, so the refusals are the
    // account's kind, not an approval that cannot be decided.
    let w = World::new().await;
    let ops = w.service_account(6).await;
    let (person, epoch) = w.local_user(1, Some(w.in_project())).await;
    let apply = w.apply_rules(11, 7, &ActorRef::principal(ops)).await;
    *w.active_apply.lock().unwrap() = Some(apply);
    let a = open(&w, 1, 1, ANY).await;
    // The API's precheck, with the account's own bearer token, before any step-up begins.
    let pre = w
        .book
        .precheck(a.id, APPROVE, ONCE, &token_caller(ops))
        .await;
    assert_eq!(why(&pre), Some(Ineligibility::ServiceAccount), "{pre:?}");
    // A decision naming the account, as a Slack action or any proof would carry, writes nothing.
    let by_proof = w.book.decide(w.slack(&a, ops, APPROVE, ONCE)).await;
    assert_eq!(why(&by_proof), Some(Ineligibility::ServiceAccount));
    let by_deny = w.book.decide(w.slack(&a, ops, DENY, ONCE)).await;
    assert_eq!(why(&by_deny), Some(Ineligibility::ServiceAccount));
    nothing_written(&w, &a, None).await;
    // The person, who did not apply anything, decides it.
    let got = w
        .book
        .decide(w.local(&a, person, epoch, (APPROVE, ONCE)).await)
        .await;
    assert!(matches!(got, Ok(DecideOutcome::Approved { .. })), "{got:?}");
}

// contract: APR-011
#[tokio::test]
async fn apr_011_local_binding_swap_refused() {
    let w = World::new().await;
    let (lu, epoch) = w.local_user(1, Some(w.in_project())).await;
    let a = open(&w, 1, 1, ANY).await;
    let mut input = w.local(&a, lu, epoch, (APPROVE, ONCE)).await;
    input.expected = crate::test_proofs::binding(a.id, a.grant_hash, DENY, ONCE, lu);
    let got = w.book.decide(input).await;
    assert!(matches!(got, Err(BookError::BindingMismatch)));
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Pending);
}

/// Nothing was decided: the approval pends, no decision row, no grant, the challenge waits.
async fn nothing_written(w: &World, a: &Approval, challenge: Option<fort_core::ChallengeId>) {
    let (stored, rows) = w.stored(a.id).await;
    assert_eq!(stored.state, ApprovalState::Pending);
    assert!(rows.is_empty(), "no decision recorded: {rows:?}");
    assert!(w.book.lookup_grant(&grant_key(a), w.now()).is_none());
    assert!(w.store.for_approval(a.id).await.unwrap().is_none());
    if let Some(id) = challenge {
        let c = StepUpRepo::get(&*w.store, id).await.unwrap().unwrap();
        assert_eq!(c.state, fort_core::approval::ChallengeState::Waiting);
    }
}

// contract: AUTH-010, APR-011
#[tokio::test]
async fn auth_010_local_binding_swap_matrix() {
    use crate::test_proofs::binding;
    use fort_core::local_auth::CredentialEpoch;
    use fort_core::mcp::GrantHash;
    let w = World::new().await;
    let (lu, epoch) = w.local_user(1, Some(w.in_project())).await;
    let (other, other_epoch) = w.local_user(2, Some(w.in_project())).await;
    let a = open(&w, 1, 1, ANY).await;
    let b = open(&w, 2, 1, ANY).await;
    let good = w.local(&a, lu, epoch, (APPROVE, ONCE)).await;
    let challenge = good.proof.challenge;
    let who = good.proof.principal;

    // Each field of the binding swapped, one at a time, in proof and input alike: refused as
    // a binding mismatch, nothing written.
    let mut swaps: Vec<(&str, DecisionInput)> = Vec::new();
    let mut s = good.clone();
    s.approval_id = b.id;
    swaps.push(("approval", s));
    let mut s = good.clone();
    s.proof.binding_digest = binding(a.id, GrantHash::from_bytes([9; 32]), APPROVE, ONCE, who);
    swaps.push(("grant hash in the proof", s));
    let mut s = good.clone();
    s.decision = DENY;
    swaps.push(("decision", s));
    let mut s = good.clone();
    s.scope = GrantScope::Run;
    swaps.push(("scope", s));
    let mut s = good.clone();
    s.proof.principal = other;
    swaps.push(("principal", s));
    let mut s = good.clone();
    s.expected = binding(a.id, a.grant_hash, APPROVE, ONCE, other);
    swaps.push(("expected digest", s));
    for (what, input) in swaps {
        let got = w.book.decide(input).await;
        assert!(
            matches!(got, Err(BookError::BindingMismatch)),
            "{what}: {got:?}"
        );
        nothing_written(&w, &a, challenge).await;
        nothing_written(&w, &b, None).await;
    }

    // A credential epoch the account is not at is refused by the store, not by the binding:
    // the digest does not carry the epoch.
    let mut stale = good.clone();
    stale.proof.evidence = fort_core::stepup::StepUpEvidence::LocalPassword {
        credential_epoch: CredentialEpoch::new(epoch.get() + 1).unwrap(),
    };
    let got = w.book.decide(stale).await;
    assert!(got.is_err(), "{got:?}");
    nothing_written(&w, &a, challenge).await;

    // A challenge begun for one approval cannot decide another: the proof names approval `b`
    // but the stored challenge belongs to `a`.
    let mut reused = w.local(&b, lu, epoch, (APPROVE, ONCE)).await;
    reused.proof.challenge = challenge;
    let got = w.book.decide(reused).await;
    assert!(got.is_err(), "{got:?}");
    nothing_written(&w, &b, None).await;

    // Another person's proof and their own challenge cannot decide `a` as the first person.
    let theirs = w.local(&a, other, other_epoch, (APPROVE, ONCE)).await;
    let mut as_lu = good.clone();
    as_lu.proof.challenge = theirs.proof.challenge;
    let got = w.book.decide(as_lu).await;
    assert!(got.is_err(), "{got:?}");
    nothing_written(&w, &a, challenge).await;

    // The unaltered decision still works: the refusals above spent nothing.
    let done = w.book.decide(good).await.unwrap();
    assert!(matches!(done, DecideOutcome::Approved { .. }));
}

// contract: APR-024
#[tokio::test]
async fn apr_024_local_deny() {
    let w = World::new().await;
    let (lu, epoch) = w.local_user(1, Some(w.in_project())).await;
    let a = open(&w, 1, 1, ANY).await;
    let got = w
        .book
        .decide(w.local(&a, lu, epoch, (DENY, ONCE)).await)
        .await;
    assert!(matches!(got.unwrap(), DecideOutcome::Denied));
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Denied);
}

// contract: APR-022, APR-023, AUTH-016
#[tokio::test]
async fn apr_022_local_vote_voided_by_reset_and_no_grant() {
    let w = World::new().await;
    let (ann, ae) = w.local_user(1, Some(w.in_project())).await;
    let (ben, be) = w.local_user(2, Some(w.in_project())).await;
    let a = open(&w, 1, 2, ANY).await;
    let first = w
        .book
        .decide(w.local(&a, ann, ae, (APPROVE, ONCE)).await)
        .await;
    assert_eq!(first.unwrap(), DecideOutcome::Recorded { have: 1, need: 2 });
    // An administrator resets Ann's credential: her vote is bound to the old epoch.
    w.reset_local(ann).await;
    let second = w
        .book
        .decide(w.local(&a, ben, be, (APPROVE, ONCE)).await)
        .await;
    // The second approve would reach the quorum, but Ann's vote no longer counts: no grant.
    assert!(!matches!(second, Ok(DecideOutcome::Approved { .. })));
    let (stored, rows) = w.stored(a.id).await;
    assert_eq!(stored.state, ApprovalState::Pending);
    assert!(w.book.lookup_grant(&grant_key(&a), w.now()).is_none());
    let voided: Vec<_> = rows
        .iter()
        .filter(|r| r.decided_by == ActorRef::principal(ann))
        .map(|r| r.voided.map(|v| v.1))
        .collect();
    assert!(voided.iter().all(Option::is_some), "{voided:?} {rows:?}");
    let _ = VoidReason::CredentialChanged;
}

// contract: APR-021, APR-022
#[tokio::test]
async fn apr_022_local_and_oidc_mixed_quorum_both_orders() {
    for local_first in [true, false] {
        let w = World::new().await;
        let (lu, epoch) = w.local_user(1, Some(w.in_project())).await;
        let oidc = w.user(2, Some(w.in_project())).await;
        let a = open(&w, 1, 2, ANY).await;
        let l = w.local(&a, lu, epoch, (APPROVE, ONCE)).await;
        let o = w.oidc(&a, oidc, APPROVE, ONCE).await;
        let (first, second) = if local_first { (l, o) } else { (o, l) };
        let got = w.book.decide(first).await.unwrap();
        assert_eq!(got, DecideOutcome::Recorded { have: 1, need: 2 });
        // An earlier local vote that is still valid is not voided as `NoPermission`.
        let done = w.book.decide(second).await.unwrap();
        assert!(
            matches!(done, DecideOutcome::Approved { .. }),
            "{local_first}"
        );
        let (_, rows) = w.stored(a.id).await;
        assert!(rows.iter().all(|r| r.voided.is_none()));
    }
}

// contract: APR-003 (SPA-636, owner decision 2A: a local account whose person root never named
// cannot stand in for a second person: it starts no local decision, so it can neither approve
// nor deny, until root records its person)
#[tokio::test]
async fn apr_003_local_account_without_person_cannot_decide() {
    let w = World::new().await;
    let (lu, epoch) = w.unattested_local_user(1, Some(w.in_project())).await;
    let a = open(&w, 1, 1, ANY).await;
    for decision in [APPROVE, DENY] {
        let made = w.try_local(&a, lu, epoch, (decision, ONCE)).await;
        assert!(
            matches!(
                made,
                Err(fort_store::StoreError::Constraint(
                    "local_person_unrecorded"
                ))
            ),
            "{decision:?}"
        );
    }
    assert_eq!(w.stored(a.id).await.0.state, ApprovalState::Pending);
    w.attest_local(lu, "local-one@example.com").await;
    let input = w.local(&a, lu, epoch, (APPROVE, ONCE)).await;
    let got = w.book.decide(input).await.unwrap();
    assert!(matches!(got, DecideOutcome::Approved { .. }), "{got:?}");
}
