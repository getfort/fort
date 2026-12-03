//! `decide_and_grant`'s quorum rules (design/03 §3.15, R111, R116): one decision per principal,
//! one scope per approval, below-quorum approves recorded, one deny ends it, and earlier approves
//! voided at quorum by the book's list and by apply identity.

use fort_core::approval::{Approval, ApprovalState, Decision, GrantScope, VoidReason};
use fort_core::ledger::payload::{AgentChange, AgentSection, ApprovalDecisionVoided, EntryBody};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
use fort_core::runtime::ApplyId;
use fort_core::{ChallengeId, PrincipalId};

use super::approvals::{ApprovalStore, committed, refused, user};
use super::fixtures::{
    T0, World, agent, apply, approval, at, bundle, challenge, hashes, human_unit, ulid, world,
};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::repos::{ApprovalRepo, StepUpRepo};
use crate::types::{DecideRow, DecisionUnit};

/// Runs every quorum case, each on a fresh store.
pub(super) async fn run<S: ApprovalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    decide_quorum_distinct_principals(&fresh().await).await?;
    decide_quorum_scope_mismatch(&fresh().await).await?;
    decide_quorum_recorded_counts(&fresh().await).await?;
    decide_quorum_deny_ends(&fresh().await).await?;
    void_cases(fresh).await
}

/// The R116 cases: earlier approves voided at quorum.
async fn void_cases<S: ApprovalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    decide_quorum_voids_before_policy_change(&fresh().await).await?;
    decide_quorum_voids_listed(&fresh().await).await?;
    decide_quorum_void_by_apply_identity(&fresh().await).await?;
    decide_voided_only_by_store(&fresh().await).await?;
    get_returns_voided_decision(&fresh().await).await
}

/// The world, its approval needing `need` approves, and its four approvers.
struct Quorum {
    w: World,
    a: Approval,
    alice: PrincipalId,
    bob: PrincipalId,
    carol: PrincipalId,
    dave: PrincipalId,
}

async fn quorum<S: ApprovalStore>(s: &S, need: u8, case: &'static str) -> Result<Quorum, Failure> {
    let w = world(s, false, case).await?;
    let mut a = approval(&w, 1, 4, case)?;
    a.required_approvals = need;
    let _ = s.open(&a, &[]).await.ctx(case)?;
    let (bob, carol) = (
        user(s, 901, "bob", case).await?,
        user(s, 902, "carol", case).await?,
    );
    let dave = user(s, 903, "dave", case).await?;
    Ok(Quorum {
        alice: w.principal,
        bob,
        carol,
        dave,
        w,
        a,
    })
}

impl Quorum {
    /// `who` approves once by Slack; `n` makes the unit's refs unique.
    fn approve(
        &self,
        who: PrincipalId,
        n: u128,
        case: &'static str,
    ) -> Result<DecisionUnit, Failure> {
        human_unit(&self.a, &self.w, who, None, n, case)
    }
}

/// A rules-only apply `n` (bundle `n - 99`): the runtime bundle and generation stay, the agent's
/// `policy_apply_id` moves to `n` (R73).
async fn rules_only_apply<S: ApprovalStore>(
    s: &S,
    n: u8,
    case: &'static str,
) -> Result<ApplyId, Failure> {
    let rules = agent(
        ("proj", "worker"),
        hashes(1),
        Some(AgentChange::Changed),
        &[AgentSection::Rules],
        case,
    )?;
    let b = n - 99;
    let previous = bundle(b - 1, case)?.hash;
    let _ = apply(
        s,
        n.into(),
        bundle(b, case)?,
        Some(previous),
        vec![rules],
        case,
    )
    .await?;
    Ok(ApplyId::from_ulid(ulid(n.into())))
}

/// The voided flags of the approval's decisions, by principal.
async fn voids<S: ApprovalStore>(
    s: &S,
    q: &Quorum,
    case: &'static str,
) -> Result<Vec<(Option<PrincipalId>, Option<VoidReason>)>, Failure> {
    let (_, decisions) = ApprovalRepo::get(s, q.a.id).await.ctx(case)?.ctx(case)?;
    let mut got: Vec<_> = decisions
        .iter()
        .map(|d| (d.principal_id, d.voided.map(|v| v.1)))
        .collect();
    got.sort_unstable_by_key(|d| d.0);
    Ok(got)
}

// contract: APR-021
async fn decide_quorum_distinct_principals<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_quorum_distinct_principals";
    let q = quorum(s, 2, CASE).await?;
    let pending = ApprovalState::Pending;
    let first = DecideRow::Recorded { have: 1, need: 2 };
    committed(s, &q.approve(q.alice, 10, CASE)?, first, pending, CASE).await?;
    let again = q.approve(q.alice, 11, CASE)?;
    let twice = Ok(DecideRow::AlreadyDecided);
    refused(s, &again, &twice, "the same principal again", CASE).await?;
    let bob = q.approve(q.bob, 12, CASE)?;
    let grant = bob.grant.as_ref().map(|g| g.id).ctx(CASE)?;
    let approved = ApprovalState::Approved;
    committed(s, &bob, DecideRow::Approved { grant }, approved, CASE).await
}

// contract: APR-023
async fn decide_quorum_scope_mismatch<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_quorum_scope_mismatch";
    let q = quorum(s, 3, CASE).await?;
    let pending = ApprovalState::Pending;
    let first = DecideRow::Recorded { have: 1, need: 3 };
    committed(s, &q.approve(q.alice, 10, CASE)?, first, pending, CASE).await?;
    // Bob widens to `run` through an OIDC challenge, which the refusal leaves waiting.
    let mut c = challenge(&q.a, q.bob, 20, 1, T0 + 30_000, CASE)?;
    c.scope = GrantScope::Run;
    s.create(&c, 3).await.ctx(CASE)?;
    let run = |who: PrincipalId, n: u128, ch: Option<(ChallengeId, Option<u8>)>| {
        let mut u = human_unit(&q.a, &q.w, who, ch, n, CASE)?;
        u.scope = GrantScope::Run;
        if let Some(g) = u.grant.as_mut() {
            g.scope = GrantScope::Run;
        }
        Ok::<_, Failure>(u)
    };
    let mismatch = Ok(DecideRow::ScopeMismatch);
    let bob_run = run(q.bob, 11, Some((c.id, Some(1))))?;
    refused(s, &bob_run, &mismatch, "the other scope", CASE).await?;
    let waiting = StepUpRepo::get(s, c.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "challenge kept", &waiting.state, &c.state)?;
    // R111: Alice's voided approve still fixes the scope.
    let second = DecideRow::Recorded { have: 2, need: 3 };
    committed(s, &q.approve(q.bob, 12, CASE)?, second, pending, CASE).await?;
    let mut carol = q.approve(q.carol, 13, CASE)?;
    carol.void = vec![(q.alice, VoidReason::NoPermission)];
    committed(s, &carol, second, pending, CASE).await?;
    refused(
        s,
        &run(q.dave, 14, None)?,
        &mismatch,
        "the other scope after a void",
        CASE,
    )
    .await
}

// contract: APR-023
async fn decide_quorum_recorded_counts<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_quorum_recorded_counts";
    let q = quorum(s, 2, CASE).await?;
    let first = DecideRow::Recorded { have: 1, need: 2 };
    let pending = ApprovalState::Pending;
    committed(s, &q.approve(q.alice, 10, CASE)?, first, pending, CASE).await?;
    check_eq(
        CASE,
        "grant",
        &s.for_approval(q.a.id).await.ctx(CASE)?,
        &None,
    )
}

// contract: APR-024
async fn decide_quorum_deny_ends<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_quorum_deny_ends";
    let q = quorum(s, 2, CASE).await?;
    let first = DecideRow::Recorded { have: 1, need: 2 };
    committed(
        s,
        &q.approve(q.alice, 10, CASE)?,
        first,
        ApprovalState::Pending,
        CASE,
    )
    .await?;
    let mut deny = q.approve(q.carol, 11, CASE)?;
    (deny.decision, deny.grant) = (Decision::Deny, None);
    committed(s, &deny, DecideRow::Denied, ApprovalState::Denied, CASE).await?;
    check_eq(
        CASE,
        "grant",
        &s.for_approval(q.a.id).await.ctx(CASE)?,
        &None,
    )
}

/// Alice approves under the world's apply, then a rules-only apply moves the agent's policy.
async fn approve_then_move<S: ApprovalStore>(
    s: &S,
    need: u8,
    case: &'static str,
) -> Result<(Quorum, ApplyId), Failure> {
    let q = quorum(s, need, case).await?;
    let first = DecideRow::Recorded { have: 1, need };
    committed(
        s,
        &q.approve(q.alice, 10, case)?,
        first,
        ApprovalState::Pending,
        case,
    )
    .await?;
    let moved = rules_only_apply(s, 101, case).await?;
    Ok((q, moved))
}

// contract: APR-022
async fn decide_quorum_voids_before_policy_change<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_quorum_voids_before_policy_change";
    let (q, moved) = approve_then_move(s, 2, CASE).await?;
    let mut bob = q.approve(q.bob, 11, CASE)?;
    bob.expected_policy_apply = Some(moved);
    let still = DecideRow::Recorded { have: 1, need: 2 };
    committed(s, &bob, still, ApprovalState::Pending, CASE).await?;
    check_eq(
        CASE,
        "grant",
        &s.for_approval(q.a.id).await.ctx(CASE)?,
        &None,
    )?;
    // The store's own fact, in the same transaction: System, on the agent's stream.
    let fact = EntryBody::ApprovalDecisionVoided(ApprovalDecisionVoided {
        approval_id: q.a.id,
        principal_id: q.alice,
        reason: VoidReason::PolicyChanged,
    });
    let stream = StreamRef::Agent(q.w.agent.id).id();
    let facts: Vec<_> = s
        .pending(500)
        .await
        .ctx(CASE)?
        .into_iter()
        .filter(|o| o.draft.body() == &fact)
        .map(|o| (o.draft.stream_id().clone(), o.draft.actor().clone()))
        .collect();
    check_eq(
        CASE,
        "voided facts",
        &facts,
        &vec![(stream, Actor::System {})],
    )
}

// contract: APR-022
async fn decide_quorum_voids_listed<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_quorum_voids_listed";
    let q = quorum(s, 3, CASE).await?;
    let pending = ApprovalState::Pending;
    for (who, n, have) in [(q.alice, 10, 1), (q.bob, 11, 2)] {
        let row = DecideRow::Recorded { have, need: 3 };
        committed(s, &q.approve(who, n, CASE)?, row, pending, CASE).await?;
    }
    // A listed principal who never approved is a bug in the book: refused, nothing written.
    let mut stranger = q.approve(q.carol, 12, CASE)?;
    stranger.void = vec![(q.dave, VoidReason::Disabled)];
    let unknown = Err(crate::error::StoreError::Constraint("decision_void"));
    refused(s, &stranger, &unknown, "an unknown listed principal", CASE).await?;
    let mut carol = q.approve(q.carol, 13, CASE)?;
    carol.void = vec![(q.alice, VoidReason::NoPermission)];
    committed(
        s,
        &carol,
        DecideRow::Recorded { have: 2, need: 3 },
        pending,
        CASE,
    )
    .await?;
    let again = Ok(DecideRow::AlreadyDecided);
    refused(
        s,
        &q.approve(q.alice, 14, CASE)?,
        &again,
        "a voided principal again",
        CASE,
    )
    .await?;
    let dave = q.approve(q.dave, 15, CASE)?;
    let grant = dave.grant.as_ref().map(|g| g.id).ctx(CASE)?;
    let approved = ApprovalState::Approved;
    committed(s, &dave, DecideRow::Approved { grant }, approved, CASE).await
}

// contract: APR-022
async fn decide_quorum_void_by_apply_identity<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_quorum_void_by_apply_identity";
    // Alice approves at T0 + 10; the apply that moves the policy is stamped T0, earlier.
    let (q, moved) = approve_then_move(s, 3, CASE).await?;
    let pending = ApprovalState::Pending;
    let mut bob = q.approve(q.bob, 11, CASE)?;
    (bob.expected_policy_apply, bob.now) = (Some(moved), at(T0 + 20));
    committed(
        s,
        &bob,
        DecideRow::Recorded { have: 2, need: 3 },
        pending,
        CASE,
    )
    .await?;
    // Carol decides before Bob's timestamp, under the same apply: only Alice's identity differs.
    let mut carol = q.approve(q.carol, 12, CASE)?;
    (carol.expected_policy_apply, carol.now) = (Some(moved), at(T0 + 15));
    committed(
        s,
        &carol,
        DecideRow::Recorded { have: 2, need: 3 },
        pending,
        CASE,
    )
    .await?;
    let want = vec![
        (Some(q.alice), Some(VoidReason::PolicyChanged)),
        (Some(q.bob), None),
        (Some(q.carol), None),
    ];
    check_eq(CASE, "voided", &voids(s, &q, CASE).await?, &want)
}

/// `u` with a forged `approval_decision_voided` for `who` in its outbox, as a buggy caller would
/// supply it.
fn with_forged_void(
    mut u: DecisionUnit,
    q: &Quorum,
    who: PrincipalId,
    case: &'static str,
) -> Result<DecisionUnit, Failure> {
    let body = EntryBody::ApprovalDecisionVoided(ApprovalDecisionVoided {
        approval_id: q.a.id,
        principal_id: who,
        reason: VoidReason::Disabled,
    });
    let stream = StreamRef::Agent(q.w.agent.id).id();
    let draft = LedgerDraft::new(stream, u.now, Actor::System {}, None, body).ctx(case)?;
    u.outbox.push(draft);
    Ok(u)
}

// contract: APR-022
// contract: LED-006
async fn decide_voided_only_by_store<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_voided_only_by_store";
    // R116: only the store writes `approval_decision_voided`; one the unit supplies is dropped
    // below the quorum, at the quorum and on a deny, and the store's own is still written.
    let q = quorum(s, 2, CASE).await?;
    let pending = ApprovalState::Pending;
    let first = DecideRow::Recorded { have: 1, need: 2 };
    let alice = with_forged_void(q.approve(q.alice, 10, CASE)?, &q, q.dave, CASE)?;
    committed(s, &alice, first, pending, CASE).await?;
    let moved = rules_only_apply(s, 101, CASE).await?;
    let mut bob = with_forged_void(q.approve(q.bob, 11, CASE)?, &q, q.dave, CASE)?;
    bob.expected_policy_apply = Some(moved);
    committed(s, &bob, first, pending, CASE).await?;
    let mut deny = with_forged_void(q.approve(q.carol, 12, CASE)?, &q, q.dave, CASE)?;
    (deny.decision, deny.grant) = (Decision::Deny, None);
    deny.expected_policy_apply = Some(moved);
    committed(s, &deny, DecideRow::Denied, ApprovalState::Denied, CASE).await?;
    let voided: Vec<_> = s
        .pending(500)
        .await
        .ctx(CASE)?
        .into_iter()
        .filter_map(|o| match o.draft.body() {
            EntryBody::ApprovalDecisionVoided(v) => Some((v.principal_id, v.reason)),
            _ => None,
        })
        .collect();
    check_eq(
        CASE,
        "voided facts",
        &voided,
        &vec![(q.alice, VoidReason::PolicyChanged)],
    )
}

// contract: APR-022
async fn get_returns_voided_decision<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "get_returns_voided_decision";
    let (q, moved) = approve_then_move(s, 2, CASE).await?;
    let mut bob = q.approve(q.bob, 11, CASE)?;
    (bob.expected_policy_apply, bob.now) = (Some(moved), at(T0 + 25));
    let _ = s.decide_and_grant(&bob).await.ctx(CASE)?;
    let (_, decisions) = ApprovalRepo::get(s, q.a.id).await.ctx(CASE)?.ctx(CASE)?;
    let mut got: Vec<_> = decisions
        .iter()
        .map(|d| (d.principal_id, d.voided))
        .collect();
    got.sort_unstable_by_key(|d| d.0);
    let want = vec![
        (
            Some(q.alice),
            Some((at(T0 + 25), VoidReason::PolicyChanged)),
        ),
        (Some(q.bob), None),
    ];
    check_eq(CASE, "decisions", &got, &want)
}
