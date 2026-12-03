//! `decide_and_grant`'s checks of the unit, the approval row and the challenge.

use fort_core::approval::{Approval, ApprovalState, Decision, StepUpFailure, StepUpVia};
use fort_core::mcp::GrantHash;
use fort_core::runtime::ApplyId;
use fort_core::{ChallengeId, PrincipalId};

use super::approvals::{ApprovalStore, committed, other_user, refused, user};
use super::fixtures::{EXPIRY, T0, World, approval, at, challenge, human_unit, ulid, world};
use super::{Ctx, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::ApprovalRepo;
use crate::types::DecideRow;

/// Runs every decision case, each on a fresh store.
pub(super) async fn run<S: ApprovalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    decide_checks_the_unit_and_the_row(&fresh().await).await?;
    decide_rechecks_challenge_binding(&fresh().await).await?;
    get_returns_decisions_in_recording_order(&fresh().await).await
}

/// An inconsistent unit, an expired approval, a moved policy apply, a second decision by the
/// same decider and a replayed `step_up_ref` are each refused and write nothing.
async fn decide_checks_the_unit_and_the_row<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "decide_checks_the_unit_and_the_row";
    let w = world(s, false, CASE).await?;
    let mut a = approval(&w, 1, 4, CASE)?;
    a.required_approvals = 2;
    let _ = s.open(&a, &[]).await.ctx(CASE)?;
    let alice = w.principal;
    let unit = |n| human_unit(&a, &w, alice, None, n, CASE);

    let mut oidc = unit(10)?;
    oidc.via = StepUpVia::Oidc;
    let via = Err(StoreError::Constraint("decision_via_challenge"));
    refused(s, &oidc, &via, "OIDC without a challenge", CASE).await?;
    let mut other_call = unit(11)?;
    if let Some(g) = other_call.grant.as_mut() {
        g.grant_hash = GrantHash::from_bytes([9; 32]);
    }
    let grant = Err(StoreError::Constraint("decision_grant"));
    refused(s, &other_call, &grant, "grant for another call", CASE).await?;
    let mut moved = unit(12)?;
    moved.expected_policy_apply = Some(ApplyId::from_ulid(ulid(99)));
    refused(
        s,
        &moved,
        &Ok(DecideRow::PolicyApplyMoved),
        "policy apply moved",
        CASE,
    )
    .await?;
    let mut late = unit(13)?;
    late.now = at(EXPIRY);
    refused(s, &late, &Ok(DecideRow::Expired), "at expiry", CASE).await?;

    let first = unit(14)?;
    committed(
        s,
        &first,
        DecideRow::Recorded { have: 1, need: 2 },
        ApprovalState::Pending,
        CASE,
    )
    .await?;
    refused(
        s,
        &unit(15)?,
        &Ok(DecideRow::AlreadyDecided),
        "second decision",
        CASE,
    )
    .await?;
    let bob = other_user(s, CASE).await?;
    let mut replay = human_unit(&a, &w, bob, None, 16, CASE)?;
    replay.step_up_ref.clone_from(&first.step_up_ref);
    let step_up = Err(StoreError::Constraint("approval_decisions_step_up"));
    refused(s, &replay, &step_up, "replayed step_up_ref", CASE).await?;

    deny_checks_the_policy_apply(s, &w, CASE).await
}

/// A deny needs no quorum and creates no grant; APR-003 rule (a) binds it too, so a moved
/// policy apply refuses it.
async fn deny_checks_the_policy_apply<S: ApprovalStore>(
    s: &S,
    w: &World,
    case: &'static str,
) -> Outcome {
    let other = approval(w, 2, 5, case)?;
    let _ = s.open(&other, &[]).await.ctx(case)?;
    let mut deny = human_unit(&other, w, w.principal, None, 17, case)?;
    (deny.decision, deny.grant) = (Decision::Deny, None);
    let mut moved = deny.clone();
    moved.expected_policy_apply = Some(ApplyId::from_ulid(ulid(98)));
    let refusal = Ok(DecideRow::PolicyApplyMoved);
    refused(
        s,
        &moved,
        &refusal,
        "deny after the policy apply moved",
        case,
    )
    .await?;
    committed(s, &deny, DecideRow::Denied, ApprovalState::Denied, case).await
}

/// R103: a wrong digest, an expired, failed, consumed or another principal's challenge are
/// `ChallengeMismatch`; a Some/None mismatch is `Constraint("decision_binding_digest")` (R98);
/// none writes anything. At most 2 challenges wait at once (the default per-principal cap is 3).
async fn decide_rechecks_challenge_binding<S: ApprovalStore>(s: &S) -> Outcome {
    let w = world(s, false, CASE).await?;
    let mut a = approval(&w, 1, 4, CASE)?;
    // Two approvers, so the approval stays pending after a challenge is consumed.
    a.required_approvals = 2;
    let _ = s.open(&a, &[]).await.ctx(CASE)?;
    let good = challenge(&a, w.principal, 20, 1, T0 + 30_000, CASE)?;
    s.create(&good, CAP).await.ctx(CASE)?;
    dead_challenges(s, &w, &a).await?;

    let alice = w.principal;
    let constraint = Err(StoreError::Constraint("decision_binding_digest"));
    let no_digest = human_unit(&a, &w, alice, Some((good.id, None)), 33, CASE)?;
    refused(s, &no_digest, &constraint, "challenge without digest", CASE).await?;
    let mut no_challenge = human_unit(&a, &w, alice, None, 34, CASE)?;
    no_challenge.binding_digest = Some(good.binding_digest);
    refused(
        s,
        &no_challenge,
        &constraint,
        "digest without challenge",
        CASE,
    )
    .await?;
    let bob = other_user(s, CASE).await?;
    let borrowed = human_unit(&a, &w, bob, Some((good.id, Some(1))), 35, CASE)?;
    refused(
        s,
        &borrowed,
        &MISMATCH,
        "another principal's challenge",
        CASE,
    )
    .await?;

    // The right digest consumes the challenge once; the challenge check precedes the
    // already-decided check, so its replay is a mismatch.
    let first = human_unit(&a, &w, alice, Some((good.id, Some(1))), 36, CASE)?;
    committed(
        s,
        &first,
        DecideRow::Recorded { have: 1, need: 2 },
        ApprovalState::Pending,
        CASE,
    )
    .await?;
    let replay = human_unit(&a, &w, alice, Some((good.id, Some(1))), 37, CASE)?;
    refused(s, &replay, &MISMATCH, "consumed challenge", CASE).await?;
    let row = ApprovalRepo::get(s, a.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "decisions recorded", &row.1.len(), &1)
}

const CASE: &str = "decide_rechecks_challenge_binding";
const MISMATCH: Result<DecideRow, StoreError> = Ok(DecideRow::ChallengeMismatch);
/// The default `approvals.max_open_challenges_per_principal`.
const CAP: u32 = 3;

/// The wrong digest of a good challenge, and the right digest of an expired or failed one.
async fn dead_challenges<S: ApprovalStore>(s: &S, w: &World, a: &Approval) -> Outcome {
    let alice = w.principal;
    let wrong = human_unit(a, w, alice, Some((ulid_challenge(20), Some(2))), 30, CASE)?;
    refused(s, &wrong, &MISMATCH, "wrong digest", CASE).await?;
    let stale = challenge(a, alice, 21, 1, T0 + 5, CASE)?;
    s.create(&stale, CAP).await.ctx(CASE)?;
    let expired = human_unit(a, w, alice, Some((stale.id, Some(1))), 31, CASE)?;
    refused(s, &expired, &MISMATCH, "expired challenge", CASE).await?;
    s.fail(stale.id, StepUpFailure::Expired, at(T0 + 6))
        .await
        .ctx(CASE)?;
    let failed = challenge(a, alice, 22, 1, T0 + 30_000, CASE)?;
    s.create(&failed, CAP).await.ctx(CASE)?;
    s.fail(failed.id, StepUpFailure::SubjectMismatch, at(T0 + 7))
        .await
        .ctx(CASE)?;
    let dead = human_unit(a, w, alice, Some((failed.id, Some(1))), 32, CASE)?;
    refused(s, &dead, &MISMATCH, "failed challenge", CASE).await
}

/// The id `fixtures::challenge(.., n, ..)` gives.
fn ulid_challenge(n: u128) -> ChallengeId {
    ChallengeId::from_ulid(ulid(n))
}

// contract: APR-021
/// `get` returns an approval's decisions in the order they were recorded, never by their
/// wall-clock time: Bob's approve that reaches the quorum comes after Alice's even when the clock
/// stepped back between them, and when both carry the same millisecond (M23d).
async fn get_returns_decisions_in_recording_order<S: ApprovalStore>(s: &S) -> Outcome {
    const CASE: &str = "get_returns_decisions_in_recording_order";
    let w = world(s, false, CASE).await?;
    let bob = user(s, 911, "bob", CASE).await?;
    for (n, step_back) in [(1_u128, 1_000_i64), (2, 0)] {
        let mut a = approval(&w, n, 4 + u8::try_from(n).ctx(CASE)?, CASE)?;
        a.required_approvals = 2;
        let _ = s.open(&a, &[]).await.ctx(CASE)?;
        let first = human_unit(&a, &w, w.principal, None, 40 + n * 2, CASE)?;
        let recorded = DecideRow::Recorded { have: 1, need: 2 };
        committed(s, &first, recorded, ApprovalState::Pending, CASE).await?;
        let mut second = human_unit(&a, &w, bob, None, 41 + n * 2, CASE)?;
        second.now = at(T0 + 10 - step_back);
        let grant = second.grant.as_ref().map(|g| g.id).ctx(CASE)?;
        let approved = DecideRow::Approved { grant };
        committed(s, &second, approved, ApprovalState::Approved, CASE).await?;
        let (_, decisions) = ApprovalRepo::get(s, a.id).await.ctx(CASE)?.ctx(CASE)?;
        let order: Vec<Option<PrincipalId>> = decisions.iter().map(|d| d.principal_id).collect();
        check_eq(
            CASE,
            "recording order",
            &order,
            &vec![Some(w.principal), Some(bob)],
        )?;
    }
    Ok(())
}
