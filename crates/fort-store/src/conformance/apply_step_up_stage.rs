//! `BundleRepo::stage_apply` with a proof (O1, API-006, AUTH-019): the apply step-up row is
//! spent in the stage's own transaction, so two applies cannot spend one proof, a refused stage
//! leaves the proof unspent and a refused spend leaves no apply. The cases that tamper with a
//! stored row need the backend and live in the SQLite tests.

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    reason = "conformance cases read as a script: one setup, one assertion per line"
)]

use fort_core::runtime::{ApplyId, OpId};
use fort_core::stepup::ApplyPurpose;
use fort_core::{ActorRef, BundleHash, OrgId};

use super::apply_step_up::{ApplyStepUpStore, TTL, key, principal, proof, row};
use super::fixtures::{T0, at, bundle, ulid};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{ApplyStepUpRepo, BundleRepo};
use crate::types::{ApplyStepUp, StageApply, StepUpUse};

/// What the cases need.
pub trait StageProofStore: ApplyStepUpStore + BundleRepo {}
impl<T: ApplyStepUpStore + BundleRepo> StageProofStore for T {}

/// Runs every case, each on a fresh store.
pub async fn run<S: StageProofStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    stage_spends_the_proof_once(&fresh().await).await?;
    a_refused_stage_leaves_the_proof_unspent(&fresh().await).await?;
    a_proof_that_does_not_fit_stages_nothing(&fresh().await).await?;
    the_first_apply_spends_a_proof_with_no_base(&fresh().await).await
}

fn stage(
    n: u128,
    case: &'static str,
    spend: Option<StepUpUse>,
    now: i64,
) -> Result<StageApply, Failure> {
    Ok(StageApply {
        apply_id: ApplyId::from_ulid(ulid(n)),
        org_id: OrgId::default(),
        bundle: bundle(1, case)?,
        expected_active: None,
        applied_by: ActorRef::system(),
        request_id: None,
        diff_json: "{}".to_owned(),
        diff_version: 1,
        step_up_use: spend,
        now: at(now),
    })
}

fn spend(r: &ApplyStepUp) -> StepUpUse {
    StepUpUse {
        challenge_id: r.id,
        key: key(r),
    }
}

/// A completed challenge `n` of a fresh principal (pre-approvals: begun by `who`).
async fn completed<S: StageProofStore>(
    s: &S,
    n: u128,
    purpose: ApplyPurpose,
    case: &'static str,
) -> Result<ApplyStepUp, Failure> {
    let p = principal(s, n, case).await?;
    let who = ActorRef::principal(p);
    let r = row(n, p, purpose, &who, T0 + 600_000, case)?;
    s.create(&r, 3).await.ctx(case)?;
    s.complete(r.id, &proof(&r, case)?, TTL, at(T0 + 1_000))
        .await
        .ctx(case)
}

async fn applied<S: StageProofStore>(s: &S, n: u128, case: &'static str) -> Result<bool, Failure> {
    Ok(s.get_apply(ApplyId::from_ulid(ulid(n)))
        .await
        .ctx(case)?
        .is_some())
}

/// A stage with a proof spends it once, in the stage; a second stage with the same proof is
/// refused and stages nothing.
async fn stage_spends_the_proof_once<S: StageProofStore>(s: &S) -> Outcome {
    const CASE: &str = "api_006_stage_spends_the_proof_in_its_transaction";
    let r = completed(s, 1, ApplyPurpose::Apply, CASE).await?;
    s.stage_apply(stage(1, CASE, Some(spend(&r)), T0 + 2_000)?)
        .await
        .ctx(CASE)?;
    let after = ApplyStepUpRepo::get(s, r.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(
        CASE,
        "spent by",
        &after.consumed_by_apply,
        &Some(ApplyId::from_ulid(ulid(1))),
    )?;
    check_eq(CASE, "spent at", &after.consumed_at, &Some(at(T0 + 2_000)))?;
    let again = s
        .stage_apply(stage(2, CASE, Some(spend(&r)), T0 + 3_000)?)
        .await;
    check_eq(
        CASE,
        "second use",
        &again.err(),
        &Some(StoreError::Constraint("step_up_use")),
    )?;
    check_eq(
        CASE,
        "the refused stage left no apply",
        &applied(s, 2, CASE).await?,
        &false,
    )?;
    // A pre-approval is spent the same way (its key has no principal).
    let pre = completed(s, 2, ApplyPurpose::Preapprove, CASE).await?;
    s.stage_apply(stage(3, CASE, Some(spend(&pre)), T0 + 4_000)?)
        .await
        .ctx(CASE)?;
    let spent = ApplyStepUpRepo::get(s, pre.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(
        CASE,
        "pre-approval spent",
        &spent.consumed_at.is_some(),
        &true,
    )
}

/// A stage refused for another reason (a duplicate `request_id`, a stale active bundle) never
/// spends the proof.
async fn a_refused_stage_leaves_the_proof_unspent<S: StageProofStore>(s: &S) -> Outcome {
    const CASE: &str = "api_006_a_refused_stage_leaves_the_proof_unspent";
    let r = completed(s, 1, ApplyPurpose::Apply, CASE).await?;
    // The first stage, with a request id and no proof, takes the key.
    let id: OpId = OpId::from_random(ulid(77).to_bytes());
    let mut first = stage(1, CASE, None, T0 + 2_000)?;
    first.request_id = Some(id);
    s.stage_apply(first).await.ctx(CASE)?;
    let mut dup = stage(2, CASE, Some(spend(&r)), T0 + 3_000)?;
    dup.request_id = Some(id);
    let refused = s.stage_apply(dup).await;
    check_eq(
        CASE,
        "duplicate request",
        &refused.err(),
        &Some(StoreError::Constraint("applies_request")),
    )?;
    let mut stale = stage(3, CASE, Some(spend(&r)), T0 + 3_000)?;
    stale.expected_active = Some(BundleHash::from_bytes([9; 32]));
    let refused = s.stage_apply(stale).await;
    check_eq(
        CASE,
        "stale active bundle",
        &refused.err(),
        &Some(StoreError::Conflict),
    )?;
    let after = ApplyStepUpRepo::get(s, r.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "still unspent", &after.consumed_at, &None)?;
    // And it still works afterwards.
    s.stage_apply(stage(4, CASE, Some(spend(&r)), T0 + 4_000)?)
        .await
        .ctx(CASE)
        .map(drop)
}

/// A proof that is expired, not completed, unknown or another binding's is refused as
/// `Constraint("step_up_use")` and nothing is staged.
async fn a_proof_that_does_not_fit_stages_nothing<S: StageProofStore>(s: &S) -> Outcome {
    const CASE: &str = "api_013_store_refuses_a_proof_that_does_not_fit";
    let r = completed(s, 1, ApplyPurpose::Apply, CASE).await?;
    let expired = s
        .stage_apply(stage(1, CASE, Some(spend(&r)), T0 + 1_000 + 300_000)?)
        .await;
    check_eq(
        CASE,
        "expired",
        &expired.err(),
        &Some(StoreError::Constraint("step_up_use")),
    )?;
    let mut wrong: Vec<(&str, StepUpUse)> = Vec::new();
    let base = spend(&r);
    let mut k = base.clone();
    k.key.bundle_hash = BundleHash::from_bytes([8; 32]);
    wrong.push(("another bundle", k));
    let mut k = base.clone();
    k.key.base_hash = None;
    wrong.push(("another base", k));
    let mut k = base.clone();
    k.key.widening_digest = [3; 32];
    wrong.push(("another digest", k));
    let mut k = base.clone();
    k.key.principal = Some(principal(s, 40, CASE).await?);
    wrong.push(("another principal", k));
    let mut k = base.clone();
    k.key.purpose = ApplyPurpose::Preapprove;
    wrong.push(("another purpose", k));
    let mut k = base.clone();
    k.challenge_id = fort_core::ChallengeId::from_ulid(ulid(5_000));
    wrong.push(("an unknown challenge", k));
    for (n, (what, u)) in (10u128..).zip(wrong) {
        let got = s.stage_apply(stage(n, CASE, Some(u), T0 + 2_000)?).await;
        check_eq(
            CASE,
            what,
            &got.err(),
            &Some(StoreError::Constraint("step_up_use")),
        )?;
        check_eq(CASE, "nothing staged", &applied(s, n, CASE).await?, &false)?;
    }
    // Waiting (never completed).
    let p = principal(s, 41, CASE).await?;
    let who = ActorRef::principal(p);
    let waiting = row(41, p, ApplyPurpose::Apply, &who, T0 + 600_000, CASE)?;
    s.create(&waiting, 3).await.ctx(CASE)?;
    let got = s
        .stage_apply(stage(50, CASE, Some(spend(&waiting)), T0 + 2_000)?)
        .await;
    check_eq(
        CASE,
        "not completed",
        &got.err(),
        &Some(StoreError::Constraint("step_up_use")),
    )?;
    let after = ApplyStepUpRepo::get(s, r.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "the proof is intact", &after.consumed_at, &None)
}

/// The first apply has no base bundle: a proof bound to `None` is spent by a stage that
/// expects none.
async fn the_first_apply_spends_a_proof_with_no_base<S: StageProofStore>(s: &S) -> Outcome {
    const CASE: &str = "api_013_first_apply_proof_has_a_null_base";
    let p = principal(s, 1, CASE).await?;
    let who = ActorRef::principal(p);
    let mut r = row(1, p, ApplyPurpose::Apply, &who, T0 + 600_000, CASE)?;
    r.base_hash = None;
    r.binding_digest = r.binding().challenge_binding(r.id);
    s.create(&r, 3).await.ctx(CASE)?;
    s.complete(r.id, &proof(&r, CASE)?, TTL, at(T0 + 1_000))
        .await
        .ctx(CASE)?;
    s.stage_apply(stage(1, CASE, Some(spend(&r)), T0 + 2_000)?)
        .await
        .ctx(CASE)?;
    let after = ApplyStepUpRepo::get(s, r.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "spent", &after.consumed_at.is_some(), &true)
}
