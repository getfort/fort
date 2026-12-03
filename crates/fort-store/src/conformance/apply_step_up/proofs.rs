//! The binding, single-use and end-of-life cases of the apply step-up suite (split from
//! `apply_step_up.rs` to keep each file small).

#![allow(
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::cognitive_complexity,
    reason = "conformance cases read as a script: one setup, one assertion per line"
)]

use fort_core::approval::{ChallengeState, StepUpFailure};
use fort_core::runtime::ApplyId;
use fort_core::stepup::{ApplyBinding, ApplyPurpose, StepUpProof};
use fort_core::{ActorRef, BundleHash, ChallengeId, PrincipalId};

use super::super::fixtures::{T0, at, ulid};
use super::super::{Ctx, Outcome, check_eq};
use super::{ApplyStepUpStore, TTL, key, principal, proof, row};
use crate::error::StoreError;
use crate::types::{ApplyKey, ApplyStepUp};

/// Each bound value changed in turn is refused at `complete` and at `consume`
/// (`auth_019_apply_binding_swap_matrix`).
pub async fn swap_matrix<S: ApplyStepUpStore>(s: &S) -> Outcome {
    const CASE: &str = "auth_019_apply_binding_swap_matrix";
    let p = principal(s, 0, CASE).await?;
    let q = principal(s, 1, CASE).await?;
    let who = ActorRef::principal(p);
    let base = row(1, p, ApplyPurpose::Apply, &who, T0 + 60_000, CASE)?;
    let swaps: Vec<(&str, ApplyBinding)> = vec![
        (
            "purpose",
            ApplyBinding {
                purpose: ApplyPurpose::Preapprove,
                ..base.binding()
            },
        ),
        (
            "bundle",
            ApplyBinding {
                bundle_hash: BundleHash::from_bytes([3; 32]),
                ..base.binding()
            },
        ),
        (
            "base",
            ApplyBinding {
                base_hash: Some(BundleHash::from_bytes([4; 32])),
                ..base.binding()
            },
        ),
        (
            "no base",
            ApplyBinding {
                base_hash: None,
                ..base.binding()
            },
        ),
        (
            "widening digest",
            ApplyBinding {
                widening_digest: [5; 32],
                ..base.binding()
            },
        ),
        (
            "principal",
            ApplyBinding {
                principal: q,
                ..base.binding()
            },
        ),
    ];
    let mismatch = Some(StoreError::Constraint("binding_mismatch"));
    let now = at(T0 + 5_000);
    for (n, (what, swapped)) in (10u128..).zip(&swaps) {
        // `complete`: a proof for the swapped binding is refused.
        let r = row(n, p, ApplyPurpose::Apply, &who, T0 + 60_000, CASE)?;
        s.create(&r, 20).await.ctx(CASE)?;
        let forged = StepUpProof {
            binding_digest: swapped.challenge_binding(r.id),
            principal: swapped.principal,
            ..proof(&r, CASE)?
        };
        check_eq(
            CASE,
            &format!("complete, {what}"),
            &s.complete(r.id, &forged, TTL, now).await.err(),
            &mismatch,
        )?;
    }
    // `consume`: the real row, looked up with each swapped value, is refused and stays unspent.
    let r = row(40, p, ApplyPurpose::Apply, &who, T0 + 60_000, CASE)?;
    s.create(&r, 20).await.ctx(CASE)?;
    s.complete(r.id, &proof(&r, CASE)?, TTL, now)
        .await
        .ctx(CASE)?;
    for (what, swapped) in &swaps {
        let k = ApplyKey {
            purpose: swapped.purpose,
            bundle_hash: swapped.bundle_hash,
            base_hash: swapped.base_hash,
            widening_digest: swapped.widening_digest,
            principal: Some(swapped.principal),
        };
        check_eq(
            CASE,
            &format!("consume, {what}"),
            &s.consume(r.id, &k, ApplyId::from_ulid(ulid(500)), at(T0 + 6_000))
                .await
                .err(),
            &mismatch,
        )?;
        check_eq(
            CASE,
            &format!("find_valid, {what}"),
            &s.find_valid(&k, at(T0 + 6_000)).await.ctx(CASE)?,
            &None,
        )?;
    }
    let after = s.get(r.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "unspent", &after.consumed_at, &None)
}

/// A proof is found by its bound values and spent once, with a first apply (no base) included
/// (`auth_019_apply_proof_single_use`).
pub async fn single_use<S: ApplyStepUpStore>(s: &S) -> Outcome {
    const CASE: &str = "auth_019_apply_proof_single_use";
    let p = principal(s, 0, CASE).await?;
    let who = ActorRef::principal(p);
    for (n, with_base) in [(1u128, true), (2, false)] {
        let mut r = row(n, p, ApplyPurpose::Apply, &who, T0 + 60_000, CASE)?;
        if !with_base {
            r.base_hash = None;
            r.binding_digest = r.binding().challenge_binding(r.id);
        }
        s.create(&r, 3).await.ctx(CASE)?;
        let k = key(&r);
        check_eq(
            CASE,
            "before complete",
            &s.find_valid(&k, at(T0 + 5_000)).await.ctx(CASE)?,
            &None,
        )?;
        s.complete(r.id, &proof(&r, CASE)?, TTL, at(T0 + 5_000))
            .await
            .ctx(CASE)?;
        let found = s
            .find_valid(&k, at(T0 + 6_000))
            .await
            .ctx(CASE)?
            .ctx(CASE)?;
        check_eq(CASE, "found", &found.id, &r.id)?;
        // An `APPLY` proof belongs to its human: a key with no principal finds and spends nothing.
        let anyone = ApplyKey {
            principal: None,
            ..k.clone()
        };
        check_eq(
            CASE,
            "apply key without a principal: find",
            &s.find_valid(&anyone, at(T0 + 6_000)).await.ctx(CASE)?,
            &None,
        )?;
        let refused = s
            .consume(r.id, &anyone, ApplyId::from_ulid(ulid(650)), at(T0 + 6_000))
            .await;
        check_eq(
            CASE,
            "apply key without a principal: consume",
            &refused.err(),
            &Some(StoreError::Constraint("binding_mismatch")),
        )?;
        let by = ApplyId::from_ulid(ulid(600 + n));
        let spent = s.consume(r.id, &k, by, at(T0 + 6_000)).await.ctx(CASE)?;
        check_eq(CASE, "spent by", &spent.consumed_by_apply, &Some(by))?;
        check_eq(
            CASE,
            "second consume",
            &s.consume(r.id, &k, by, at(T0 + 7_000)).await.err(),
            &Some(StoreError::Conflict),
        )?;
        check_eq(
            CASE,
            "gone",
            &s.find_valid(&k, at(T0 + 7_000)).await.ctx(CASE)?,
            &None,
        )?;
    }
    // An expired proof is neither found nor spent.
    let r = row(3, p, ApplyPurpose::Preapprove, &who, T0 + 60_000, CASE)?;
    s.create(&r, 3).await.ctx(CASE)?;
    s.complete(r.id, &proof(&r, CASE)?, TTL, at(T0 + 5_000))
        .await
        .ctx(CASE)?;
    let k = key(&r);
    let late = at(T0 + 305_000);
    check_eq(
        CASE,
        "expired find",
        &s.find_valid(&k, late).await.ctx(CASE)?,
        &None,
    )?;
    check_eq(
        CASE,
        "expired consume",
        &s.consume(r.id, &k, ApplyId::from_ulid(ulid(700)), late)
            .await
            .err(),
        &Some(StoreError::Conflict),
    )?;
    check_eq(
        CASE,
        "unknown",
        &s.consume(
            ChallengeId::from_ulid(ulid(99)),
            &k,
            ApplyId::from_ulid(ulid(701)),
            late,
        )
        .await
        .err(),
        &Some(StoreError::NotFound),
    )
}

/// Fail, cancel, abandon, expire and purge.
pub(super) async fn ends_and_purge<S: ApplyStepUpStore>(s: &S) -> Outcome {
    const CASE: &str = "apply_step_up_ends_and_purge";
    let p = principal(s, 0, CASE).await?;
    let who = ActorRef::principal(p);
    let mk = |n: u128, expires: i64| row(n, p, ApplyPurpose::Apply, &who, expires, CASE);
    let (a, b, c, d) = (
        mk(1, T0 + 10_000)?,
        mk(2, T0 + 20_000)?,
        mk(3, T0 + 60_000)?,
        mk(4, T0 + 60_000)?,
    );
    for r in [&a, &b, &c, &d] {
        s.create(r, 10).await.ctx(CASE)?;
    }
    let now = at(T0 + 1_000);
    // fail once; cancel once and then unchanged; unknown ids.
    s.fail(a.id, StepUpFailure::AccessDenied, now)
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "fail again",
        &s.fail(a.id, StepUpFailure::Expired, now).await.err(),
        &Some(StoreError::Conflict),
    )?;
    check_eq(
        CASE,
        "fail unknown",
        &s.fail(
            ChallengeId::from_ulid(ulid(98)),
            StepUpFailure::Expired,
            now,
        )
        .await
        .err(),
        &Some(StoreError::NotFound),
    )?;
    check_eq(
        CASE,
        "cancel",
        &s.cancel(d.id, now).await.ctx(CASE)?,
        &ChallengeState::Cancelled,
    )?;
    check_eq(
        CASE,
        "cancel again",
        &s.cancel(d.id, now).await.ctx(CASE)?,
        &ChallengeState::Cancelled,
    )?;
    check_eq(
        CASE,
        "cancel failed row",
        &s.cancel(a.id, now).await.ctx(CASE)?,
        &ChallengeState::Failed,
    )?;
    check_eq(
        CASE,
        "cancel unknown",
        &s.cancel(ChallengeId::from_ulid(ulid(97)), now).await.err(),
        &Some(StoreError::NotFound),
    )?;
    // expire_due: only past expiry, earliest first, within the limit.
    check_eq(
        CASE,
        "none due",
        &s.expire_due(at(T0 + 5_000), 10).await.ctx(CASE)?,
        &vec![],
    )?;
    check_eq(
        CASE,
        "one due",
        &s.expire_due(at(T0 + 25_000), 1).await.ctx(CASE)?,
        &vec![b.id],
    )?;
    check_eq(
        CASE,
        "state",
        &s.get(b.id).await.ctx(CASE)?.ctx(CASE)?.failure,
        &Some(StepUpFailure::Expired),
    )?;
    // abandon touches only waiting rows: complete `c` first.
    s.complete(c.id, &proof(&c, CASE)?, TTL, at(T0 + 2_000))
        .await
        .ctx(CASE)?;
    let e = mk(5, T0 + 60_000)?;
    s.create(&e, 10).await.ctx(CASE)?;
    check_eq(
        CASE,
        "abandoned",
        &s.abandon_waiting(at(T0 + 3_000)).await.ctx(CASE)?,
        &1,
    )?;
    check_eq(
        CASE,
        "completed untouched",
        &s.get(c.id).await.ctx(CASE)?.ctx(CASE)?.state,
        &ChallengeState::Completed,
    )?;
    check_eq(
        CASE,
        "abandoned state",
        &s.get(e.id).await.ctx(CASE)?.ctx(CASE)?.state,
        &ChallengeState::Abandoned,
    )?;
    // purge: finished rows created before the cutoff go, a still-valid proof stays.
    let cutoff = |ms: i64| at(ms);
    check_eq(
        CASE,
        "purge while valid",
        &s.purge_finished_before(cutoff(T0 + 100_000), 10)
            .await
            .ctx(CASE)?,
        &4,
    )?;
    check_eq(
        CASE,
        "kept",
        &s.get(c.id).await.ctx(CASE)?.map(|r| r.id),
        &Some(c.id),
    )?;
    check_eq(
        CASE,
        "later",
        &s.purge_finished_before(cutoff(T0 + 400_000), 10)
            .await
            .ctx(CASE)?,
        &1,
    )?;
    check_eq(CASE, "gone", &s.get(c.id).await.ctx(CASE)?, &None)
}

/// `verify_binding` on a row read back, and on copies changed one column at a time (the stored
/// half of this is in the backend tests).
pub(super) async fn verify_binding_catches_changes<S: ApplyStepUpStore>(s: &S) -> Outcome {
    const CASE: &str = "apply_step_up_verify_binding";
    let p = principal(s, 0, CASE).await?;
    let who = ActorRef::principal(p);
    let r = row(1, p, ApplyPurpose::Apply, &who, T0 + 60_000, CASE)?;
    s.create(&r, 3).await.ctx(CASE)?;
    let read = s.get(r.id).await.ctx(CASE)?.ctx(CASE)?;
    check_eq(CASE, "intact", &read.verify_binding(), &Ok(()))?;
    let changes: Vec<(&str, ApplyStepUp)> = vec![
        (
            "summary",
            ApplyStepUp {
                summary_json: format!("{} ", read.summary_json),
                ..read.clone()
            },
        ),
        (
            "digest column",
            ApplyStepUp {
                widening_digest: [1; 32],
                ..read.clone()
            },
        ),
        (
            "bundle",
            ApplyStepUp {
                bundle_hash: BundleHash::from_bytes([9; 32]),
                ..read.clone()
            },
        ),
        (
            "base",
            ApplyStepUp {
                base_hash: None,
                ..read.clone()
            },
        ),
        (
            "purpose",
            ApplyStepUp {
                purpose: ApplyPurpose::Preapprove,
                ..read.clone()
            },
        ),
        (
            "principal",
            ApplyStepUp {
                principal_id: PrincipalId::from_ulid(ulid(5)),
                ..read.clone()
            },
        ),
    ];
    for (what, bad) in changes {
        check_eq(
            CASE,
            what,
            &bad.verify_binding(),
            &Err(StoreError::Constraint("binding_mismatch")),
        )?;
    }
    Ok(())
}
