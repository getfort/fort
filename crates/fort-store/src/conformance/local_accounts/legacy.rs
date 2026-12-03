//! The upgrade path of one person, one local account (SPA-636): an approve cast with a local
//! account before version 13, which records no person, never counts toward a quorum that the
//! same person completes with a second account after the upgrade.
use super::super::fixtures::{approval, world};
use super::decisions::local_unit;
use super::{Ctx, DecideRow, LocalStore, Outcome, active, active_unit, check_eq};
use crate::StoreError;
use crate::repos::ApprovalRepo;
use crate::types::LocalPersonAttestation;
use fort_core::approval::{Decision, VoidReason};
use fort_core::ledger::payload::EntryBody;
use fort_core::{ActorRef, PrincipalId};

/// Runs the case. `forget` clears the person of one account, as a version-12 row holds it: the
/// upgrade adds the column empty, and only root's attest fills it.
pub async fn legacy_vote_voided<S: LocalStore>(
    store: &S,
    forget: impl AsyncFn(&S, PrincipalId),
) -> Outcome {
    // contract: APR-003 (SPA-636, Codex P0 on #441: an earlier local approve whose account has
    // no person recorded is void when a later approve would reach the quorum; the same person
    // cannot be counted twice across the upgrade); APR-021
    const CASE: &str = "apr_003_legacy_vote_voided_at_quorum";
    let w0 = world(store, false, CASE).await?;
    let mut ask = approval(&w0, 7200, 4, CASE)?;
    ask.required_approvals = 2;
    let _ = store.open(&ask, &[]).await.ctx(CASE)?;
    // Account A votes before the upgrade.
    let first = active(store, 5030).await?;
    let person = first.person.clone().ctx(CASE)?;
    let vote = local_unit(store, &ask, &w0, &first, 7201, Decision::Approve).await?;
    check_eq(
        CASE,
        "below quorum",
        &store.decide_and_grant(&vote).await.ctx(CASE)?,
        &DecideRow::Recorded { have: 1, need: 2 },
    )?;
    forget(store, first.principal_id).await;
    // After the upgrade root names the same person on a second account B, which votes.
    let mut unit = super::account(5031)?;
    unit.person = Some(person.clone());
    let second = active_unit(store, &unit, 5031).await?;
    let vote = local_unit(store, &ask, &w0, &second, 7202, Decision::Approve).await?;
    check_eq(
        CASE,
        "the same person never reaches the quorum",
        &store.decide_and_grant(&vote).await.ctx(CASE)?,
        &DecideRow::Recorded { have: 1, need: 2 },
    )?;
    let rows = ApprovalRepo::get(store, ask.id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?
        .1;
    let old = rows
        .iter()
        .find(|d| d.principal_id == Some(first.principal_id))
        .ctx(CASE)?;
    check_eq(
        CASE,
        "the legacy vote is void",
        &old.voided.map(|(_, r)| r),
        &Some(VoidReason::CredentialChanged),
    )?;
    let ledgered = store.pending(500).await.ctx(CASE)?.iter().any(|o| {
        matches!(o.draft.body(), EntryBody::ApprovalDecisionVoided(v)
            if v.principal_id == first.principal_id)
    });
    check_eq(CASE, "void ledgered", &ledgered, &true)?;
    // A can no longer take the person B holds.
    let taken = LocalPersonAttestation {
        org_id: first.org_id.clone(),
        principal_id: first.principal_id,
        person,
        by: ActorRef::break_glass(0),
        now: vote.now,
    };
    check_eq(
        CASE,
        "the person is taken",
        &store.attest_person(&taken).await.err(),
        &Some(StoreError::Constraint("local_accounts_person")),
    )
}
