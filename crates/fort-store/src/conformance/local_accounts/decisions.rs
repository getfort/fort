//! Epoch revocation, final quorum and OIDC-only refusal cases.
use super::super::fixtures::{EXPIRY, approval, challenge, human_unit, world};
use super::fixtures::{Change, apply_change, restore};
use super::{
    Ctx, DecideRow, DecisionUnit, LocalAccount, LocalCredentialRevocation, LocalStore,
    LocalTemporaryReset, OrgId, OutboxItem, Outcome, PhcHash, T0, active, at, check_eq, guard,
};
use crate::repos::ApprovalRepo;
use fort_core::approval::{Decision, StepUpMethod, StepUpVia};
use fort_core::policy_ir::StepUpRequirement;

pub(super) async fn run<S: LocalStore>(fresh: &impl AsyncFn() -> S) -> Outcome {
    for how in [
        Change::Reset,
        Change::Revoke,
        Change::Disable,
        Change::DisableReenable,
    ] {
        for first in [true, false] {
            for decision in [Decision::Approve, Decision::Deny] {
                auth_017_decision_reset_serializes(&fresh().await, first, decision, how).await?;
            }
        }
        auth_016_old_vote_voided_at_quorum(&fresh().await, how).await?;
    }
    oidc_only(&fresh().await).await?;
    local_method_cannot_be_laundered(&fresh().await).await?;
    method_and_org_isolation(&fresh().await).await
}

pub(super) async fn local_unit(
    store: &impl LocalStore,
    account: &fort_core::approval::Approval,
    world_fixture: &super::super::fixtures::World,
    principal: &LocalAccount,
    sequence: u128,
    decision: Decision,
) -> Result<DecisionUnit, super::super::Failure> {
    const CASE: &str = "local_decision_fixture";
    let mut connection = challenge(account, principal.principal_id, sequence, 9, EXPIRY, CASE)?;
    connection.method = StepUpMethod::LocalPassword;
    connection.decision = decision;
    connection.local_credential_epoch = Some(principal.credential_epoch);
    store.create(&connection, 3).await.ctx(CASE)?;
    let mut unit = human_unit(
        account,
        world_fixture,
        principal.principal_id,
        Some((connection.id, Some(9))),
        sequence,
        CASE,
    )?;
    unit.decision = decision;
    if decision == Decision::Deny {
        unit.grant = None;
    }
    unit.local_credential_epoch = Some(principal.credential_epoch);
    unit.via = StepUpVia::LocalPassword;
    unit.step_up_ref = format!(
        "local_password:{}:{}",
        connection.id,
        principal.credential_epoch.get()
    );
    Ok(unit)
}
async fn auth_017_decision_reset_serializes(
    store: &impl LocalStore,
    change_first: bool,
    decision: Decision,
    how: Change,
) -> Outcome {
    // contract: AUTH-017, AUTH-016, APR-006, LED-017
    const CASE: &str = "auth_017_decision_reset_serializes";
    let world_fixture = world(store, false, CASE).await?;
    let account = approval(&world_fixture, 7000, 4, CASE)?;
    let _ = store.open(&account, &[]).await.ctx(CASE)?;
    let principal = active(store, 5009).await?;
    let unit = local_unit(store, &account, &world_fixture, &principal, 7001, decision).await?;
    if change_first {
        apply_change(store, &principal, how).await?;
    }
    let before = snapshot(store, account.id, &unit).await?;
    let result = store.decide_and_grant(&unit).await.ctx(CASE)?;
    if change_first {
        check_eq(
            CASE,
            "stale proof refuses",
            &result,
            &DecideRow::CredentialChanged,
        )?;
        check_eq(
            CASE,
            "refusal changes no rows or outbox",
            &snapshot(store, account.id, &unit).await?,
            &before,
        )
    } else {
        let expected = if decision == Decision::Deny {
            DecideRow::Denied
        } else {
            DecideRow::Approved {
                grant: unit.grant.as_ref().ctx(CASE)?.id,
            }
        };
        check_eq(CASE, "decision committed first", &result, &expected)?;
        let committed = snapshot(store, account.id, &unit).await?;
        apply_change(store, &principal, how).await?;
        let mut after = snapshot(store, account.id, &unit).await?;
        check_eq(
            CASE,
            "credential mutation adds audit",
            &(after.outbox.len() > committed.outbox.len()),
            &true,
        )?;
        after.outbox.clone_from(&committed.outbox);
        check_eq(
            CASE,
            "decision grant and completed challenge preserved",
            &after,
            &committed,
        )
    }
}
async fn auth_016_old_vote_voided_at_quorum(store: &impl LocalStore, how: Change) -> Outcome {
    // contract: AUTH-016, APR-006, LED-017
    use fort_core::approval::VoidReason;
    const CASE: &str = "auth_016_old_vote_voided_at_quorum";
    let world_fixture = world(store, false, CASE).await?;
    let mut account = approval(&world_fixture, 7100, 4, CASE)?;
    account.required_approvals = 2;
    let _ = store.open(&account, &[]).await.ctx(CASE)?;
    let principal = active(store, 5010).await?;
    let second = active(store, 5011).await?;
    let unit = local_unit(
        store,
        &account,
        &world_fixture,
        &principal,
        7101,
        Decision::Approve,
    )
    .await?;
    check_eq(
        CASE,
        "below quorum",
        &store.decide_and_grant(&unit).await.ctx(CASE)?,
        &DecideRow::Recorded { have: 1, need: 2 },
    )?;
    apply_change(store, &principal, how).await?;
    let vote = local_unit(
        store,
        &account,
        &world_fixture,
        &second,
        7102,
        Decision::Approve,
    )
    .await?;
    check_eq(
        CASE,
        "old vote cannot grant",
        &store.decide_and_grant(&vote).await.ctx(CASE)?,
        &DecideRow::Recorded { have: 1, need: 2 },
    )?;
    let rows = ApprovalRepo::get(store, account.id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?
        .1;
    let reason = if matches!(how, Change::Disable) {
        VoidReason::Disabled
    } else {
        VoidReason::CredentialChanged
    };
    check_eq(
        CASE,
        "exact void reason",
        &rows.first().ctx(CASE)?.voided.map(|(_, row)| row),
        &Some(reason),
    )?;
    let ledgered=store.pending(500).await.ctx(CASE)?.iter().any(|epoch|matches!(epoch.draft.body(),fort_core::ledger::payload::EntryBody::ApprovalDecisionVoided(vote) if vote.principal_id==principal.principal_id&&vote.reason==reason));
    check_eq(CASE, "void ledgered", &ledgered, &true)?;
    quorum_finish(store, &account, &world_fixture, &principal).await
}
async fn oidc_only(store: &impl LocalStore) -> Outcome {
    // contract: AUTH-014
    const CASE: &str = "auth_014_local_oidc_only_approve_and_deny_refused";
    let world_fixture = world(store, false, CASE).await?;
    let mut account = approval(&world_fixture, 7200, 4, CASE)?;
    account.step_up = StepUpRequirement::Oidc;
    let _ = store.open(&account, &[]).await.ctx(CASE)?;
    let principal = active(store, 5012).await?;
    let mut connection = challenge(&account, principal.principal_id, 7201, 9, EXPIRY, CASE)?;
    connection.method = StepUpMethod::LocalPassword;
    connection.local_credential_epoch = Some(principal.credential_epoch);
    check_eq(
        CASE,
        "cannot create local challenge",
        &store.create(&connection, 3).await.err(),
        &Some(crate::StoreError::Constraint("local_challenge")),
    )?;
    for decision in [Decision::Approve, Decision::Deny] {
        let mut unit = human_unit(
            &account,
            &world_fixture,
            principal.principal_id,
            Some((connection.id, Some(9))),
            7202,
            CASE,
        )?;
        unit.via = StepUpVia::LocalPassword;
        unit.local_credential_epoch = Some(principal.credential_epoch);
        unit.decision = decision;
        if decision == Decision::Deny {
            unit.grant = None;
        }
        check_eq(
            CASE,
            "OIDC required for both decisions",
            &store.decide_and_grant(&unit).await.err(),
            &Some(crate::StoreError::Constraint("decision_via")),
        )?;
    }
    Ok(())
}

async fn local_method_cannot_be_laundered(store: &impl LocalStore) -> Outcome {
    // contract: AUTH-014, AUTH-016, AUTH-017
    const CASE: &str = "auth_014_local_principal_requires_local_method";
    let world_fixture = world(store, false, CASE).await?;
    let account = approval(&world_fixture, 7300, 4, CASE)?;
    let _ = store.open(&account, &[]).await.ctx(CASE)?;
    let principal = active(store, 5013).await?;
    for state in 0..3 {
        if state == 1 {
            store
                .revoke_credentials(&LocalCredentialRevocation {
                    guard: guard(&principal),
                })
                .await
                .ctx(CASE)?;
        }
        if state == 2 {
            apply_change(store, &principal, Change::Disable).await?;
        }
        for method in [
            StepUpMethod::OidcDevice {
                issuer: "corp".parse().ctx(CASE)?,
            },
            StepUpMethod::Slack,
        ] {
            let mut connection =
                challenge(&account, principal.principal_id, 7301, 9, EXPIRY, CASE)?;
            connection.method = method;
            check_eq(
                CASE,
                "nonlocal challenge cannot target local human",
                &store.create(&connection, 3).await.err(),
                &Some(crate::StoreError::Constraint("local_method_required")),
            )?;
        }
        for via in [StepUpVia::Oidc, StepUpVia::Slack] {
            let connection = challenge(&account, principal.principal_id, 7302, 9, EXPIRY, CASE)?;
            let mut unit = human_unit(
                &account,
                &world_fixture,
                principal.principal_id,
                if via == StepUpVia::Oidc {
                    Some((connection.id, Some(9)))
                } else {
                    None
                },
                7303,
                CASE,
            )?;
            unit.via = via;
            check_eq(
                CASE,
                "nonlocal decision cannot target local human",
                &store.decide_and_grant(&unit).await.err(),
                &Some(crate::StoreError::Constraint("local_method_required")),
            )?;
        }
    }
    Ok(())
}

/// Concurrent revocation/final-decision exercise, identical for both backends.
pub async fn race_reset_decide<S: LocalStore + 'static>(store: std::sync::Arc<S>) -> Outcome {
    // contract: AUTH-017, APR-006
    const CASE: &str = "auth_017_concurrent_reset_decide";
    let world_fixture = world(store.as_ref(), false, CASE).await?;
    let account = approval(&world_fixture, 7400, 4, CASE)?;
    let _ = store.open(&account, &[]).await.ctx(CASE)?;
    let principal = active(store.as_ref(), 5014).await?;
    let unit = local_unit(
        store.as_ref(),
        &account,
        &world_fixture,
        &principal,
        7401,
        Decision::Approve,
    )
    .await?;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(2));
    let (ds, db, rs, rb) = (store.clone(), barrier.clone(), store.clone(), barrier);
    let guard = guard(&principal);
    let d = tokio::spawn(async move {
        db.wait().await;
        ds.decide_and_grant(&unit).await
    });
    let row = tokio::spawn(async move {
        rb.wait().await;
        rs.reset_temporary(&LocalTemporaryReset {
            guard,
            phc_hash: PhcHash("concurrent-reset".into()),
            pepper_id: "local-password-v1".into(),
            expires_at: at(T0 + 86_400_000),
        })
        .await
    });
    row.await.ctx(CASE)?.ctx(CASE)?;
    let result = d.await.ctx(CASE)?.ctx(CASE)?;
    let rows = ApprovalRepo::get(store.as_ref(), account.id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?
        .1;
    let allowed = match result {
        DecideRow::Approved { .. } => rows.len() == 1,
        DecideRow::CredentialChanged => rows.is_empty(),
        _ => false,
    };
    check_eq(CASE, "only serial outcomes", &allowed, &true)
}

async fn method_and_org_isolation(store: &impl LocalStore) -> Outcome {
    // contract: AUTH-014, AUTH-017, ARC-012
    const CASE: &str = "auth_017_method_and_org_isolation";
    let world_fixture = world(store, false, CASE).await?;
    let account = approval(&world_fixture, 7500, 4, CASE)?;
    let _ = store.open(&account, &[]).await.ctx(CASE)?;
    let principal = super::active_in_org(store, 5015, OrgId::new("other").ctx(CASE)?).await?;
    let mut connection = challenge(&account, principal.principal_id, 7501, 9, EXPIRY, CASE)?;
    connection.method = StepUpMethod::LocalPassword;
    connection.local_credential_epoch = Some(principal.credential_epoch);
    check_eq(
        CASE,
        "cross-org local challenge refuses",
        &store.create(&connection, 3).await.err(),
        &Some(crate::StoreError::Conflict),
    )?;
    let mut unit = human_unit(
        &account,
        &world_fixture,
        principal.principal_id,
        Some((connection.id, Some(9))),
        7502,
        CASE,
    )?;
    unit.via = StepUpVia::LocalPassword;
    unit.local_credential_epoch = Some(principal.credential_epoch);
    check_eq(
        CASE,
        "cross-org local decision refuses",
        &store.decide_and_grant(&unit).await.ctx(CASE)?,
        &DecideRow::CredentialChanged,
    )?;
    let mut connection = challenge(&account, world_fixture.principal, 7503, 9, EXPIRY, CASE)?;
    connection.method = StepUpMethod::Slack;
    store.create(&connection, 3).await.ctx(CASE)?;
    let unit = human_unit(
        &account,
        &world_fixture,
        world_fixture.principal,
        Some((connection.id, Some(9))),
        7504,
        CASE,
    )?;
    check_eq(
        CASE,
        "OIDC proof cannot consume Slack challenge",
        &store.decide_and_grant(&unit).await.ctx(CASE)?,
        &DecideRow::ChallengeMismatch,
    )
}

/// Creates a complete local decision using public fixture repository APIs.
pub async fn prepared_decision(
    store: &impl LocalStore,
) -> Result<(fort_core::approval::Approval, DecisionUnit), super::super::Failure> {
    const CASE: &str = "local_atomic_decision_fixture";
    let world_fixture = world(store, false, CASE).await?;
    let account = approval(&world_fixture, 7600, 4, CASE)?;
    let _ = store.open(&account, &[]).await.ctx(CASE)?;
    let principal = active(store, 5016).await?;
    let unit = local_unit(
        store,
        &account,
        &world_fixture,
        &principal,
        7601,
        Decision::Approve,
    )
    .await?;
    Ok((account, unit))
}

#[derive(Debug, PartialEq, Eq)]
struct DecisionSnapshot {
    approval: Option<(
        fort_core::approval::Approval,
        Vec<fort_core::approval::ApprovalDecisionRecord>,
    )>,
    challenge: Option<fort_core::approval::StepUpChallenge>,
    grant: Option<fort_core::approval::Grant>,
    outbox: Vec<OutboxItem>,
}
async fn snapshot(
    store: &impl LocalStore,
    id: fort_core::ApprovalId,
    unit: &DecisionUnit,
) -> Result<DecisionSnapshot, super::super::Failure> {
    const CASE: &str = "local_transaction_snapshot";
    Ok(DecisionSnapshot {
        approval: ApprovalRepo::get(store, id).await.ctx(CASE)?,
        challenge: crate::repos::StepUpRepo::get(store, unit.challenge_id.ctx(CASE)?)
            .await
            .ctx(CASE)?,
        grant: crate::repos::GrantRepo::for_approval(store, id)
            .await
            .ctx(CASE)?,
        outbox: store.pending(500).await.ctx(CASE)?,
    })
}

async fn quorum_finish(
    store: &impl LocalStore,
    account: &fort_core::approval::Approval,
    world_fixture: &super::super::fixtures::World,
    principal: &LocalAccount,
) -> Outcome {
    const CASE: &str = "auth_016_old_vote_voided_at_quorum";
    let restored = restore(store, principal).await?;
    let replay = local_unit(
        store,
        account,
        world_fixture,
        &restored,
        7103,
        Decision::Approve,
    )
    .await?;
    let before = store.pending(500).await.ctx(CASE)?;
    check_eq(
        CASE,
        "voided human cannot vote again",
        &store.decide_and_grant(&replay).await.ctx(CASE)?,
        &DecideRow::AlreadyDecided,
    )?;
    check_eq(
        CASE,
        "replay writes nothing",
        &store.pending(500).await.ctx(CASE)?,
        &before,
    )?;
    let carol = active(store, 5018).await?;
    let last = local_unit(
        store,
        account,
        world_fixture,
        &carol,
        7104,
        Decision::Approve,
    )
    .await?;
    check_eq(
        CASE,
        "third valid human reaches quorum",
        &store.decide_and_grant(&last).await.ctx(CASE)?,
        &DecideRow::Approved {
            grant: last.grant.as_ref().ctx(CASE)?.id,
        },
    )?;
    let rows = ApprovalRepo::get(store, account.id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?
        .1;
    check_eq(
        CASE,
        "replay row retained",
        &rows
            .iter()
            .filter(|d| d.principal_id == Some(principal.principal_id))
            .count(),
        &1,
    )
}
