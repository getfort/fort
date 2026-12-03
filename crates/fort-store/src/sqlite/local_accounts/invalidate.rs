//! Credential invalidation participates in the caller's state transaction.
use super::{
    super::{approvals::rows::db_error, outbox, stepup},
    rows,
};
use crate::{
    StoreError,
    types::{LocalAccount, LocalAccountState, LocalEpochGuard},
};
use fort_core::approval::{ChallengeState, StepUpFailure};
use fort_core::ledger::payload::{LocalCredentialChangeReason as R, StepUpCause};
use fort_core::{ActorRef, OrgId, PrincipalId, TimestampMs};
use sqlx::SqliteConnection;

pub(super) async fn derived(
    connection: &mut SqliteConnection,
    guard: &LocalEpochGuard,
) -> Result<(), StoreError> {
    let (principal, org, at) = (
        guard.principal_id.to_string(),
        guard.org_id.as_str(),
        guard.now.as_millis(),
    );
    sqlx::query!("UPDATE local_setup_tickets SET consumed_at=?1 WHERE principal_id=?2 AND org_id=?3 AND consumed_at IS NULL",at,principal,org).execute(&mut *connection).await.map_err(db_error)?;
    let ids=sqlx::query_scalar!("SELECT id FROM step_up_challenges WHERE principal_id=?1 AND org_id=?2 AND method='local_password' AND state='waiting'",principal,org).fetch_all(&mut *connection).await.map_err(db_error)?;
    for id in ids {
        stepup::end_challenge(
            connection,
            &id,
            ChallengeState::Failed,
            Some(StepUpFailure::Ineligible),
            StepUpCause::Ineligible,
            guard.now,
        )
        .await?;
    }
    Ok(())
}
/// Hook for the existing `IdentityRepo::set_disabled` transaction; preserves permanent PHCs.
pub(in crate::sqlite) async fn disabled(
    connection: &mut SqliteConnection,
    id: &PrincipalId,
    disabled: bool,
    at: TimestampMs,
    by: &ActorRef,
) -> Result<(), StoreError> {
    let principal = id.to_string();
    let row = sqlx::query!(
        "SELECT org_id,kind,disabled_at FROM principals WHERE id=?1",
        principal
    )
    .fetch_optional(&mut *connection)
    .await
    .map_err(db_error)?
    .ok_or(StoreError::NotFound)?;
    if row.kind != "local_user" || row.disabled_at.is_some() == disabled {
        return Ok(());
    }
    let org = OrgId::new(row.org_id).map_err(|_| StoreError::Corrupt)?;
    let old = rows::get(connection, &org, id)
        .await?
        .ok_or(StoreError::Corrupt)?;
    let guard = LocalEpochGuard {
        org_id: org,
        principal_id: *id,
        expected_epoch: old.credential_epoch,
        now: at,
        by: by.clone(),
    };
    let mut account = old.clone();
    advance(&mut account, &guard)?;
    if disabled && account.state != LocalAccountState::Active {
        clear(&mut account);
    }
    rows::save(connection, &old, &account).await?;
    derived(connection, &guard).await?;
    outbox::insert(
        connection,
        &[rows::event(
            &account,
            &guard,
            if disabled { R::Disabled } else { R::Enabled },
        )?],
    )
    .await
}
pub(super) fn advance(
    account: &mut LocalAccount,
    guard: &LocalEpochGuard,
) -> Result<(), StoreError> {
    account.credential_epoch = account
        .credential_epoch
        .next()
        .map_err(|_| StoreError::Constraint("local_epoch_exhausted"))?;
    account.credential_changed_at = guard.now;
    account.credential_changed_by = guard.by.clone();
    Ok(())
}
pub(super) fn clear(account: &mut LocalAccount) {
    account.state = LocalAccountState::ResetRequired;
    account.password_phc = None;
    account.temporary_expires_at = None;
    account.temporary_exchanged_at = None;
}
