//! Temporary authentication consumption and permanent setup, each atomic with evidence.
use super::{
    super::{
        approvals::rows::{begin, commit, constraint, db_error},
        outbox,
        pool::SqliteDb,
    },
    invalidate, provision, rows,
};
use crate::{
    StoreError,
    types::{
        LocalAccount, LocalAccountState, LocalPasswordActivation, LocalSetupTicket,
        LocalTemporaryExchange,
    },
};
use fort_core::ledger::payload::LocalCredentialChangeReason as R;
pub(super) async fn exchange(
    db: &SqliteDb,
    unit: &LocalTemporaryExchange,
) -> Result<LocalSetupTicket, StoreError> {
    provision::expiry(unit.guard.now, unit.expires_at, 600_000)?;
    let mut tx = begin(db).await?;
    let old = rows::checked(&mut tx, &unit.guard, true).await?;
    let mut account = old.clone();
    if account.state != LocalAccountState::SetupRequired
        || account.password_phc.is_none()
        || account.temporary_exchanged_at.is_some()
        || account
            .temporary_expires_at
            .is_none_or(|epoch| epoch < unit.expires_at)
    {
        return Err(StoreError::Conflict);
    }
    account.temporary_exchanged_at = Some(unit.guard.now);
    rows::save(&mut tx, &old, &account).await?;
    let (principal, org, epoch, at, exp) = (
        account.principal_id.to_string(),
        account.org_id.as_str(),
        account.credential_epoch.get(),
        unit.guard.now.as_millis(),
        unit.expires_at.as_millis(),
    );
    let hash = unit.ticket_hash.0.as_slice();
    sqlx::query!("INSERT INTO local_setup_tickets(hash,org_id,principal_id,credential_epoch,created_at,expires_at) VALUES(?1,?2,?3,?4,?5,?6)",hash,org,principal,epoch,at,exp).execute(&mut *tx).await.map_err(constraint("local_setup_ticket"))?;
    outbox::insert(
        &mut tx,
        &[rows::event(&account, &unit.guard, R::TemporaryConsumed)?],
    )
    .await?;
    commit(tx).await?;
    Ok(LocalSetupTicket {
        hash: unit.ticket_hash,
        org_id: account.org_id,
        principal_id: account.principal_id,
        credential_epoch: account.credential_epoch,
        created_at: unit.guard.now,
        expires_at: unit.expires_at,
        consumed_at: None,
    })
}
pub(super) async fn activate(
    db: &SqliteDb,
    unit: &LocalPasswordActivation,
) -> Result<LocalAccount, StoreError> {
    if unit.phc_hash.0.is_empty() || unit.pepper_id.is_empty() {
        return Err(StoreError::Constraint("local_verifier"));
    }
    let mut tx = begin(db).await?;
    let old = rows::checked(&mut tx, &unit.guard, true).await?;
    let mut account = old.clone();
    if account.state != LocalAccountState::SetupRequired
        || account.temporary_exchanged_at.is_none()
        || account.password_phc.is_none()
    {
        return Err(StoreError::Conflict);
    }
    let (hash, org, principal, epoch, at) = (
        unit.ticket_hash.0.as_slice(),
        account.org_id.as_str(),
        account.principal_id.to_string(),
        account.credential_epoch.get(),
        unit.guard.now.as_millis(),
    );
    let sequence=sqlx::query!("UPDATE local_setup_tickets SET consumed_at=?1 WHERE hash=?2 AND org_id=?3 AND principal_id=?4 AND credential_epoch=?5 AND consumed_at IS NULL AND expires_at>?1",at,hash,org,principal,epoch).execute(&mut *tx).await.map_err(db_error)?;
    if sequence.rows_affected() != 1 {
        return Err(StoreError::Conflict);
    }
    invalidate::advance(&mut account, &unit.guard)?;
    account.state = LocalAccountState::Active;
    account.password_phc = Some(unit.phc_hash.clone());
    account.pepper_id.clone_from(&unit.pepper_id);
    account.temporary_expires_at = None;
    account.temporary_exchanged_at = None;
    rows::save(&mut tx, &old, &account).await?;
    invalidate::derived(&mut tx, &unit.guard).await?;
    outbox::insert(
        &mut tx,
        &[rows::event(&account, &unit.guard, R::PasswordSet)?],
    )
    .await?;
    commit(tx).await?;
    Ok(account)
}
