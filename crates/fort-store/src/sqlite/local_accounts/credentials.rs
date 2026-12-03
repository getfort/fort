//! Delivery, permanent replacement and root credential revocation.
use super::{
    super::{
        approvals::rows::{begin, commit},
        outbox,
        pool::SqliteDb,
    },
    invalidate, provision, rows,
};
use crate::{
    StoreError,
    types::{
        LocalAccount, LocalAccountState, LocalCredentialRevocation, LocalDelivery,
        LocalPasswordChange, LocalTemporaryReset,
    },
};
use fort_core::ledger::payload::LocalCredentialChangeReason as R;
pub(super) async fn delivery(
    db: &SqliteDb,
    unit: &LocalDelivery,
) -> Result<LocalAccount, StoreError> {
    let mut tx = begin(db).await?;
    let old = rows::checked(&mut tx, &unit.guard, true).await?;
    let mut account = old.clone();
    if account.state != LocalAccountState::DeliveryPending
        || account.password_phc.is_none()
        || account
            .temporary_expires_at
            .is_none_or(|epoch| epoch <= unit.guard.now)
    {
        return Err(StoreError::Conflict);
    }
    account.state = LocalAccountState::SetupRequired;
    rows::save(&mut tx, &old, &account).await?;
    outbox::insert(
        &mut tx,
        &[rows::event(&account, &unit.guard, R::DeliveryActivated)?],
    )
    .await?;
    commit(tx).await?;
    Ok(account)
}
pub(super) async fn change(
    db: &SqliteDb,
    unit: &LocalPasswordChange,
) -> Result<LocalAccount, StoreError> {
    let mut tx = begin(db).await?;
    let old = rows::checked(&mut tx, &unit.guard, true).await?;
    let mut account = old.clone();
    if account.state != LocalAccountState::Active
        || unit.phc_hash.0.is_empty()
        || unit.pepper_id.is_empty()
    {
        return Err(StoreError::Conflict);
    }
    invalidate::advance(&mut account, &unit.guard)?;
    account.password_phc = Some(unit.phc_hash.clone());
    account.pepper_id.clone_from(&unit.pepper_id);
    rows::save(&mut tx, &old, &account).await?;
    invalidate::derived(&mut tx, &unit.guard).await?;
    outbox::insert(
        &mut tx,
        &[rows::event(&account, &unit.guard, R::PasswordChanged)?],
    )
    .await?;
    commit(tx).await?;
    Ok(account)
}
pub(super) async fn reset(
    db: &SqliteDb,
    unit: &LocalTemporaryReset,
) -> Result<LocalAccount, StoreError> {
    provision::expiry(unit.guard.now, unit.expires_at, 86_400_000)?;
    if unit.phc_hash.0.is_empty() || unit.pepper_id.is_empty() {
        return Err(StoreError::Constraint("local_verifier"));
    }
    let mut tx = begin(db).await?;
    let old = rows::checked(&mut tx, &unit.guard, true).await?;
    let mut account = old.clone();
    invalidate::advance(&mut account, &unit.guard)?;
    account.state = LocalAccountState::DeliveryPending;
    account.password_phc = Some(unit.phc_hash.clone());
    account.pepper_id.clone_from(&unit.pepper_id);
    account.temporary_expires_at = Some(unit.expires_at);
    account.temporary_exchanged_at = None;
    rows::save(&mut tx, &old, &account).await?;
    invalidate::derived(&mut tx, &unit.guard).await?;
    outbox::insert(
        &mut tx,
        &[rows::event(&account, &unit.guard, R::ResetStaged)?],
    )
    .await?;
    commit(tx).await?;
    Ok(account)
}
pub(super) async fn revoke(
    db: &SqliteDb,
    unit: &LocalCredentialRevocation,
) -> Result<LocalAccount, StoreError> {
    let mut tx = begin(db).await?;
    let old = rows::checked(&mut tx, &unit.guard, false).await?;
    let mut account = old.clone();
    invalidate::advance(&mut account, &unit.guard)?;
    invalidate::clear(&mut account);
    rows::save(&mut tx, &old, &account).await?;
    invalidate::derived(&mut tx, &unit.guard).await?;
    outbox::insert(&mut tx, &[rows::event(&account, &unit.guard, R::Revoked)?]).await?;
    commit(tx).await?;
    Ok(account)
}
