//! Fake credential transitions (same conformance suite as SQLite).
use super::{
    LocalAccount, LocalAccountState, LocalCredentialRevocation, LocalDelivery, LocalPasswordChange,
    LocalTemporaryReset, R, State, StoreError, expiry,
};
impl State {
    pub(super) fn local_delivery(
        &mut self,
        unit: &LocalDelivery,
    ) -> Result<LocalAccount, StoreError> {
        let mut account = self.local_checked(&unit.guard, true)?;
        if account.state != LocalAccountState::DeliveryPending
            || account.password_phc.is_none()
            || account
                .temporary_expires_at
                .is_none_or(|epoch| epoch <= unit.guard.now)
        {
            return Err(StoreError::Conflict);
        }
        account.state = LocalAccountState::SetupRequired;
        self.local_finish(account, &unit.guard, R::DeliveryActivated, false)
    }
    pub(super) fn local_change(
        &mut self,
        unit: &LocalPasswordChange,
    ) -> Result<LocalAccount, StoreError> {
        let mut account = self.local_checked(&unit.guard, true)?;
        if account.state != LocalAccountState::Active
            || unit.phc_hash.0.is_empty()
            || unit.pepper_id.is_empty()
        {
            return Err(StoreError::Conflict);
        }
        Self::local_advance(&mut account, &unit.guard)?;
        account.password_phc = Some(unit.phc_hash.clone());
        account.pepper_id.clone_from(&unit.pepper_id);
        self.local_finish(account, &unit.guard, R::PasswordChanged, true)
    }
    pub(super) fn local_reset(
        &mut self,
        unit: &LocalTemporaryReset,
    ) -> Result<LocalAccount, StoreError> {
        expiry(unit.guard.now, unit.expires_at, 86_400_000)?;
        if unit.phc_hash.0.is_empty() || unit.pepper_id.is_empty() {
            return Err(StoreError::Constraint("local_verifier"));
        }
        let mut account = self.local_checked(&unit.guard, true)?;
        Self::local_advance(&mut account, &unit.guard)?;
        account.state = LocalAccountState::DeliveryPending;
        account.password_phc = Some(unit.phc_hash.clone());
        account.pepper_id.clone_from(&unit.pepper_id);
        account.temporary_expires_at = Some(unit.expires_at);
        account.temporary_exchanged_at = None;
        self.local_finish(account, &unit.guard, R::ResetStaged, true)
    }
    pub(super) fn local_revoke(
        &mut self,
        unit: &LocalCredentialRevocation,
    ) -> Result<LocalAccount, StoreError> {
        let mut account = self.local_checked(&unit.guard, false)?;
        Self::local_advance(&mut account, &unit.guard)?;
        Self::local_clear(&mut account);
        self.local_finish(account, &unit.guard, R::Revoked, true)
    }
}
