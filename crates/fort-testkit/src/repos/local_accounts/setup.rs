//! Fake temporary exchange and setup activation.
use super::{
    LocalAccount, LocalAccountState, LocalPasswordActivation, LocalSetupTicket,
    LocalTemporaryExchange, R, State, StoreError, expiry,
};
impl State {
    pub(super) fn local_exchange(
        &mut self,
        unit: &LocalTemporaryExchange,
    ) -> Result<LocalSetupTicket, StoreError> {
        expiry(unit.guard.now, unit.expires_at, 600_000)?;
        let mut account = self.local_checked(&unit.guard, true)?;
        if account.state != LocalAccountState::SetupRequired
            || account.password_phc.is_none()
            || account.temporary_exchanged_at.is_some()
            || account
                .temporary_expires_at
                .is_none_or(|epoch| epoch < unit.expires_at)
        {
            return Err(StoreError::Conflict);
        }
        if self.local_setup_tickets.contains_key(&unit.ticket_hash)
            || self
                .local_setup_tickets
                .values()
                .any(|task| task.principal_id == account.principal_id && task.consumed_at.is_none())
        {
            return Err(StoreError::Constraint("local_setup_ticket"));
        }
        let task = LocalSetupTicket {
            hash: unit.ticket_hash,
            org_id: account.org_id.clone(),
            principal_id: account.principal_id,
            credential_epoch: account.credential_epoch,
            created_at: unit.guard.now,
            expires_at: unit.expires_at,
            consumed_at: None,
        };
        account.temporary_exchanged_at = Some(unit.guard.now);
        self.local_setup_tickets.insert(task.hash, task.clone());
        self.local_finish(account, &unit.guard, R::TemporaryConsumed, false)?;
        Ok(task)
    }
    pub(super) fn local_activate(
        &mut self,
        unit: &LocalPasswordActivation,
    ) -> Result<LocalAccount, StoreError> {
        if unit.phc_hash.0.is_empty() || unit.pepper_id.is_empty() {
            return Err(StoreError::Constraint("local_verifier"));
        }
        let mut account = self.local_checked(&unit.guard, true)?;
        if account.state != LocalAccountState::SetupRequired
            || account.temporary_exchanged_at.is_none()
            || account.password_phc.is_none()
        {
            return Err(StoreError::Conflict);
        }
        let task = self
            .local_setup_tickets
            .get_mut(&unit.ticket_hash)
            .filter(|task| {
                task.org_id == account.org_id
                    && task.principal_id == account.principal_id
                    && task.credential_epoch == account.credential_epoch
                    && task.consumed_at.is_none()
                    && task.expires_at > unit.guard.now
            })
            .ok_or(StoreError::Conflict)?;
        task.consumed_at = Some(unit.guard.now);
        Self::local_advance(&mut account, &unit.guard)?;
        account.state = LocalAccountState::Active;
        account.password_phc = Some(unit.phc_hash.clone());
        account.pepper_id.clone_from(&unit.pepper_id);
        account.temporary_expires_at = None;
        account.temporary_exchanged_at = None;
        self.local_finish(account, &unit.guard, R::PasswordSet, true)
    }
}
