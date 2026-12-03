//! Fake local transactions over the shared clone-and-commit state.
mod credentials;
mod provision;
mod setup;
use super::{FakeStore, State};
use async_trait::async_trait;
use fort_core::approval::{ChallengeState, StepUpFailure};
use fort_core::identity::{PrincipalKind, Scope};
use fort_core::ledger::payload::{
    BindingChange, EntryBody, IdentityChanged, LocalAccountCreated,
    LocalCredentialChangeReason as R, LocalCredentialChanged, LocalPersonAttested, RoleChanged,
    StepUpCause, SubjectRecord,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef, Via};
use fort_core::local_auth::{CredentialEpoch, LocalPerson, LocalUsername};
use fort_core::{ActorRef, OrgId, PrincipalId};
use fort_store::{
    StoreError,
    repos::LocalAccountRepo,
    types::{
        BindingSubject, BootstrapProvision, LocalAccount, LocalAccountState,
        LocalCredentialRevocation, LocalDelivery, LocalEpochGuard, LocalPasswordActivation,
        LocalPasswordChange, LocalPersonAttestation, LocalSetupTicket, LocalTemporaryExchange,
        LocalTemporaryReset, NewLocalAccount, Principal, TimestampMs,
    },
};

fn expiry(now: TimestampMs, exp: TimestampMs, max: i64) -> Result<(), StoreError> {
    if exp
        .as_millis()
        .checked_sub(now.as_millis())
        .is_none_or(|d| d <= 0 || d > max)
    {
        return Err(StoreError::Constraint("local_expiry"));
    }
    Ok(())
}
fn draft(by: &ActorRef, at: TimestampMs, body: EntryBody) -> Result<LedgerDraft, StoreError> {
    let actor = if let Some(principal_id) = by.principal_id() {
        Actor::Principal {
            principal_id,
            via: Via::Api,
            display: None,
        }
    } else if let Some(uid) = by.as_str().strip_prefix("break-glass:") {
        Actor::BreakGlass {
            uid: uid.parse().map_err(|_| StoreError::Corrupt)?,
        }
    } else if by.is_system() {
        Actor::System {}
    } else {
        return Err(StoreError::Constraint("local_actor"));
    };
    LedgerDraft::new(StreamRef::System.id(), at, actor, None, body).map_err(|_| StoreError::Corrupt)
}
impl State {
    fn local(&self, org: &OrgId, id: &PrincipalId) -> Option<LocalAccount> {
        self.local_accounts
            .get(id)
            .filter(|account| &account.org_id == org)
            .cloned()
    }
    fn local_checked(
        &self,
        guard: &LocalEpochGuard,
        enabled: bool,
    ) -> Result<LocalAccount, StoreError> {
        let account = self
            .local(&guard.org_id, &guard.principal_id)
            .ok_or(StoreError::NotFound)?;
        let principal = self
            .principals
            .get(&guard.principal_id)
            .ok_or(StoreError::NotFound)?;
        if account.credential_epoch != guard.expected_epoch
            || principal.kind != PrincipalKind::LocalUser
            || (enabled && principal.disabled_at.is_some())
        {
            return Err(StoreError::Conflict);
        }
        Ok(account)
    }
    fn local_advance(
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
    fn local_clear(account: &mut LocalAccount) {
        account.state = LocalAccountState::ResetRequired;
        account.password_phc = None;
        account.temporary_expires_at = None;
        account.temporary_exchanged_at = None;
    }
    fn local_finish(
        &mut self,
        account: LocalAccount,
        guard: &LocalEpochGuard,
        row: R,
        invalidate: bool,
    ) -> Result<LocalAccount, StoreError> {
        if invalidate {
            self.local_invalidate(guard)?;
        }
        self.outbox([draft(
            &guard.by,
            guard.now,
            EntryBody::IdentityChanged(IdentityChanged::LocalCredentialChanged(
                LocalCredentialChanged {
                    by: guard.by.clone(),
                    principal_id: account.principal_id,
                    credential_epoch: account.credential_epoch,
                    reason: row,
                },
            )),
        )?]);
        self.local_accounts
            .insert(account.principal_id, account.clone());
        Ok(account)
    }
    fn local_invalidate(&mut self, guard: &LocalEpochGuard) -> Result<(), StoreError> {
        for task in self.local_setup_tickets.values_mut().filter(|task| {
            task.org_id == guard.org_id
                && task.principal_id == guard.principal_id
                && task.consumed_at.is_none()
        }) {
            task.consumed_at = Some(guard.now);
        }
        let ids: Vec<_> = self
            .challenges
            .values()
            .filter(|connection| {
                connection.principal_id == guard.principal_id
                    && connection.method == fort_core::approval::StepUpMethod::LocalPassword
                    && connection.state == ChallengeState::Waiting
            })
            .map(|connection| connection.id)
            .collect();
        for id in ids {
            self.end_challenge(
                id,
                ChallengeState::Failed,
                Some(StepUpFailure::Ineligible),
                StepUpCause::Ineligible,
                guard.now,
            )?;
        }
        Ok(())
    }
    pub(crate) fn local_disabled(
        &mut self,
        id: &PrincipalId,
        disabled: bool,
        at: TimestampMs,
        by: &ActorRef,
    ) -> Result<(), StoreError> {
        let principal = self.principals.get(id).ok_or(StoreError::NotFound)?;
        if principal.kind != PrincipalKind::LocalUser || principal.disabled_at.is_some() == disabled
        {
            return Ok(());
        }
        let mut account = self
            .local_accounts
            .get(id)
            .cloned()
            .ok_or(StoreError::Corrupt)?;
        let guard = LocalEpochGuard {
            org_id: account.org_id.clone(),
            principal_id: *id,
            expected_epoch: account.credential_epoch,
            now: at,
            by: by.clone(),
        };
        Self::local_advance(&mut account, &guard)?;
        if disabled && account.state != LocalAccountState::Active {
            Self::local_clear(&mut account);
        }
        self.local_finish(
            account,
            &guard,
            if disabled { R::Disabled } else { R::Enabled },
            true,
        )?;
        Ok(())
    }
}
#[async_trait]
impl LocalAccountRepo for FakeStore {
    async fn find_local(
        &self,
        org: &OrgId,
        sequence: &LocalUsername,
    ) -> Result<Option<LocalAccount>, StoreError> {
        self.read(|store| {
            Ok(store
                .local_accounts
                .values()
                .find(|account| &account.org_id == org && &account.username == sequence)
                .cloned())
        })
    }
    async fn get_local(
        &self,
        org: &OrgId,
        principal: &PrincipalId,
    ) -> Result<Option<LocalAccount>, StoreError> {
        self.read(|store| Ok(store.local(org, principal)))
    }
    async fn provision_local(&self, unit: &NewLocalAccount) -> Result<LocalAccount, StoreError> {
        self.write(|store| store.local_provision(unit))
    }
    async fn provision_bootstrap(
        &self,
        unit: &NewLocalAccount,
    ) -> Result<BootstrapProvision, StoreError> {
        self.write(|store| store.local_provision_bootstrap(unit))
    }
    async fn activate_delivery(&self, unit: &LocalDelivery) -> Result<LocalAccount, StoreError> {
        self.write(|store| store.local_delivery(unit))
    }
    async fn exchange_temporary(
        &self,
        unit: &LocalTemporaryExchange,
    ) -> Result<LocalSetupTicket, StoreError> {
        self.write(|store| store.local_exchange(unit))
    }
    async fn activate_password(
        &self,
        unit: &LocalPasswordActivation,
    ) -> Result<LocalAccount, StoreError> {
        self.write(|store| store.local_activate(unit))
    }
    async fn change_password(
        &self,
        unit: &LocalPasswordChange,
    ) -> Result<LocalAccount, StoreError> {
        self.write(|store| store.local_change(unit))
    }
    async fn reset_temporary(
        &self,
        unit: &LocalTemporaryReset,
    ) -> Result<LocalAccount, StoreError> {
        self.write(|store| store.local_reset(unit))
    }
    async fn revoke_credentials(
        &self,
        unit: &LocalCredentialRevocation,
    ) -> Result<LocalAccount, StoreError> {
        self.write(|store| store.local_revoke(unit))
    }
    async fn attest_person(
        &self,
        unit: &LocalPersonAttestation,
    ) -> Result<LocalAccount, StoreError> {
        self.write(|store| store.local_attest(unit))
    }
}

impl State {
    /// As the SQLite store: one person, one local account in an org, live or disabled.
    fn local_person_free(&self, org: &OrgId, person: &LocalPerson) -> Result<(), StoreError> {
        let taken = self
            .local_accounts
            .values()
            .any(|a| &a.org_id == org && a.person.as_ref() == Some(person));
        if taken {
            Err(StoreError::Constraint("local_accounts_person"))
        } else {
            Ok(())
        }
    }
    fn local_attest(&mut self, unit: &LocalPersonAttestation) -> Result<LocalAccount, StoreError> {
        if unit.by != ActorRef::break_glass(0) {
            return Err(StoreError::Constraint("local_attest_actor"));
        }
        let found = self
            .local(&unit.org_id, &unit.principal_id)
            .ok_or(StoreError::NotFound)?;
        if found.person.is_some() {
            return Err(StoreError::Conflict);
        }
        self.local_person_free(&unit.org_id, &unit.person)?;
        let account = self
            .local_accounts
            .get_mut(&unit.principal_id)
            .ok_or(StoreError::Corrupt)?;
        account.person = Some(unit.person.clone());
        let account = account.clone();
        self.outbox([draft(
            &unit.by,
            unit.now,
            EntryBody::IdentityChanged(IdentityChanged::LocalPersonAttested(LocalPersonAttested {
                by: unit.by.clone(),
                principal_id: unit.principal_id,
                person_digest: unit.person.digest(),
            })),
        )?]);
        Ok(account)
    }
    pub(crate) fn local_active(
        &self,
        principal: &PrincipalId,
        epoch: fort_core::local_auth::CredentialEpoch,
        org: &OrgId,
    ) -> bool {
        self.local_accounts.get(principal).is_some_and(|account| {
            account.credential_epoch == epoch
                && &account.org_id == org
                && account.state == LocalAccountState::Active
                && account.person.is_some()
                && self.principals.get(principal).is_some_and(|principal| {
                    principal.kind == PrincipalKind::LocalUser
                        && &principal.org_id == org
                        && principal.disabled_at.is_none()
                })
        })
    }
    pub(crate) fn local_challenge(
        &self,
        connection: &fort_core::approval::StepUpChallenge,
    ) -> Result<(), StoreError> {
        let local = connection.method == fort_core::approval::StepUpMethod::LocalPassword;
        if local != connection.local_credential_epoch.is_some() {
            return Err(StoreError::Constraint("local_challenge_epoch"));
        }
        if !local {
            if self
                .principals
                .get(&connection.principal_id)
                .is_some_and(|principal| principal.kind == PrincipalKind::LocalUser)
            {
                return Err(StoreError::Constraint("local_method_required"));
            }
            return Ok(());
        }
        let account = self
            .approvals
            .get(&connection.approval_id)
            .ok_or(StoreError::NotFound)?;
        // SPA-636, as the SQLite store: no local decision before root records the person.
        if self
            .local_accounts
            .get(&connection.principal_id)
            .is_some_and(|a| a.person.is_none())
        {
            return Err(StoreError::Constraint("local_person_unrecorded"));
        }
        if !connection.local_credential_epoch.is_some_and(|epoch| {
            self.local_active(&connection.principal_id, epoch, &account.org_id)
        }) {
            return Err(StoreError::Conflict);
        }
        let account = self
            .approvals
            .get(&connection.approval_id)
            .ok_or(StoreError::NotFound)?;
        if connection
            .expires_at
            .as_millis()
            .checked_sub(connection.created_at.as_millis())
            .is_none_or(|d| d <= 0 || d > 120_000)
            || connection.expires_at > account.expires_at
            || connection.grant_hash != account.grant_hash
            || account.step_up == fort_core::policy_ir::StepUpRequirement::Oidc
        {
            return Err(StoreError::Constraint("local_challenge"));
        }
        Ok(())
    }
}
