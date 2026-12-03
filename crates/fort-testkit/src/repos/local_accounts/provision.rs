//! Fake root provisioning and its atomic binding writes.
use super::{
    ActorRef, BindingChange, BindingSubject, BootstrapProvision, CredentialEpoch, EntryBody,
    IdentityChanged, LocalAccount, LocalAccountCreated, LocalAccountState, NewLocalAccount,
    Principal, PrincipalId, PrincipalKind, RoleChanged, Scope, State, StoreError, SubjectRecord,
    draft, expiry,
};
impl State {
    /// The first administrator (M25d), as the SQLite store decides it.
    pub(super) fn local_provision_bootstrap(
        &mut self,
        unit: &NewLocalAccount,
    ) -> Result<BootstrapProvision, StoreError> {
        if unit.created_by != ActorRef::break_glass(0)
            || unit.display.chars().count() > 128
            || unit.phc_hash.0.is_empty()
            || unit.pepper_id.is_empty()
        {
            return Err(StoreError::Constraint("local_provision"));
        }
        expiry(unit.now, unit.expires_at, 86_400_000)?;
        let own = BindingSubject::Principal {
            id: unit.id,
            kind: PrincipalKind::LocalUser,
        };
        let binds_admin = unit
            .bindings
            .iter()
            .any(|b| b.role.as_str() == "admin" && b.scope == Scope::Global && b.subject == own);
        if unit.bootstrap_group_seen_after.is_some() || !binds_admin {
            return Err(StoreError::Constraint("local_bootstrap_binding"));
        }
        let admin = || {
            self.bindings.values().filter(|b| {
                b.org_id == unit.org_id && b.role.as_str() == "admin" && b.scope == Scope::Global
            })
        };
        // Any group binding counts, observed or not.
        if admin().any(|b| matches!(b.subject, BindingSubject::Group(_))) {
            return Ok(BootstrapProvision::AdminExists { pending: None });
        }
        let mut direct: Vec<PrincipalId> = admin()
            .filter_map(|b| match &b.subject {
                BindingSubject::Principal { id, .. } => Some(*id),
                BindingSubject::Group(_) => None,
            })
            .filter(|id| {
                self.principals
                    .get(id)
                    .is_some_and(|p| p.disabled_at.is_none())
            })
            .collect();
        if !direct.is_empty() {
            direct.sort_by_key(ToString::to_string);
            let all_pending = direct.iter().all(|id| {
                self.local_accounts
                    .get(id)
                    .is_some_and(|a| a.state == LocalAccountState::DeliveryPending)
            });
            let pending = direct.first().copied().filter(|_| all_pending);
            return Ok(BootstrapProvision::AdminExists { pending });
        }
        self.local_provision(unit)
            .map(|a| BootstrapProvision::Created(Box::new(a)))
    }

    pub(super) fn local_provision(
        &mut self,
        unit: &NewLocalAccount,
    ) -> Result<LocalAccount, StoreError> {
        if unit.created_by != ActorRef::break_glass(0)
            || unit.display.chars().count() > 128
            || unit.phc_hash.0.is_empty()
            || unit.pepper_id.is_empty()
        {
            return Err(StoreError::Constraint("local_provision"));
        }
        expiry(unit.now, unit.expires_at, 86_400_000)?;
        if self.principals.contains_key(&unit.id) {
            return Err(StoreError::Constraint("local_principal"));
        }
        if self
            .local_accounts
            .values()
            .any(|account| account.org_id == unit.org_id && account.username == unit.username)
        {
            return Err(StoreError::Constraint("local_accounts_username"));
        }
        if let Some(person) = &unit.person {
            self.local_person_free(&unit.org_id, person)?;
        }
        self.local_bootstrap(unit)?;
        self.principals.insert(unit.id, local_principal(unit));
        let account = local_account(unit)?;
        self.local_accounts.insert(unit.id, account.clone());
        self.outbox([draft(
            &unit.created_by,
            unit.now,
            EntryBody::IdentityChanged(IdentityChanged::LocalAccountCreated(LocalAccountCreated {
                by: unit.created_by.clone(),
                principal_id: unit.id,
                username: unit.username.clone(),
                credential_epoch: account.credential_epoch,
                person_digest: unit
                    .person
                    .as_ref()
                    .map(fort_core::local_auth::LocalPerson::digest),
            })),
        )?]);
        self.local_bindings(unit)?;
        Ok(account)
    }
    fn local_bootstrap(&self, unit: &NewLocalAccount) -> Result<(), StoreError> {
        if let Some(cutoff) = unit.bootstrap_group_seen_after {
            let admins = self.admin_holders(&unit.org_id, cutoff);
            if !admins.principals.is_empty()
                || admins
                    .groups
                    .iter()
                    .any(|(_, principal)| !principal.is_empty())
            {
                return Err(StoreError::Conflict);
            }
            if !unit.bindings.iter().any(|barrier| {
                barrier.role.as_str() == "admin"
                    && barrier.scope == Scope::Global
                    && barrier.subject
                        == BindingSubject::Principal {
                            id: unit.id,
                            kind: PrincipalKind::LocalUser,
                        }
            }) {
                return Err(StoreError::Constraint("local_bootstrap_binding"));
            }
        }
        Ok(())
    }
    fn local_bindings(&mut self, unit: &NewLocalAccount) -> Result<(), StoreError> {
        for barrier in &unit.bindings {
            if barrier.org_id != unit.org_id
                || barrier.created_by != unit.created_by
                || barrier.subject
                    != (BindingSubject::Principal {
                        id: unit.id,
                        kind: PrincipalKind::LocalUser,
                    })
            {
                return Err(StoreError::Constraint("local_binding"));
            }
            if let Scope::Project(principal) = barrier.scope
                && !self.projects.get(&principal).is_some_and(|principal| {
                    principal.org_id == unit.org_id && principal.deleted_at.is_none()
                })
            {
                return Err(StoreError::Constraint("role_bindings_project"));
            }
            self.insert_binding(barrier)?;
            self.outbox([draft(
                &unit.created_by,
                unit.now,
                EntryBody::RoleChanged(RoleChanged::BindingAdded(BindingChange {
                    by: unit.created_by.clone(),
                    binding_id: barrier.id,
                    subject: SubjectRecord::User {
                        principal_id: unit.id,
                    },
                    role: barrier.role.clone(),
                    scope: barrier.scope,
                })),
            )?]);
        }
        Ok(())
    }
}
fn local_principal(unit: &NewLocalAccount) -> Principal {
    Principal {
        id: unit.id,
        org_id: unit.org_id.clone(),
        kind: PrincipalKind::LocalUser,
        oidc_iss: None,
        oidc_sub: None,
        name: None,
        display: unit.display.clone(),
        placeholder: false,
        disabled_at: None,
        disabled_by: None,
        groups: vec![],
        groups_observed_at: None,
        last_seen_at: None,
        created_at: unit.now,
        created_by: unit.created_by.clone(),
    }
}
fn local_account(unit: &NewLocalAccount) -> Result<LocalAccount, StoreError> {
    Ok(LocalAccount {
        org_id: unit.org_id.clone(),
        principal_id: unit.id,
        username: unit.username.clone(),
        person: unit.person.clone(),
        password_phc: Some(unit.phc_hash.clone()),
        pepper_id: unit.pepper_id.clone(),
        credential_epoch: CredentialEpoch::new(1).map_err(|_| StoreError::Corrupt)?,
        state: LocalAccountState::DeliveryPending,
        temporary_expires_at: Some(unit.expires_at),
        temporary_exchanged_at: None,
        created_at: unit.now,
        created_by: unit.created_by.clone(),
        credential_changed_at: unit.now,
        credential_changed_by: unit.created_by.clone(),
    })
}
