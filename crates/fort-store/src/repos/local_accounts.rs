//! Local credential units of work (design/18). Every mutation owns its outbox transaction.
use crate::{
    StoreError,
    types::{
        BootstrapProvision, LocalAccount, LocalCredentialRevocation, LocalDelivery,
        LocalPasswordActivation, LocalPasswordChange, LocalPersonAttestation, LocalSetupTicket,
        LocalTemporaryExchange, LocalTemporaryReset, NewLocalAccount,
    },
};
use async_trait::async_trait;
use fort_core::local_auth::LocalUsername;
use fort_core::{OrgId, PrincipalId};
/// Local-human persistence; no method authenticates a password or bypasses API permissions.
#[async_trait]
pub trait LocalAccountRepo: Send + Sync {
    /// Lookup for the bounded verifier; no username normalisation.
    async fn find_local(
        &self,
        org: &OrgId,
        username: &LocalUsername,
    ) -> Result<Option<LocalAccount>, StoreError>;
    /// Org-scoped account status and verifier.
    async fn get_local(
        &self,
        org: &OrgId,
        principal: &PrincipalId,
    ) -> Result<Option<LocalAccount>, StoreError>;
    /// Create principal, account, bindings and audit together.
    async fn provision_local(&self, u: &NewLocalAccount) -> Result<LocalAccount, StoreError>;
    /// The first administrator's account (M25d), one transaction: if any enabled principal holds
    /// `admin @ global`, or any group binding of it exists (observed or not), nothing is written
    /// and the answer says so; a lone interrupted first-account install (every enabled direct
    /// administrator a local account in `delivery_pending`, no group) names its principal. The
    /// unit must be `admin @ global` for the new account itself and carry no group cutoff.
    async fn provision_bootstrap(
        &self,
        u: &NewLocalAccount,
    ) -> Result<BootstrapProvision, StoreError>;
    /// Acknowledge durable private delivery; never issues credentials itself.
    async fn activate_delivery(&self, u: &LocalDelivery) -> Result<LocalAccount, StoreError>;
    /// Consume temporary authentication once, retaining PHC for comparison only.
    async fn exchange_temporary(
        &self,
        u: &LocalTemporaryExchange,
    ) -> Result<LocalSetupTicket, StoreError>;
    /// Consume a bound ticket and install the permanent verifier.
    async fn activate_password(
        &self,
        u: &LocalPasswordActivation,
    ) -> Result<LocalAccount, StoreError>;
    /// Replace a previously verified permanent password at the same expected epoch.
    async fn change_password(&self, u: &LocalPasswordChange) -> Result<LocalAccount, StoreError>;
    /// Stage root recovery, without activating delivery.
    async fn reset_temporary(&self, u: &LocalTemporaryReset) -> Result<LocalAccount, StoreError>;
    /// Revoke all derived authority; disabled accounts may also be revoked.
    async fn revoke_credentials(
        &self,
        u: &LocalCredentialRevocation,
    ) -> Result<LocalAccount, StoreError>;
    /// Records the person of an account that has none, with its `local_person_attested` entry,
    /// in one transaction (SPA-636). `NotFound` for no such local account, `Conflict` when it
    /// already has a person (a person is never changed), `Constraint("local_accounts_person")`
    /// when another local account of the org, live or disabled, holds that person.
    async fn attest_person(&self, u: &LocalPersonAttestation) -> Result<LocalAccount, StoreError>;
}
