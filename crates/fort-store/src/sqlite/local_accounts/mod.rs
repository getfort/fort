//! Local-account transactions, unavailable to browser callers until M25b.
mod attest;
mod bootstrap;
mod credentials;
pub(in crate::sqlite) mod invalidate;
mod provision;
mod rows;
mod setup;
use super::{approvals::rows::db_error, shells::SqliteStore};
use crate::{
    StoreError,
    repos::LocalAccountRepo,
    types::{
        BootstrapProvision, LocalAccount, LocalCredentialRevocation, LocalDelivery,
        LocalPasswordActivation, LocalPasswordChange, LocalPersonAttestation, LocalSetupTicket,
        LocalTemporaryExchange, LocalTemporaryReset, NewLocalAccount,
    },
};
use async_trait::async_trait;
use fort_core::local_auth::LocalUsername;
use fort_core::{OrgId, PrincipalId};
#[async_trait]
impl LocalAccountRepo for SqliteStore {
    async fn find_local(
        &self,
        org: &OrgId,
        username: &LocalUsername,
    ) -> Result<Option<LocalAccount>, StoreError> {
        let (org_text, sequence) = (org.as_str(), username.as_str());
        let id = sqlx::query_scalar!(
            "SELECT principal_id FROM local_accounts WHERE org_id=?1 AND username=?2",
            org_text,
            sequence
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        match id {
            Some(principal) => {
                self.get_local(org, &principal.parse().map_err(|_| StoreError::Corrupt)?)
                    .await
            }
            None => Ok(None),
        }
    }
    async fn get_local(
        &self,
        org: &OrgId,
        principal: &PrincipalId,
    ) -> Result<Option<LocalAccount>, StoreError> {
        rows::get(
            &mut *self.state.reader().acquire().await.map_err(db_error)?,
            org,
            principal,
        )
        .await
    }
    async fn provision_local(&self, unit: &NewLocalAccount) -> Result<LocalAccount, StoreError> {
        provision::create(&self.state, unit).await
    }
    async fn provision_bootstrap(
        &self,
        unit: &NewLocalAccount,
    ) -> Result<BootstrapProvision, StoreError> {
        bootstrap::provision(&self.state, unit).await
    }
    async fn activate_delivery(&self, unit: &LocalDelivery) -> Result<LocalAccount, StoreError> {
        credentials::delivery(&self.state, unit).await
    }
    async fn exchange_temporary(
        &self,
        unit: &LocalTemporaryExchange,
    ) -> Result<LocalSetupTicket, StoreError> {
        setup::exchange(&self.state, unit).await
    }
    async fn activate_password(
        &self,
        unit: &LocalPasswordActivation,
    ) -> Result<LocalAccount, StoreError> {
        setup::activate(&self.state, unit).await
    }
    async fn change_password(
        &self,
        unit: &LocalPasswordChange,
    ) -> Result<LocalAccount, StoreError> {
        credentials::change(&self.state, unit).await
    }
    async fn reset_temporary(
        &self,
        unit: &LocalTemporaryReset,
    ) -> Result<LocalAccount, StoreError> {
        credentials::reset(&self.state, unit).await
    }
    async fn revoke_credentials(
        &self,
        unit: &LocalCredentialRevocation,
    ) -> Result<LocalAccount, StoreError> {
        credentials::revoke(&self.state, unit).await
    }
    async fn attest_person(
        &self,
        unit: &LocalPersonAttestation,
    ) -> Result<LocalAccount, StoreError> {
        attest::attest(&self.state, unit).await
    }
}
