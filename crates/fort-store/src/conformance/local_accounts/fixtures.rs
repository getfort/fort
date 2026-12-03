//! Shared credential mutation fixtures, never production authentication.
use super::{
    Ctx, LocalAccount, LocalAccountState, LocalCredentialRevocation, LocalDelivery,
    LocalPasswordActivation, LocalStore, LocalTemporaryExchange, LocalTemporaryReset, Outcome,
    PhcHash, SetupTicketHash, T0, at, guard,
};
#[derive(Clone, Copy)]
pub(super) enum Change {
    Reset,
    Revoke,
    Disable,
    DisableReenable,
}
pub(super) async fn apply_change(
    store: &impl LocalStore,
    principal: &LocalAccount,
    how: Change,
) -> Outcome {
    const CASE: &str = "local_credential_mutation_matrix";
    match how {
        Change::Reset => {
            store
                .reset_temporary(&LocalTemporaryReset {
                    guard: guard(principal),
                    phc_hash: PhcHash("replacement-temporary".into()),
                    pepper_id: principal.pepper_id.clone(),
                    expires_at: at(T0 + 86_400_000),
                })
                .await
                .ctx(CASE)?;
        }
        Change::Revoke => {
            store
                .revoke_credentials(&LocalCredentialRevocation {
                    guard: guard(principal),
                })
                .await
                .ctx(CASE)?;
        }
        Change::Disable | Change::DisableReenable => {
            store
                .set_disabled(
                    &principal.principal_id,
                    true,
                    at(T0 + 2),
                    super::super::fixtures::draft(CASE)?,
                )
                .await
                .ctx(CASE)?;
            if matches!(how, Change::DisableReenable) {
                store
                    .set_disabled(
                        &principal.principal_id,
                        false,
                        at(T0 + 3),
                        super::super::fixtures::draft(CASE)?,
                    )
                    .await
                    .ctx(CASE)?;
            }
        }
    }
    Ok(())
}
pub(super) async fn restore(
    store: &impl LocalStore,
    principal: &LocalAccount,
) -> Result<LocalAccount, super::super::Failure> {
    const CASE: &str = "local_restore_fixture";
    enable_for_restore(store, principal).await?;
    let mut account = store
        .get_local(&principal.org_id, &principal.principal_id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?;
    if account.state == LocalAccountState::Active {
        return Ok(account);
    }
    if account.state != LocalAccountState::DeliveryPending {
        account = store
            .reset_temporary(&LocalTemporaryReset {
                guard: guard(&account),
                phc_hash: PhcHash("recovered-temporary".into()),
                pepper_id: account.pepper_id.clone(),
                expires_at: at(T0 + 86_400_000),
            })
            .await
            .ctx(CASE)?;
    }
    account = store
        .activate_delivery(&LocalDelivery {
            guard: guard(&account),
        })
        .await
        .ctx(CASE)?;
    let ticket_hash = SetupTicketHash([250; 32]);
    store
        .exchange_temporary(&LocalTemporaryExchange {
            guard: guard(&account),
            ticket_hash,
            expires_at: at(T0 + 600_000),
        })
        .await
        .ctx(CASE)?;
    store
        .activate_password(&LocalPasswordActivation {
            guard: guard(&account),
            ticket_hash,
            phc_hash: PhcHash("recovered-permanent".into()),
            pepper_id: account.pepper_id.clone(),
        })
        .await
        .ctx(CASE)
}

async fn enable_for_restore(store: &impl LocalStore, principal: &LocalAccount) -> Outcome {
    const CASE: &str = "local_restore_fixture";
    if store
        .get_principal(&principal.principal_id)
        .await
        .ctx(CASE)?
        .ctx(CASE)?
        .disabled_at
        .is_some()
    {
        store
            .set_disabled(
                &principal.principal_id,
                false,
                at(T0 + 4),
                super::super::fixtures::draft(CASE)?,
            )
            .await
            .ctx(CASE)?;
    }
    Ok(())
}
