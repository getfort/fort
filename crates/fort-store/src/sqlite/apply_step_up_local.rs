//! The local-account checks of `apply_step_ups` (M08h5, AUTH-019): a local-password row is
//! guarded by the approver's credential epoch, re-read inside the transaction that completes or
//! spends it, so a reset, a disable or a revoke voids a pre-approval that was never used.

use fort_core::local_auth::CredentialEpoch;
use sqlx::SqliteConnection;

use super::approvals::rows::db_error;
use crate::error::StoreError;
use crate::types::ApplyStepUp;

/// Whether `principal` is an enabled `local_user` whose account is active at `epoch` and names
/// its person (SPA-636: a person-less account confirms no apply and pre-approves nothing).
async fn active(
    conn: &mut SqliteConnection,
    principal: &str,
    epoch: CredentialEpoch,
) -> Result<bool, StoreError> {
    let epoch = epoch.get();
    let n = sqlx::query_scalar!(
        "SELECT count(*) AS n FROM local_accounts l
           JOIN principals p ON p.id = l.principal_id AND p.org_id = l.org_id
          WHERE l.principal_id = ?1 AND l.credential_epoch = ?2 AND l.state = 'active'
            AND l.person IS NOT NULL
            AND p.kind = 'local_user' AND p.disabled_at IS NULL",
        principal,
        epoch,
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    Ok(n == 1)
}

/// What a row's own method needs to still hold, read on `conn` (the caller's transaction). The
/// row's method and epoch must agree (`verify_local`). A local row needs its approver active at
/// its epoch; any other row's approver must not be a local user (a local person approves only
/// with their password). `refusal` is what a failed local check is: `Conflict` when completing,
/// `Constraint("local_epoch")` when spending.
pub(super) async fn holds(
    conn: &mut SqliteConnection,
    row: &ApplyStepUp,
    refusal: StoreError,
) -> Result<(), StoreError> {
    row.verify_local()?;
    let principal = row.principal_id.to_string();
    if let Some(epoch) = row.local_credential_epoch {
        return if active(conn, &principal, epoch).await? {
            Ok(())
        } else {
            Err(refusal)
        };
    }
    let kind = sqlx::query_scalar!("SELECT kind FROM principals WHERE id = ?1", principal)
        .fetch_optional(&mut *conn)
        .await
        .map_err(db_error)?;
    if kind.as_deref() == Some("local_user") {
        Err(StoreError::Constraint("local_method_required"))
    } else {
        Ok(())
    }
}
