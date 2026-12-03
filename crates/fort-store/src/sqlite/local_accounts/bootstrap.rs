//! The first administrator (M25d): one transaction decides whether an administrator already
//! exists and, if none does, writes the account exactly as `provision_local` does.
use super::{
    super::{
        approvals::rows::{begin, commit, db_error},
        pool::SqliteDb,
    },
    provision,
};
use crate::{
    StoreError,
    types::{BindingSubject, BootstrapProvision, NewLocalAccount},
};
use fort_core::PrincipalId;
use fort_core::identity::{PrincipalKind, Scope};

pub(super) async fn provision(
    db: &SqliteDb,
    unit: &NewLocalAccount,
) -> Result<BootstrapProvision, StoreError> {
    provision::check(unit)?;
    if unit.bootstrap_group_seen_after.is_some() || !binds_admin(unit) {
        return Err(StoreError::Constraint("local_bootstrap_binding"));
    }
    let mut tx = begin(db).await?;
    let org = unit.org_id.as_str();
    // Any group binding of `admin @ global` counts, whether or not a member was seen.
    let groups = sqlx::query_scalar!(
        "SELECT count(*) AS n FROM role_bindings WHERE org_id=?1 AND role='admin' AND scope='global' AND group_issuer IS NOT NULL",
        org
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    if groups > 0 {
        return Ok(BootstrapProvision::AdminExists { pending: None });
    }
    // The enabled direct holders, and for a local account its state.
    let direct = sqlx::query!(
        "SELECT b.principal_id AS \"principal_id!\", l.state AS state FROM role_bindings b JOIN principals p ON p.id=b.principal_id AND p.org_id=b.org_id LEFT JOIN local_accounts l ON l.principal_id=b.principal_id AND l.org_id=b.org_id WHERE b.org_id=?1 AND b.role='admin' AND b.scope='global' AND p.disabled_at IS NULL ORDER BY b.principal_id",
        org
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db_error)?;
    if !direct.is_empty() {
        let pending = direct
            .iter()
            .all(|r| r.state.as_deref() == Some("delivery_pending"))
            .then(|| {
                direct
                    .first()
                    .map(|r| r.principal_id.parse::<PrincipalId>())
            })
            .flatten()
            .transpose()
            .map_err(|_| StoreError::Corrupt)?;
        return Ok(BootstrapProvision::AdminExists { pending });
    }
    let account = provision::insert(&mut tx, unit).await?;
    commit(tx).await?;
    Ok(BootstrapProvision::Created(Box::new(account)))
}

/// The unit binds the new account itself to `admin @ global`.
fn binds_admin(unit: &NewLocalAccount) -> bool {
    unit.bindings.iter().any(|b| {
        b.role.as_str() == "admin"
            && b.scope == Scope::Global
            && b.subject
                == BindingSubject::Principal {
                    id: unit.id,
                    kind: PrincipalKind::LocalUser,
                }
    })
}
