//! Additional local-credential checks inside existing approval transactions. A local account
//! with no person recorded neither starts nor completes a local decision (SPA-636, APR-003).
use super::rows::db_error;
use crate::{StoreError, types::DecisionUnit};
use fort_core::approval::{StepUpChallenge, StepUpMethod, StepUpVia};
use sqlx::SqliteConnection;
pub(in crate::sqlite) async fn decision(
    c: &mut SqliteConnection,
    u: &DecisionUnit,
    requirement: &str,
) -> Result<bool, StoreError> {
    let local = u.via == StepUpVia::LocalPassword;
    if local != u.local_credential_epoch.is_some() {
        return Err(StoreError::Constraint("local_decision_epoch"));
    }
    if !local {
        if let Some(principal) = u.principal_id {
            reject_local_owner(c, &principal.to_string()).await?;
        }
        return Ok(true);
    }
    if requirement == "oidc" {
        return Err(StoreError::Constraint("decision_via"));
    }
    let (Some(p), Some(e)) = (u.principal_id, u.local_credential_epoch) else {
        return Ok(false);
    };
    active(c, &p.to_string(), e.get(), &u.approval_id.to_string()).await
}
async fn active(
    c: &mut SqliteConnection,
    p: &str,
    e: i64,
    approval: &str,
) -> Result<bool, StoreError> {
    let n=sqlx::query_scalar!("SELECT count(*) AS n FROM local_accounts l JOIN principals p ON p.id=l.principal_id AND p.org_id=l.org_id WHERE l.principal_id=?1 AND l.credential_epoch=?2 AND l.state='active' AND l.person IS NOT NULL AND p.kind='local_user' AND p.disabled_at IS NULL AND EXISTS(SELECT 1 FROM approvals a WHERE a.id=?3 AND a.org_id=l.org_id)",p,e,approval).fetch_one(c).await.map_err(db_error)?;
    Ok(n == 1)
}
pub(in crate::sqlite) async fn challenge(
    c: &mut SqliteConnection,
    u: &StepUpChallenge,
) -> Result<(), StoreError> {
    let local = u.method == StepUpMethod::LocalPassword;
    if local != u.local_credential_epoch.is_some() {
        return Err(StoreError::Constraint("local_challenge_epoch"));
    }
    if !local {
        return reject_local_owner(c, &u.principal_id.to_string()).await;
    }
    let epoch = u.local_credential_epoch.ok_or(StoreError::Corrupt)?;
    person_recorded(c, &u.principal_id.to_string()).await?;
    if !active(
        c,
        &u.principal_id.to_string(),
        epoch.get(),
        &u.approval_id.to_string(),
    )
    .await?
    {
        return Err(StoreError::Conflict);
    }
    let id = u.approval_id.to_string();
    let a = sqlx::query!(
        "SELECT expires_at,grant_hash,step_up FROM approvals WHERE id=?1",
        id
    )
    .fetch_one(c)
    .await
    .map_err(db_error)?;
    let ttl = u
        .expires_at
        .as_millis()
        .checked_sub(u.created_at.as_millis());
    if ttl.is_none_or(|d| d <= 0 || d > 120_000)
        || u.expires_at.as_millis() > a.expires_at
        || u.grant_hash.as_bytes().as_slice() != a.grant_hash
        || a.step_up == "oidc"
    {
        return Err(StoreError::Constraint("local_challenge"));
    }
    Ok(())
}

/// SPA-636: a local account whose person root has not recorded starts no local decision, with a
/// reason of its own so the person is told what root must do.
async fn person_recorded(c: &mut SqliteConnection, p: &str) -> Result<(), StoreError> {
    let missing = sqlx::query_scalar!(
        "SELECT person IS NULL AS \"missing!: bool\" FROM local_accounts WHERE principal_id = ?1",
        p
    )
    .fetch_optional(c)
    .await
    .map_err(db_error)?;
    if missing == Some(true) {
        Err(StoreError::Constraint("local_person_unrecorded"))
    } else {
        Ok(())
    }
}

async fn reject_local_owner(c: &mut SqliteConnection, p: &str) -> Result<(), StoreError> {
    let kind = sqlx::query_scalar!("SELECT kind FROM principals WHERE id=?1", p)
        .fetch_optional(c)
        .await
        .map_err(db_error)?;
    if kind.as_deref() == Some("local_user") {
        return Err(StoreError::Constraint("local_method_required"));
    }
    Ok(())
}
