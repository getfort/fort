//! `tokens` (AUTH-002, design/05 §2.4): the verifier is stored, never the secret. The verify
//! path's lookup returns a row whatever its state; listing never returns the verifier.

use fort_core::identity::{TokenId, TokenPrefix};
use fort_core::ledger::SystemRecord;
use fort_core::{OrgId, PrincipalId};
use sqlx::SqliteConnection;

use super::approvals::rows::{begin, commit, constraint, db_error, parse, ts, ts_opt, uint};
use super::outbox;
use super::principal_groups::{actor, actor_of};
use super::projects::{Res, bad_token, page_of};
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::types::{NewToken, Page, PageOf, PhcHash, StoredToken, TimestampMs, TokenInfo};

/// One `tokens` row, without the org.
struct TokenRow {
    id: String,
    principal_id: String,
    prefix: String,
    description: String,
    created_at: i64,
    created_by: String,
    expires_at: i64,
    revoked_at: Option<i64>,
    revoked_by: Option<String>,
    last_used_at: Option<i64>,
    phc_hash: String,
    pepper_id: String,
}

impl TokenRow {
    fn info(&self) -> Res<TokenInfo> {
        Ok(TokenInfo {
            id: parse(&self.id)?,
            principal_id: parse(&self.principal_id)?,
            prefix: parse(&self.prefix)?,
            description: self.description.clone(),
            created_at: ts(self.created_at),
            created_by: actor(&self.created_by)?,
            expires_at: ts(self.expires_at),
            revoked_at: ts_opt(self.revoked_at),
            revoked_by: self.revoked_by.as_deref().map(actor).transpose()?,
            last_used_at: ts_opt(self.last_used_at),
        })
    }
}

async fn by_id(conn: &mut SqliteConnection, id: &str) -> Res<Option<TokenRow>> {
    sqlx::query_as!(
        TokenRow,
        "SELECT id, principal_id, prefix, description, created_at, created_by, expires_at,
           revoked_at, revoked_by, last_used_at, phc_hash, pepper_id
         FROM tokens WHERE id = ?1",
        id,
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)
}

/// ✉ A new token; a taken prefix is `Constraint("tokens_prefix")`.
pub(super) async fn insert(s: &SqliteStore, t: &NewToken, rec: SystemRecord) -> Res<TokenInfo> {
    let owner_id = t.principal_id.to_string();
    let owner_kind = sqlx::query_scalar!("SELECT kind FROM principals WHERE id=?1", owner_id)
        .fetch_optional(s.state.reader())
        .await
        .map_err(db_error)?
        .ok_or(StoreError::NotFound)?;
    if owner_kind != "service_account" {
        return Err(StoreError::Constraint("token_service_account_required"));
    }

    let mut tx = begin(&s.state).await?;
    let prefix = t.prefix.as_str();
    let taken = sqlx::query_scalar!("SELECT count(*) AS n FROM tokens WHERE prefix = ?1", prefix)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_error)?;
    if taken > 0 {
        return Err(StoreError::Constraint("tokens_prefix"));
    }
    let (id, org, owner) = (
        t.id.to_string(),
        t.org_id.as_str(),
        t.principal_id.to_string(),
    );
    let (now, expires, by) = (
        t.now.as_millis(),
        t.expires_at.as_millis(),
        t.created_by.as_str(),
    );
    sqlx::query!(
        "INSERT INTO tokens (id, org_id, principal_id, prefix, phc_hash, pepper_id, description,
           created_at, created_by, expires_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        id,
        org,
        owner,
        prefix,
        t.phc_hash.0,
        t.pepper_id,
        t.description,
        now,
        by,
        expires,
    )
    .execute(&mut *tx)
    .await
    .map_err(constraint("tokens"))?;
    outbox::insert(&mut tx, &[rec]).await?;
    let info = by_id(&mut tx, &id)
        .await?
        .ok_or(StoreError::Corrupt)?
        .info()?;
    commit(tx).await?;
    Ok(info)
}

/// The verify path's lookup.
pub(super) async fn by_prefix(s: &SqliteStore, p: &TokenPrefix) -> Res<Option<StoredToken>> {
    let prefix = p.as_str();
    let row = sqlx::query_as!(
        TokenRow,
        "SELECT id, principal_id, prefix, description, created_at, created_by, expires_at,
           revoked_at, revoked_by, last_used_at, phc_hash, pepper_id
         FROM tokens WHERE prefix = ?1",
        prefix,
    )
    .fetch_optional(s.state.reader())
    .await
    .map_err(db_error)?;
    row.map(|r| {
        Ok(StoredToken {
            info: r.info()?,
            phc_hash: PhcHash(r.phc_hash),
            pepper_id: r.pepper_id,
        })
    })
    .transpose()
}

/// Tokens of the org, or of one principal, by id.
pub(super) async fn list(
    s: &SqliteStore,
    org: &OrgId,
    principal: Option<&PrincipalId>,
    page: Page,
) -> Res<PageOf<TokenInfo>> {
    let after = page.after.as_ref().map(|t| t.as_str().to_owned());
    if let Some(a) = &after {
        parse::<TokenId>(a).map_err(bad_token)?;
    }
    let (org, owner) = (org.as_str(), principal.map(ToString::to_string));
    let limit = page.effective_limit();
    let fetch = i64::from(limit) + 1;
    let rows = sqlx::query_as!(
        TokenRow,
        "SELECT id, principal_id, prefix, description, created_at, created_by, expires_at,
           revoked_at, revoked_by, last_used_at, phc_hash, pepper_id
         FROM tokens
         WHERE org_id = ?1 AND (?2 IS NULL OR principal_id = ?2) AND (?3 IS NULL OR id > ?3)
         ORDER BY id LIMIT ?4",
        org,
        owner,
        after,
        fetch,
    )
    .fetch_all(s.state.reader())
    .await
    .map_err(db_error)?;
    let items = rows.iter().map(TokenRow::info).collect::<Res<Vec<_>>>()?;
    Ok(page_of(items, limit, |t| t.id.to_string()))
}

/// Unrevoked tokens of `principal` that expire after `now`.
pub(super) async fn count_active(
    s: &SqliteStore,
    principal: &PrincipalId,
    now: TimestampMs,
) -> Res<u32> {
    let (owner, now) = (principal.to_string(), now.as_millis());
    let n = sqlx::query_scalar!(
        "SELECT count(*) AS n FROM tokens
         WHERE principal_id = ?1 AND revoked_at IS NULL AND expires_at > ?2",
        owner,
        now,
    )
    .fetch_one(s.state.reader())
    .await
    .map_err(db_error)?;
    uint(n)
}

/// ✉ Revokes a token: `NotFound`, or `Conflict` when already revoked (nothing written).
pub(super) async fn revoke(
    s: &SqliteStore,
    id: &TokenId,
    at: TimestampMs,
    rec: SystemRecord,
) -> Res<TokenInfo> {
    let mut tx = begin(&s.state).await?;
    let tid = id.to_string();
    let row = by_id(&mut tx, &tid).await?.ok_or(StoreError::NotFound)?;
    if row.revoked_at.is_some() {
        return Err(StoreError::Conflict);
    }
    let (at, by) = (at.as_millis(), actor_of(&rec).to_string());
    sqlx::query!(
        "UPDATE tokens SET revoked_at = ?1, revoked_by = ?2 WHERE id = ?3",
        at,
        by,
        tid,
    )
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    outbox::insert(&mut tx, &[rec]).await?;
    let info = by_id(&mut tx, &tid)
        .await?
        .ok_or(StoreError::Corrupt)?
        .info()?;
    commit(tx).await?;
    Ok(info)
}

/// `last_used_at`; no outbox.
pub(super) async fn touch(s: &SqliteStore, id: &TokenId, at: TimestampMs) -> Res<()> {
    let (tid, at) = (id.to_string(), at.as_millis());
    let done = sqlx::query!("UPDATE tokens SET last_used_at = ?1 WHERE id = ?2", at, tid)
        .execute(s.state.writer())
        .await
        .map_err(db_error)?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound);
    }
    Ok(())
}

/// Revokes every unrevoked token of `principal` inside the caller's transaction; their ids.
pub(super) async fn revoke_all(
    conn: &mut SqliteConnection,
    principal: &str,
    at: i64,
    by: &str,
) -> Res<Vec<TokenId>> {
    let ids = sqlx::query_scalar!(
        "SELECT id FROM tokens WHERE principal_id = ?1 AND revoked_at IS NULL ORDER BY id",
        principal,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    sqlx::query!(
        "UPDATE tokens SET revoked_at = ?1, revoked_by = ?2
         WHERE principal_id = ?3 AND revoked_at IS NULL",
        at,
        by,
        principal,
    )
    .execute(&mut *conn)
    .await
    .map_err(db_error)?;
    ids.iter().map(|i| parse(i)).collect()
}
