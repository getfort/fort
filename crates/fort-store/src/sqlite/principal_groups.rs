//! Principal rows as the repository reads them back, with `principal_groups`: the groups of
//! each principal's last verified token (design/05 §3.6), replaced as a whole by `touch_user`.

use fort_core::identity::{GroupKey, IssuerUrl, PrincipalKind};
use fort_core::ledger::{Actor, LedgerDraft};
use fort_core::{ActorRef, OrgId, PrincipalId};
use sqlx::SqliteConnection;

use super::approvals::rows::{begin, commit, db_error, parse, parse_opt, ts, ts_opt};
use super::projects::Res;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::types::{Principal, UserSeen};

/// One `principals` row.
pub(super) struct PrincipalRow {
    pub id: String,
    pub org_id: String,
    pub kind: String,
    pub oidc_iss: Option<String>,
    pub oidc_sub: Option<String>,
    pub name: Option<String>,
    pub display: String,
    pub placeholder: i64,
    pub disabled_at: Option<i64>,
    pub disabled_by: Option<String>,
    pub groups_observed_at: Option<i64>,
    pub last_seen_at: Option<i64>,
    pub created_at: i64,
    pub created_by: String,
}

/// The column text of a kind.
pub(super) const fn kind_text(k: PrincipalKind) -> &'static str {
    match k {
        PrincipalKind::User => "user",
        PrincipalKind::LocalUser => "local_user",
        PrincipalKind::ServiceAccount => "service_account",
    }
}

fn kind_of(s: &str) -> Res<PrincipalKind> {
    match s {
        "user" => Ok(PrincipalKind::User),
        "local_user" => Ok(PrincipalKind::LocalUser),
        "service_account" => Ok(PrincipalKind::ServiceAccount),
        _ => Err(StoreError::Corrupt),
    }
}

/// A stored actor.
pub(super) fn actor(s: &str) -> Res<ActorRef> {
    ActorRef::new(s).map_err(|_| StoreError::Corrupt)
}

/// Who a record names as its actor (the `disabled_by`/`revoked_by` columns), as the fake does.
pub(super) fn actor_of(rec: &LedgerDraft) -> ActorRef {
    match rec.actor() {
        Actor::Principal { principal_id, .. } => ActorRef::principal(*principal_id),
        Actor::BreakGlass { uid } => ActorRef::break_glass(*uid),
        _ => ActorRef::system(),
    }
}

impl PrincipalRow {
    /// The principal, with its groups read on `conn`.
    pub(super) async fn load(self, conn: &mut SqliteConnection) -> Res<Principal> {
        let groups = groups_of(conn, &self.id).await?;
        if self.kind == "local_user"
            && (self.oidc_iss.is_some()
                || self.oidc_sub.is_some()
                || self.name.is_some()
                || self.placeholder != 0
                || !groups.is_empty()
                || self.groups_observed_at.is_some())
        {
            return Err(StoreError::Corrupt);
        }
        Ok(Principal {
            id: parse(&self.id)?,
            org_id: OrgId::new(self.org_id).map_err(|_| StoreError::Corrupt)?,
            kind: kind_of(&self.kind)?,
            oidc_iss: parse_opt(self.oidc_iss.as_deref())?,
            oidc_sub: self.oidc_sub,
            name: parse_opt(self.name.as_deref())?,
            display: self.display,
            placeholder: self.placeholder != 0,
            disabled_at: ts_opt(self.disabled_at),
            disabled_by: self.disabled_by.as_deref().map(actor).transpose()?,
            groups,
            groups_observed_at: ts_opt(self.groups_observed_at),
            last_seen_at: ts_opt(self.last_seen_at),
            created_at: ts(self.created_at),
            created_by: actor(&self.created_by)?,
        })
    }
}

/// One principal on `conn`.
pub(super) async fn get(conn: &mut SqliteConnection, id: &str) -> Res<Option<Principal>> {
    let row = sqlx::query_as!(
        PrincipalRow,
        "SELECT id, org_id, kind, oidc_iss, oidc_sub, name, display, placeholder, disabled_at,
           disabled_by, groups_observed_at, last_seen_at, created_at, created_by
         FROM principals WHERE id = ?1",
        id,
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?;
    match row {
        Some(r) => Ok(Some(r.load(conn).await?)),
        None => Ok(None),
    }
}

/// The principal's groups, sorted by issuer and name.
pub(super) async fn groups_of(conn: &mut SqliteConnection, id: &str) -> Res<Vec<GroupKey>> {
    let rows = sqlx::query!(
        "SELECT issuer, group_name FROM principal_groups WHERE principal_id = ?1
         ORDER BY issuer, group_name",
        id,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            let issuer: IssuerUrl = parse(&r.issuer)?;
            GroupKey::new(issuer, r.group_name).map_err(|_| StoreError::Corrupt)
        })
        .collect()
}

/// Replaces the principal's groups with `groups`, observed at `at`, and sets
/// `groups_observed_at`, inside the caller's transaction.
pub(super) async fn replace(
    conn: &mut SqliteConnection,
    id: &str,
    groups: &[GroupKey],
    at: i64,
) -> Res<()> {
    sqlx::query!("DELETE FROM principal_groups WHERE principal_id = ?1", id)
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
    for g in groups {
        let (issuer, name) = (g.issuer.as_str(), g.name.as_str());
        sqlx::query!(
            "INSERT INTO principal_groups (org_id, principal_id, issuer, group_name, observed_at)
             SELECT org_id, id, ?2, ?3, ?4 FROM principals WHERE id = ?1
             ON CONFLICT (principal_id, issuer, group_name) DO UPDATE SET observed_at = ?4",
            id,
            issuer,
            name,
            at,
        )
        .execute(&mut *conn)
        .await
        .map_err(db_error)?;
    }
    sqlx::query!(
        "UPDATE principals SET groups_observed_at = ?1 WHERE id = ?2",
        at,
        id,
    )
    .execute(&mut *conn)
    .await
    .map_err(db_error)?;
    Ok(())
}

/// `touch_user`: `last_seen_at`, and with `Some(groups)` the groups, in one transaction; no
/// outbox.
pub(super) async fn touch(s: &SqliteStore, id: &PrincipalId, seen: &UserSeen) -> Res<()> {
    super::principals::local_oidc_guard(s, id).await?;

    let mut tx = begin(&s.state).await?;
    let (pid, at) = (id.to_string(), seen.at.as_millis());
    let done = sqlx::query!(
        "UPDATE principals SET last_seen_at = ?1 WHERE id = ?2",
        at,
        pid
    )
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    if done.rows_affected() == 0 {
        return Err(StoreError::NotFound);
    }
    if let Some(groups) = &seen.groups {
        replace(&mut tx, &pid, groups, at).await?;
    }
    commit(tx).await
}

/// `claim_placeholder`: the IdP's display and `placeholder = 0`, only while it is still a
/// placeholder, in one transaction; no outbox. `true` for the one call that changed it.
pub(super) async fn claim(s: &SqliteStore, id: &PrincipalId, display: &str) -> Res<bool> {
    super::principals::local_oidc_guard(s, id).await?;

    let mut tx = begin(&s.state).await?;
    let pid = id.to_string();
    let done = sqlx::query!(
        "UPDATE principals SET display = ?1, placeholder = 0 WHERE id = ?2 AND placeholder = 1",
        display,
        pid
    )
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    if done.rows_affected() == 1 {
        commit(tx).await?;
        return Ok(true);
    }
    let known = sqlx::query_scalar!("SELECT id FROM principals WHERE id = ?1", pid)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_error)?;
    commit(tx).await?;
    known.map(|_| false).ok_or(StoreError::NotFound)
}
