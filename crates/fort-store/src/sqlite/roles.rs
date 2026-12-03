//! `roles` (RBAC-001, RBAC-011): built-ins seeded by migration and kept in sync at start,
//! custom roles put and deleted through `IdentityService`. Permissions are stored expanded and
//! sorted, as a JSON array of their text forms.

use fort_core::OrgId;
use fort_core::identity::{Permission, RoleName};
use fort_core::ledger::SystemRecord;
use sqlx::SqliteConnection;

use super::approvals::rows::{begin, commit, db_error, parse};
use super::outbox;
use super::projects::Res;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::types::Role;

/// `perms` without repeats, sorted by their text, as the migration stores them.
fn sorted(perms: &[Permission]) -> Vec<Permission> {
    let mut out = perms.to_vec();
    out.sort_by_key(ToString::to_string);
    out.dedup();
    out
}

/// The stored text of `perms`.
fn perms_json(perms: &[Permission]) -> Res<String> {
    let sorted = sorted(perms);
    serde_json::to_string(&sorted).map_err(|_| StoreError::Constraint("roles_permissions"))
}

fn perms_of(json: &str) -> Res<Vec<Permission>> {
    serde_json::from_str(json).map_err(|_| StoreError::Corrupt)
}

/// Every role of the org, by name.
pub(super) async fn list(conn: &mut SqliteConnection, org: &OrgId) -> Res<Vec<Role>> {
    let org = org.as_str();
    let rows = sqlx::query!(
        "SELECT name, description, permissions_json, builtin FROM roles
         WHERE org_id = ?1 ORDER BY name",
        org,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    rows.into_iter()
        .map(|r| {
            Ok(Role {
                name: parse(&r.name)?,
                description: r.description,
                permissions: perms_of(&r.permissions_json)?,
                builtin: r.builtin != 0,
            })
        })
        .collect()
}

/// Whether the stored role `name` is built in; `None` when there is none.
async fn builtin_of(conn: &mut SqliteConnection, org: &str, name: &str) -> Res<Option<bool>> {
    let b = sqlx::query_scalar!(
        "SELECT builtin FROM roles WHERE org_id = ?1 AND name = ?2",
        org,
        name,
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?;
    Ok(b.map(|b| b != 0))
}

/// Inserts or replaces `r` as built-in or not, keeping `created_at` of an existing row.
async fn upsert(
    conn: &mut SqliteConnection,
    org: &str,
    r: &Role,
    builtin: bool,
    at: i64,
) -> Res<()> {
    let (name, perms, builtin) = (
        r.name.as_str(),
        perms_json(&r.permissions)?,
        i64::from(builtin),
    );
    sqlx::query!(
        "INSERT INTO roles (org_id, name, description, permissions_json, builtin, created_at,
           updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)
         ON CONFLICT (org_id, name) DO UPDATE SET description = ?3, permissions_json = ?4,
           builtin = ?5, updated_at = ?6",
        org,
        name,
        r.description,
        perms,
        builtin,
        at,
    )
    .execute(&mut *conn)
    .await
    .map_err(super::approvals::rows::constraint("roles"))?;
    Ok(())
}

/// ✉ Puts a custom role; a built-in name, or `builtin` set, is `Constraint("roles_builtin")`.
pub(super) async fn put(s: &SqliteStore, org: &OrgId, r: &Role, rec: SystemRecord) -> Res<()> {
    let mut tx = begin(&s.state).await?;
    let org = org.as_str();
    if r.builtin || builtin_of(&mut tx, org, r.name.as_str()).await? == Some(true) {
        return Err(StoreError::Constraint("roles_builtin"));
    }
    upsert(&mut tx, org, r, false, rec.ts().as_millis()).await?;
    outbox::insert(&mut tx, &[rec]).await?;
    commit(tx).await
}

/// ✉ Deletes a custom role: `NotFound`, `Constraint("roles_builtin")`, or
/// `Constraint("role_bindings_role")` while any binding names it.
pub(super) async fn delete(
    s: &SqliteStore,
    org: &OrgId,
    name: &RoleName,
    rec: SystemRecord,
) -> Res<()> {
    let mut tx = begin(&s.state).await?;
    let (org, name) = (org.as_str(), name.as_str());
    match builtin_of(&mut tx, org, name).await? {
        None => return Err(StoreError::NotFound),
        Some(true) => return Err(StoreError::Constraint("roles_builtin")),
        Some(false) => {}
    }
    let bound = sqlx::query_scalar!(
        "SELECT count(*) AS n FROM role_bindings WHERE org_id = ?1 AND role = ?2",
        org,
        name,
    )
    .fetch_one(&mut *tx)
    .await
    .map_err(db_error)?;
    if bound > 0 {
        return Err(StoreError::Constraint("role_bindings_role"));
    }
    sqlx::query!(
        "DELETE FROM roles WHERE org_id = ?1 AND name = ?2",
        org,
        name
    )
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    outbox::insert(&mut tx, &[rec]).await?;
    commit(tx).await
}

/// ✉ Rewrites each catalogue role whose stored row differs (or is missing), one `rec(role)`
/// row each, all in one transaction (RBAC-001); the count rewritten.
pub(super) async fn sync_builtins(
    s: &SqliteStore,
    org: &OrgId,
    cat: &[Role],
    rec: &(dyn Fn(&Role) -> SystemRecord + Send + Sync),
) -> Res<u32> {
    let mut tx = begin(&s.state).await?;
    let stored = list(&mut tx, org).await?;
    let mut changed = 0u32;
    for r in cat {
        let mut want = Role {
            builtin: true,
            ..r.clone()
        };
        want.permissions = sorted(&want.permissions);
        if stored.contains(&want) {
            continue;
        }
        let draft = rec(r);
        upsert(&mut tx, org.as_str(), &want, true, draft.ts().as_millis()).await?;
        outbox::insert(&mut tx, &[draft]).await?;
        changed = changed.saturating_add(1);
    }
    commit(tx).await?;
    Ok(changed)
}
