//! `role_bindings` (design/05 §2.12): a subject (a principal, or a group keyed by issuer URL
//! and name, RBAC-010), a role and a scope; the authorisation snapshot and the global-admin
//! holders (RBAC-007) read it in one transaction.

use std::collections::BTreeMap;

use fort_core::identity::{BindingId, GroupKey, PrincipalKind, Scope};
use fort_core::ledger::SystemRecord;
use fort_core::{OrgId, PrincipalId, ProjectId};
use sqlx::SqliteConnection;

use super::approvals::rows::{begin, commit, constraint, db_error, parse, ts};
use super::outbox;
use super::principal_groups::{actor, kind_text};
use super::projects::Res;
use super::roles;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::types::{
    AdminHolders, AuthzSnapshot, BindOutcome, Binding, BindingFilter, BindingSubject, NewBinding,
    TimestampMs,
};

/// One `role_bindings` row.
struct BindingRow {
    id: String,
    org_id: String,
    role: String,
    scope: String,
    subject_kind: String,
    principal_id: Option<String>,
    group_issuer: Option<String>,
    group_name: Option<String>,
    created_at: i64,
    created_by: String,
}

impl TryFrom<BindingRow> for Binding {
    type Error = StoreError;

    fn try_from(r: BindingRow) -> Res<Self> {
        let subject = match (
            r.subject_kind.as_str(),
            r.principal_id,
            r.group_issuer,
            r.group_name,
        ) {
            ("local_user", Some(id), None, None) => BindingSubject::Principal {
                id: parse(&id)?,
                kind: PrincipalKind::LocalUser,
            },
            ("user", Some(id), None, None) => BindingSubject::Principal {
                id: parse(&id)?,
                kind: PrincipalKind::User,
            },
            ("service_account", Some(id), None, None) => BindingSubject::Principal {
                id: parse(&id)?,
                kind: PrincipalKind::ServiceAccount,
            },
            ("group", None, Some(issuer), Some(name)) => BindingSubject::Group(
                GroupKey::new(parse(&issuer)?, name).map_err(|_| StoreError::Corrupt)?,
            ),
            _ => return Err(StoreError::Corrupt),
        };
        Ok(Self {
            id: parse(&r.id)?,
            org_id: OrgId::new(r.org_id).map_err(|_| StoreError::Corrupt)?,
            role: parse(&r.role)?,
            scope: parse(&r.scope)?,
            subject,
            created_at: ts(r.created_at),
            created_by: actor(&r.created_by)?,
        })
    }
}

/// The subject's `(subject_kind, subject_key, principal_id, group_issuer, group_name)`; a
/// group's key is the JCS of `{"issuer", "name"}`.
type SubjectCols = (
    &'static str,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
);

fn subject_cols(s: &BindingSubject) -> Res<SubjectCols> {
    Ok(match s {
        BindingSubject::Principal { id, kind } => (
            kind_text(*kind),
            id.to_string(),
            Some(id.to_string()),
            None,
            None,
        ),
        BindingSubject::Group(g) => {
            let key = serde_json::json!({"issuer": g.issuer.as_str(), "name": g.name});
            let key = serde_jcs::to_string(&key)
                .map_err(|_| StoreError::Constraint("role_bindings_subject"))?;
            (
                "group",
                key,
                None,
                Some(g.issuer.as_str().to_owned()),
                Some(g.name.clone()),
            )
        }
    })
}

/// Bindings matching `f`, by id.
pub(super) async fn list(conn: &mut SqliteConnection, f: &BindingFilter) -> Res<Vec<Binding>> {
    let org = f.org.as_str();
    let subject = f.subject.as_ref().map(subject_cols).transpose()?;
    let (kind, key) = subject.map_or((None, None), |(k, key, ..)| (Some(k), Some(key)));
    let role = f.role.as_ref().map(|r| r.as_str().to_owned());
    let scope = f.scope.map(|s| s.to_string());
    let rows = sqlx::query_as!(
        BindingRow,
        "SELECT id, org_id, role, scope, subject_kind, principal_id, group_issuer, group_name,
           created_at, created_by
         FROM role_bindings
         WHERE org_id = ?1 AND (?2 IS NULL OR (subject_kind = ?2 AND subject_key = ?3))
           AND (?4 IS NULL OR role = ?4) AND (?5 IS NULL OR scope = ?5)
         ORDER BY id",
        org,
        kind,
        key,
        role,
        scope,
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    rows.into_iter().map(Binding::try_from).collect()
}

async fn by_id(conn: &mut SqliteConnection, id: &str) -> Res<Option<Binding>> {
    let row = sqlx::query_as!(
        BindingRow,
        "SELECT id, org_id, role, scope, subject_kind, principal_id, group_issuer, group_name,
           created_at, created_by
         FROM role_bindings WHERE id = ?1",
        id,
    )
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_error)?;
    row.map(Binding::try_from).transpose()
}

/// The referenced rows exist: the role, a principal subject, a project scope (the fake's
/// constraint names).
async fn check_refs(
    conn: &mut SqliteConnection,
    b: &NewBinding,
    principal: Option<&str>,
) -> Res<()> {
    let (org, role) = (b.org_id.as_str(), b.role.as_str());
    let roles = sqlx::query_scalar!(
        "SELECT count(*) AS n FROM roles WHERE org_id = ?1 AND name = ?2",
        org,
        role
    )
    .fetch_one(&mut *conn)
    .await
    .map_err(db_error)?;
    if roles == 0 {
        return Err(StoreError::Constraint("role_bindings_role_fk"));
    }
    if let Some(p) = principal {
        let n = sqlx::query_scalar!("SELECT count(*) AS n FROM principals WHERE id = ?1", p)
            .fetch_one(&mut *conn)
            .await
            .map_err(db_error)?;
        if n == 0 {
            return Err(StoreError::Constraint("role_bindings_principal"));
        }
    }
    if let Scope::Project(p) = b.scope {
        let p = p.to_string();
        let n = sqlx::query_scalar!("SELECT count(*) AS n FROM projects WHERE id = ?1", p)
            .fetch_one(&mut *conn)
            .await
            .map_err(db_error)?;
        if n == 0 {
            return Err(StoreError::Constraint("role_bindings_project"));
        }
    }
    Ok(())
}

/// ✉ A binding, or `Existing` (no outbox row) when the same `(subject, role, scope)` exists.
pub(super) async fn insert(s: &SqliteStore, b: &NewBinding, rec: SystemRecord) -> Res<BindOutcome> {
    let mut tx = begin(&s.state).await?;
    let (kind, key, principal, issuer, name) = subject_cols(&b.subject)?;
    let (org, role, scope) = (b.org_id.as_str(), b.role.as_str(), b.scope.to_string());
    let same = sqlx::query_scalar!(
        "SELECT id FROM role_bindings
         WHERE org_id = ?1 AND subject_kind = ?2 AND subject_key = ?3 AND role = ?4 AND scope = ?5",
        org,
        kind,
        key,
        role,
        scope,
    )
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_error)?;
    if let Some(id) = same {
        let existing = by_id(&mut tx, &id).await?.ok_or(StoreError::Corrupt)?;
        return Ok(BindOutcome::Existing(existing));
    }
    check_refs(&mut tx, b, principal.as_deref()).await?;
    let (id, now, by) = (b.id.to_string(), b.now.as_millis(), b.created_by.as_str());
    let project = match b.scope {
        Scope::Project(p) => Some(p.to_string()),
        Scope::Global => None,
    };
    sqlx::query!(
        "INSERT INTO role_bindings (id, org_id, role, scope, scope_project_id, subject_kind,
           principal_id, group_issuer, group_name, subject_key, created_at, created_by)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        id,
        org,
        role,
        scope,
        project,
        kind,
        principal,
        issuer,
        name,
        key,
        now,
        by,
    )
    .execute(&mut *tx)
    .await
    .map_err(constraint("role_bindings"))?;
    outbox::insert(&mut tx, &[rec]).await?;
    let binding = by_id(&mut tx, &id).await?.ok_or(StoreError::Corrupt)?;
    commit(tx).await?;
    Ok(BindOutcome::Created(binding))
}

/// ✉ Deletes a binding and returns it; `NotFound` when there is none.
pub(super) async fn delete(s: &SqliteStore, id: &BindingId, rec: SystemRecord) -> Res<Binding> {
    let mut tx = begin(&s.state).await?;
    let bid = id.to_string();
    let binding = by_id(&mut tx, &bid).await?.ok_or(StoreError::NotFound)?;
    sqlx::query!("DELETE FROM role_bindings WHERE id = ?1", bid)
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
    outbox::insert(&mut tx, &[rec]).await?;
    commit(tx).await?;
    Ok(binding)
}

/// Deletes every binding of `principal` inside the caller's transaction; their ids.
pub(super) async fn delete_of_principal(
    conn: &mut SqliteConnection,
    principal: &str,
) -> Res<Vec<BindingId>> {
    let ids = sqlx::query_scalar!(
        "SELECT id FROM role_bindings WHERE principal_id = ?1 ORDER BY id",
        principal
    )
    .fetch_all(&mut *conn)
    .await
    .map_err(db_error)?;
    sqlx::query!(
        "DELETE FROM role_bindings WHERE principal_id = ?1",
        principal
    )
    .execute(&mut *conn)
    .await
    .map_err(db_error)?;
    ids.iter().map(|i| parse(i)).collect()
}

fn all(org: &OrgId) -> BindingFilter {
    BindingFilter {
        org: org.clone(),
        subject: None,
        role: None,
        scope: None,
    }
}

/// Roles, bindings and live projects in one read transaction.
pub(super) async fn snapshot(s: &SqliteStore, org: &OrgId) -> Res<AuthzSnapshot> {
    let mut tx = s.state.reader().begin().await.map_err(db_error)?;
    let roles = roles::list(&mut tx, org).await?;
    let bindings = list(&mut tx, &all(org)).await?;
    let o = org.as_str();
    let ids = sqlx::query_scalar!(
        "SELECT id FROM projects WHERE org_id = ?1 AND deleted_at IS NULL ORDER BY id",
        o
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db_error)?;
    let projects = ids
        .iter()
        .map(|i| parse::<ProjectId>(i))
        .collect::<Res<Vec<_>>>()?;
    tx.commit().await.map_err(db_error)?;
    Ok(AuthzSnapshot {
        roles,
        bindings,
        projects,
    })
}

/// Enabled direct holders of `admin @ global`, and each bound group with its enabled members
/// observed after `seen_after`.
pub(super) async fn admin_holders(
    s: &SqliteStore,
    org: &OrgId,
    seen_after: TimestampMs,
) -> Res<AdminHolders> {
    let mut tx = s.state.reader().begin().await.map_err(db_error)?;
    let (o, after) = (org.as_str(), seen_after.as_millis());
    let direct = sqlx::query_scalar!(
        "SELECT b.principal_id AS \"id!\" FROM role_bindings b JOIN principals p ON p.id = b.principal_id
         WHERE b.org_id = ?1 AND b.role = 'admin' AND b.scope = 'global' AND p.disabled_at IS NULL
         ORDER BY b.id",
        o,
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db_error)?;
    let members = sqlx::query!(
        "SELECT b.id AS binding, b.group_issuer AS \"issuer!\", b.group_name AS \"name!\",
           g.principal_id AS member
         FROM role_bindings b
         LEFT JOIN principal_groups g ON g.issuer = b.group_issuer AND g.group_name = b.group_name
           AND g.observed_at > ?2
           AND g.principal_id IN (SELECT id FROM principals WHERE disabled_at IS NULL)
         WHERE b.org_id = ?1 AND b.role = 'admin' AND b.scope = 'global' AND b.group_issuer IS NOT NULL
         ORDER BY b.id, g.principal_id",
        o,
        after,
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db_error)?;
    tx.commit().await.map_err(db_error)?;
    let mut groups: BTreeMap<String, (GroupKey, Vec<PrincipalId>)> = BTreeMap::new();
    for m in members {
        let key = GroupKey::new(parse(&m.issuer)?, m.name).map_err(|_| StoreError::Corrupt)?;
        let entry = groups.entry(m.binding).or_insert_with(|| (key, Vec::new()));
        if let Some(id) = m.member {
            entry.1.push(parse(&id)?);
        }
    }
    Ok(AdminHolders {
        principals: direct.iter().map(|i| parse(i)).collect::<Res<Vec<_>>>()?,
        groups: groups.into_values().collect(),
    })
}
