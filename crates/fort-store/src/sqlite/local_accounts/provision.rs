//! Root provisioning is one state transaction, including direct bindings.
use super::{
    super::{
        approvals::rows::{begin, commit, constraint, db_error},
        outbox,
        pool::SqliteDb,
    },
    rows,
};
use crate::{
    StoreError,
    types::{BindingSubject, LocalAccount, NewBinding, NewLocalAccount},
};
use fort_core::identity::{PrincipalKind, Scope};
use fort_core::ledger::payload::{
    BindingChange, EntryBody, IdentityChanged, LocalAccountCreated, RoleChanged, SubjectRecord,
};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
use sqlx::SqliteConnection;

pub(super) async fn create(
    db: &SqliteDb,
    unit: &NewLocalAccount,
) -> Result<LocalAccount, StoreError> {
    check(unit)?;
    let mut tx = begin(db).await?;
    if let Some(cutoff) = unit.bootstrap_group_seen_after {
        bootstrap(&mut tx, unit, cutoff).await?;
    }
    let account = insert(&mut tx, unit).await?;
    commit(tx).await?;
    Ok(account)
}
/// The unit's own rules, before any transaction.
pub(super) fn check(unit: &NewLocalAccount) -> Result<(), StoreError> {
    if unit.created_by != fort_core::ActorRef::break_glass(0)
        || unit.display.chars().count() > 128
        || unit.phc_hash.0.is_empty()
        || unit.pepper_id.is_empty()
    {
        return Err(StoreError::Constraint("local_provision"));
    }
    expiry(unit.now, unit.expires_at, 86_400_000)
}
/// The principal, account, audit entry and bindings, on `tx`.
pub(super) async fn insert(
    tx: &mut SqliteConnection,
    unit: &NewLocalAccount,
) -> Result<LocalAccount, StoreError> {
    let (id, org, name, by, now) = (
        unit.id.to_string(),
        unit.org_id.as_str(),
        unit.username.as_str(),
        unit.created_by.as_str(),
        unit.now.as_millis(),
    );
    sqlx::query!("INSERT INTO principals(id,org_id,kind,display,created_at,created_by) VALUES(?1,?2,'local_user',?3,?4,?5)",id,org,unit.display,now,by).execute(&mut *tx).await.map_err(constraint("local_principal"))?;
    let exp = unit.expires_at.as_millis();
    let person = unit
        .person
        .as_ref()
        .map(fort_core::local_auth::LocalPerson::as_str);
    super::attest::person_free(&mut *tx, org, person).await?;
    sqlx::query!("INSERT INTO local_accounts(principal_id,org_id,username,person,password_phc,pepper_id,credential_epoch,state,temporary_expires_at,created_at,created_by,credential_changed_at,credential_changed_by) VALUES(?1,?2,?3,?9,?4,?5,1,'delivery_pending',?6,?7,?8,?7,?8)",id,org,name,unit.phc_hash.0,unit.pepper_id,exp,now,by,person).execute(&mut *tx).await.map_err(constraint("local_accounts_username"))?;
    let account = rows::get(&mut *tx, &unit.org_id, &unit.id)
        .await?
        .ok_or(StoreError::Corrupt)?;
    let created = rows::draft(
        &unit.created_by,
        unit.now,
        IdentityChanged::LocalAccountCreated(LocalAccountCreated {
            by: unit.created_by.clone(),
            principal_id: unit.id,
            username: unit.username.clone(),
            credential_epoch: account.credential_epoch,
            person_digest: unit
                .person
                .as_ref()
                .map(fort_core::local_auth::LocalPerson::digest),
        }),
    )?;
    outbox::insert(&mut *tx, &[created]).await?;
    for barrier in &unit.bindings {
        binding(&mut *tx, unit, barrier).await?;
    }
    Ok(account)
}
pub(super) fn expiry(
    now: fort_core::TimestampMs,
    exp: fort_core::TimestampMs,
    max: i64,
) -> Result<(), StoreError> {
    if exp
        .as_millis()
        .checked_sub(now.as_millis())
        .is_none_or(|d| d <= 0 || d > max)
    {
        return Err(StoreError::Constraint("local_expiry"));
    }
    Ok(())
}
async fn bootstrap(
    connection: &mut SqliteConnection,
    unit: &NewLocalAccount,
    cutoff: fort_core::TimestampMs,
) -> Result<(), StoreError> {
    let (org, after) = (unit.org_id.as_str(), cutoff.as_millis());
    let sequence=sqlx::query_scalar!("SELECT count(*) AS n FROM role_bindings b WHERE b.org_id=?1 AND b.role='admin' AND b.scope='global' AND (EXISTS(SELECT 1 FROM principals p WHERE p.id=b.principal_id AND p.org_id=?1 AND p.disabled_at IS NULL) OR EXISTS(SELECT 1 FROM principal_groups g JOIN principals p ON p.id=g.principal_id WHERE g.issuer=b.group_issuer AND g.group_name=b.group_name AND g.observed_at>?2 AND p.org_id=?1 AND p.kind='user' AND p.disabled_at IS NULL))",org,after).fetch_one(connection).await.map_err(db_error)?;
    if sequence > 0 {
        return Err(StoreError::Conflict);
    }
    if !unit.bindings.iter().any(|barrier| {
        barrier.role.as_str() == "admin"
            && barrier.scope == Scope::Global
            && barrier.subject
                == BindingSubject::Principal {
                    id: unit.id,
                    kind: PrincipalKind::LocalUser,
                }
    }) {
        return Err(StoreError::Constraint("local_bootstrap_binding"));
    }
    Ok(())
}
/// The referenced role and project exist, named here (in the transaction) as the identity store
/// names them: the foreign key's own failure would only say `role_bindings`, which the API could
/// not tell from any other.
async fn refs_exist(
    connection: &mut SqliteConnection,
    org: &str,
    role: &str,
    project: Option<&str>,
) -> Result<(), StoreError> {
    let roles = sqlx::query_scalar!(
        "SELECT count(*) AS n FROM roles WHERE org_id = ?1 AND name = ?2",
        org,
        role
    )
    .fetch_one(&mut *connection)
    .await
    .map_err(db_error)?;
    if roles == 0 {
        return Err(StoreError::Constraint("role_bindings_role_fk"));
    }
    if let Some(principal) = project {
        let sequence = sqlx::query_scalar!(
            "SELECT count(*) AS n FROM projects WHERE id=?1 AND org_id=?2 AND deleted_at IS NULL",
            principal,
            org
        )
        .fetch_one(&mut *connection)
        .await
        .map_err(db_error)?;
        if sequence == 0 {
            return Err(StoreError::Constraint("role_bindings_project"));
        }
    }
    Ok(())
}
async fn binding(
    connection: &mut SqliteConnection,
    unit: &NewLocalAccount,
    barrier: &NewBinding,
) -> Result<(), StoreError> {
    if barrier.org_id != unit.org_id
        || barrier.created_by != unit.created_by
        || barrier.subject
            != (BindingSubject::Principal {
                id: unit.id,
                kind: PrincipalKind::LocalUser,
            })
    {
        return Err(StoreError::Constraint("local_binding"));
    }
    let (id, org, role, pid, by, at) = (
        barrier.id.to_string(),
        barrier.org_id.as_str(),
        barrier.role.as_str(),
        unit.id.to_string(),
        unit.created_by.as_str(),
        unit.now.as_millis(),
    );
    let (scope, project) = (
        barrier.scope.to_string(),
        match barrier.scope {
            Scope::Global => None,
            Scope::Project(principal) => Some(principal.to_string()),
        },
    );
    refs_exist(connection, org, role, project.as_deref()).await?;
    sqlx::query!("INSERT INTO role_bindings(id,org_id,role,scope,scope_project_id,subject_kind,principal_id,subject_key,created_at,created_by) VALUES(?1,?2,?3,?4,?5,'local_user',?6,?6,?7,?8)",id,org,role,scope,project,pid,at,by).execute(&mut *connection).await.map_err(constraint("role_bindings"))?;
    let body = EntryBody::RoleChanged(RoleChanged::BindingAdded(BindingChange {
        by: unit.created_by.clone(),
        binding_id: barrier.id,
        subject: SubjectRecord::User {
            principal_id: unit.id,
        },
        role: barrier.role.clone(),
        scope: barrier.scope,
    }));
    let draft = LedgerDraft::new(
        StreamRef::System.id(),
        unit.now,
        Actor::BreakGlass { uid: 0 },
        None,
        body,
    )
    .map_err(|_| StoreError::Corrupt)?;
    outbox::insert(connection, &[draft]).await
}
