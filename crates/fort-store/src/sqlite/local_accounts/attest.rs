//! One person, one local account (SPA-636, owner decision 2A): the person check every create
//! runs, and root recording the person of an account made before Fort kept one.
use super::{
    super::{
        approvals::rows::{begin, commit, db_error},
        outbox,
        pool::SqliteDb,
    },
    rows,
};
use crate::{
    StoreError,
    types::{LocalAccount, LocalPersonAttestation},
};
use fort_core::ledger::payload::{IdentityChanged, LocalPersonAttested};
use sqlx::SqliteConnection;

/// `Constraint("local_accounts_person")` when another local account of `org`, live or
/// disabled, already holds `person`. The partial unique index holds the same rule; this names
/// it, since the index's own failure would not say which column.
pub(super) async fn person_free(
    tx: &mut SqliteConnection,
    org: &str,
    person: Option<&str>,
) -> Result<(), StoreError> {
    let Some(person) = person else {
        return Ok(());
    };
    let n = sqlx::query_scalar!(
        "SELECT count(*) AS n FROM local_accounts WHERE org_id = ?1 AND person = ?2",
        org,
        person
    )
    .fetch_one(tx)
    .await
    .map_err(db_error)?;
    if n == 0 {
        Ok(())
    } else {
        Err(StoreError::Constraint("local_accounts_person"))
    }
}

/// `LocalAccountRepo::attest_person`: the person and its ledger entry in one transaction, only
/// on an account that has none.
pub(super) async fn attest(
    db: &SqliteDb,
    unit: &LocalPersonAttestation,
) -> Result<LocalAccount, StoreError> {
    if unit.by != fort_core::ActorRef::break_glass(0) {
        return Err(StoreError::Constraint("local_attest_actor"));
    }
    let mut tx = begin(db).await?;
    let found = rows::get(&mut tx, &unit.org_id, &unit.principal_id)
        .await?
        .ok_or(StoreError::NotFound)?;
    if found.person.is_some() {
        return Err(StoreError::Conflict);
    }
    let (org, id, person) = (
        unit.org_id.as_str(),
        unit.principal_id.to_string(),
        unit.person.as_str(),
    );
    person_free(&mut tx, org, Some(person)).await?;
    let done = sqlx::query!(
        "UPDATE local_accounts SET person = ?1
          WHERE org_id = ?2 AND principal_id = ?3 AND person IS NULL",
        person,
        org,
        id
    )
    .execute(&mut *tx)
    .await
    .map_err(db_error)?;
    if done.rows_affected() != 1 {
        return Err(StoreError::Conflict);
    }
    let entry = rows::draft(
        &unit.by,
        unit.now,
        IdentityChanged::LocalPersonAttested(LocalPersonAttested {
            by: unit.by.clone(),
            principal_id: unit.principal_id,
            person_digest: unit.person.digest(),
        }),
    )?;
    outbox::insert(&mut tx, &[entry]).await?;
    let account = rows::get(&mut tx, &unit.org_id, &unit.principal_id)
        .await?
        .ok_or(StoreError::Corrupt)?;
    commit(tx).await?;
    Ok(account)
}
