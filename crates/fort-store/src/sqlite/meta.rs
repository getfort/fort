//! `MetaRepo` over `schema_meta` (design/15 §3.1): install facts written once, the version that
//! last opened the databases, and the migrations applied to each.

use async_trait::async_trait;
use fort_core::ledger::LedgerId;
use sqlx::migrate::{Migrate, MigrateError};

use super::approvals::rows::{begin, commit, constraint, db_error};
use super::pool::SqliteDb;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::MetaRepo;
use crate::types::{InstallId, MetaKey, SchemaVersions, TimestampMs};

impl SqliteDb {
    /// The highest migration sqlx recorded in this database (design/15 §3.1 step 3). It reads
    /// one database alone, so `fort doctor` reports each even when the other cannot be opened
    /// (M15d Q8).
    pub async fn applied_version(&self) -> Result<i64, StoreError> {
        applied_version(self).await
    }
}

/// The highest migration sqlx recorded in `db`.
async fn applied_version(db: &SqliteDb) -> Result<i64, StoreError> {
    let mut conn = db.reader().acquire().await.map_err(db_error)?;
    let applied = conn
        .list_applied_migrations("_sqlx_migrations")
        .await
        .map_err(|e| match e {
            MigrateError::Execute(e) => db_error(e),
            _ => StoreError::Io,
        })?;
    Ok(applied.iter().map(|m| m.version).max().unwrap_or(0))
}

#[async_trait]
impl MetaRepo for SqliteStore {
    async fn get(&self, key: MetaKey) -> Result<Option<String>, StoreError> {
        let key = key.as_str();
        sqlx::query_scalar!("SELECT value FROM schema_meta WHERE key = ?1", key)
            .fetch_optional(self.state.reader())
            .await
            .map_err(db_error)
    }

    async fn init(
        &self,
        install_id: InstallId,
        version: &str,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        let mut tx = begin(&self.state).await?;
        // `install_id` goes first: the primary key makes a second init a `Conflict`.
        for (key, value) in [
            (MetaKey::InstallId, install_id.to_string()),
            (MetaKey::CreatedAt, now.as_millis().to_string()),
            (MetaKey::CreatedByVersion, version.to_owned()),
        ] {
            let key = key.as_str();
            sqlx::query!(
                "INSERT INTO schema_meta (key, value) VALUES (?1, ?2)",
                key,
                value
            )
            .execute(&mut *tx)
            .await
            .map_err(constraint("schema_meta"))
            .map_err(|e| match e {
                StoreError::Constraint(_) => StoreError::Conflict,
                e => e,
            })?;
        }
        commit(tx).await
    }

    async fn schema_versions(&self) -> Result<SchemaVersions, StoreError> {
        // A state-only store has no `ledger.db` to ask.
        let ledger = self.ledger.as_ref().ok_or(StoreError::Io)?;
        Ok(SchemaVersions {
            state: applied_version(&self.state).await?,
            ledger: applied_version(ledger).await?,
            plugins: vec![],
        })
    }

    async fn bind_ledger(&self, id: LedgerId) -> Result<(), StoreError> {
        let (key, value) = (MetaKey::LedgerId.as_str(), id.to_string());
        let inserted = sqlx::query!(
            "INSERT INTO schema_meta (key, value) VALUES (?1, ?2)",
            key,
            value
        )
        .execute(self.state.writer())
        .await
        .map_err(constraint("schema_meta"));
        match inserted {
            Ok(_) => Ok(()),
            // Already bound: the same ledger is a no-op, another is refused.
            Err(StoreError::Constraint(_)) => match self.ledger_id().await? {
                Some(bound) if bound == id => Ok(()),
                _ => Err(StoreError::Conflict),
            },
            Err(e) => Err(e),
        }
    }

    async fn record_opened(&self, version: &str) -> Result<(), StoreError> {
        let key = MetaKey::LastOpenedByVersion.as_str();
        sqlx::query!(
            "INSERT INTO schema_meta (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            key,
            version
        )
        .execute(self.state.writer())
        .await
        .map_err(db_error)?;
        Ok(())
    }
}
