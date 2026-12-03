//! `check-query-metadata --bootstrap`'s compile scaffold (SPA-484): one scratch database with
//! both migration sets, used only as `DATABASE_URL` so fort-store's query macros compile while a
//! query still has no offline metadata. Nothing is described on it: the checker still describes
//! each query on a fresh copy of its own owner's database. Like `check-schema`, this only applies
//! migrations; it runs no query.

use std::path::{Path, PathBuf};

use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

use crate::report::{Result, XtaskError};
use crate::rules::sql::MIGRATIONS_DIR;

/// The ledger set's history table, apart from the state set's `_sqlx_migrations`.
const LEDGER_HISTORY: &str = "_sqlx_migrations_ledger";

/// Builds `<out>/compile-scaffold.db` afresh from the checkout at `root`; returns its path.
pub fn build(root: &Path, out: &Path) -> Result<PathBuf> {
    let fail = |e: &dyn std::fmt::Display| XtaskError::Schema(format!("query scaffold: {e}"));
    std::fs::create_dir_all(out).map_err(XtaskError::io(out))?;
    let path = out.join("compile-scaffold.db");
    if path.exists() {
        std::fs::remove_file(&path).map_err(XtaskError::io(&path))?;
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| fail(&e))?;
    runtime.block_on(async {
        let options = SqliteConnectOptions::new()
            .filename(&path)
            .create_if_missing(true);
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(options)
            .await
            .map_err(|e| fail(&e))?;
        for (set, history) in [("state", None), ("ledger", Some(LEDGER_HISTORY))] {
            let mut migrator = Migrator::new(root.join(MIGRATIONS_DIR).join(set))
                .await
                .map_err(|e| fail(&format!("{set} migrations: {e}")))?;
            if let Some(table) = history {
                migrator.dangerous_set_table_name(table);
            }
            migrator
                .run(&pool)
                .await
                .map_err(|e| fail(&format!("{set} migrations: {e}")))?;
        }
        pool.close().await;
        Ok::<(), XtaskError>(())
    })?;
    Ok(path)
}
