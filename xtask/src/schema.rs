//! `check-schema` (ARC-012): apply each core migration set to an empty in-memory SQLite
//! database with sqlx's runtime migrator (the same checksums and transactions as
//! `sqlx::migrate!()`), then check every tenant-scoped table for
//! `org_id TEXT NOT NULL DEFAULT 'default'` (design/15 S1).

use std::path::Path;

use sqlx::migrate::Migrator;
use sqlx::sqlite::SqlitePoolOptions;
use sqlx::{Pool, Sqlite};

use crate::fsutil;
use crate::report::{Finding, Result, XtaskError};
use crate::rules::sql::{MIGRATIONS_DIR, SCHEMA_INTERNAL_PREFIXES, SCHEMA_SETS, SchemaSet};

/// One column as `pragma_table_info` reports it: (cid, name, type, notnull, default, pk).
type ColumnRow = (i64, String, String, i64, Option<String>, i64);

/// Checks every migration set that exists under `root`; a missing or empty set has no
/// tables and so no findings.
pub fn check_schema(root: &Path) -> Result<Vec<Finding>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| XtaskError::Schema(format!("cannot start a runtime: {e}")))?;
    let mut out = Vec::new();
    for set in SCHEMA_SETS {
        let dir = root.join(MIGRATIONS_DIR).join(set.dir);
        if fsutil::files(root, &format!("{MIGRATIONS_DIR}/{}", set.dir), &["sql"])?.is_empty() {
            continue;
        }
        out.extend(runtime.block_on(check_set(&dir, set))?);
    }
    Ok(out)
}

async fn check_set(dir: &Path, set: &SchemaSet) -> Result<Vec<Finding>> {
    let fail = |what: &str, e: &dyn std::fmt::Display| {
        XtaskError::Schema(format!("{} set: {what}: {e}", set.dir))
    };
    let migrator = Migrator::new(dir)
        .await
        .map_err(|e| fail("cannot read migrations", &e))?;
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .map_err(|e| fail("cannot open an empty database", &e))?;
    migrator
        .run(&pool)
        .await
        .map_err(|e| fail("migrations do not apply to an empty database", &e))?;
    let mut out = Vec::new();
    for table in tables(&pool)
        .await
        .map_err(|e| fail("cannot list tables", &e))?
    {
        if SCHEMA_INTERNAL_PREFIXES
            .iter()
            .any(|p| table.starts_with(p))
            || !set.scope.is_tenant(&table)
        {
            continue;
        }
        let columns = columns(&pool, &table)
            .await
            .map_err(|e| fail("cannot read columns", &e))?;
        if let Some(problem) = org_id_problem(&columns) {
            out.push(Finding::new(
                "ARC-012",
                format!(
                    "{}.db table `{table}` {problem}; tenant-scoped tables need `org_id TEXT NOT NULL DEFAULT 'default'` (design/15 S1)",
                    set.dir
                ),
            ));
        }
    }
    pool.close().await;
    Ok(out)
}

// xtask is repository tooling, not a product crate: it reads SQLite's catalogue with plain
// queries (ARC-010 covers the product crates).
#[allow(clippy::disallowed_methods)]
async fn tables(pool: &Pool<Sqlite>) -> sqlx::Result<Vec<String>> {
    let rows: Vec<(String,)> =
        sqlx::query_as("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")
            .fetch_all(pool)
            .await?;
    Ok(rows.into_iter().map(|(name,)| name).collect())
}

#[allow(clippy::disallowed_methods)]
async fn columns(pool: &Pool<Sqlite>, table: &str) -> sqlx::Result<Vec<ColumnRow>> {
    sqlx::query_as("SELECT * FROM pragma_table_info(?1)")
        .bind(table)
        .fetch_all(pool)
        .await
}

/// Why the `org_id` column is missing or wrong, if it is.
pub fn org_id_problem(columns: &[ColumnRow]) -> Option<&'static str> {
    let Some((_, _, ty, not_null, default, _)) = columns.iter().find(|c| c.1 == "org_id") else {
        return Some("has no `org_id` column");
    };
    if !ty.eq_ignore_ascii_case("TEXT") {
        Some("has `org_id` that is not TEXT")
    } else if *not_null != 1 {
        Some("has a nullable `org_id`")
    } else if default.as_deref() != Some("'default'") {
        Some("has `org_id` without DEFAULT 'default'")
    } else {
        None
    }
}
