//! M08i1: start-up migrations behind a verified backup (OPS-004, OPS-009, design/11 §3.10,
//! design/15 §3.1 and §4).
#![allow(
    clippy::disallowed_methods,
    reason = "tests build old schemas and inspect files with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

#[path = "migrate/support.rs"]
mod support;

use support::*;

#[tokio::test]
async fn ops_004_backup_then_migrate() {
    // contract: OPS-004
    let dir = scratch("migrate");
    let db = state_at(&dir, 4).await;
    let hooks = Recorder::default();
    let out = migrate(&db, &policy(&dir, 5), NOW, &hooks).await.unwrap();
    let backup = dir.join("backups").join(NEW_NAME);
    let expected = MigrationOutcome {
        db: Db::State,
        from: 4,
        to: shipped(),
        backup: Some(backup.clone()),
    };
    assert_eq!(out, expected);
    assert_eq!(*hooks.backup_at_first_migration.lock().unwrap(), Some(true));
    assert_eq!(version(&backup).await, 4);
    let copy = SqliteDb::open_read_only(Db::State, &backup, &SqliteOptions::default())
        .await
        .unwrap();
    assert_eq!(copy.integrity_check().await, Ok(()));
    copy.close().await;
    db.close().await;
    assert_eq!(version(&dir.join("state.db")).await, shipped());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_004_newer_schema_refuses() {
    // contract: OPS-004
    let dir = scratch("newer");
    let path = dir.join("state.db");
    state_at(&dir, shipped()).await.close().await;
    exec(
        &path,
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (999, 'from the future', 1, x'00', 0)",
    )
    .await;
    let before = shape(&path).await;
    let db = open(&path).await;
    let err = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await;
    let found = StoreError::SchemaTooNew {
        found: 999,
        supported: shipped(),
    };
    assert_eq!(err, Err(found));
    db.close().await;
    assert_eq!(shape(&path).await, before);
    assert!(!dir.join("backups").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_004_failed_check_stops_migration() {
    // contract: OPS-004
    let dir = scratch("failcheck");
    let db = state_at(&dir, 4).await;
    let err = migrate(&db, &policy(&dir, 5), NOW, &Recorder::failing()).await;
    assert_eq!(err, Err(StoreError::Corrupt));
    db.close().await;
    assert_eq!(version(&dir.join("state.db")).await, 4);
    assert_eq!(names(&dir.join("backups"), "state-"), Vec::<String>::new());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_004_progress_through_all_stages() {
    // contract: OPS-004
    let dir = scratch("progress");
    let db = state_at(&dir, 4).await;
    // A few MB, so the copy has something to report.
    exec(&dir.join("state.db"), "CREATE TABLE pad (b BLOB)").await;
    exec(
        &dir.join("state.db"),
        "INSERT INTO pad VALUES (randomblob(4000000))",
    )
    .await;
    let hooks = Recorder {
        pause: Some(Duration::from_secs(2)),
        ..Recorder::default()
    };
    let _ = migrate(&db, &policy(&dir, 5), NOW, &hooks).await.unwrap();
    db.close().await;
    let kinds = hooks.kinds();
    let mut stages: Vec<&str> = kinds
        .iter()
        .map(|p| match p {
            Progress::Space => "space",
            Progress::Copy { .. } => "copy",
            Progress::Check { .. } => "check",
            Progress::Migration { .. } => "migration",
            Progress::Analyze => "analyze",
            _ => "other",
        })
        .collect();
    stages.dedup();
    assert_eq!(stages, ["space", "copy", "check", "migration", "analyze"]);
    let migrations: Vec<i64> = kinds
        .iter()
        .filter_map(|p| match p {
            Progress::Migration { version } => Some(*version),
            _ => None,
        })
        .collect();
    assert_eq!(migrations, (5..=shipped()).collect::<Vec<_>>());
    let copied = kinds.iter().find_map(|p| match p {
        Progress::Copy { bytes } => Some(*bytes),
        _ => None,
    });
    assert!(copied.is_some_and(|b| b > 4_000_000), "{copied:?}");
    // Nothing is reported while the check makes no progress.
    let (_, start, end) = hooks.checked.lock().unwrap().clone().unwrap();
    let during = hooks
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|(t, p)| *t > start && *t < end && !matches!(p, Progress::Check { .. }))
        .count();
    assert_eq!(during, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_004_migration_failure_keeps_backup() {
    // contract: OPS-004
    let dir = scratch("migfail");
    let db = state_at(&dir, 4).await;
    // Migration 5 adds this column, so its `ALTER TABLE` fails.
    exec(
        &dir.join("state.db"),
        "ALTER TABLE approval_decisions ADD COLUMN policy_apply_id TEXT",
    )
    .await;
    assert!(migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await.is_err());
    db.close().await;
    assert_eq!(version(&dir.join("state.db")).await, 4);
    let backups = dir.join("backups");
    assert_eq!(names(&backups, "state-"), [NEW_NAME]);
    assert_eq!(version(&backups.join(NEW_NAME)).await, 4);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_004_upgrade_creates_backups_dir() {
    // contract: OPS-004
    let dir = scratch("mkdir");
    let db = state_at(&dir, 4).await;
    let deep = BackupPolicy {
        dir: dir.join("a").join("b").join("backups"),
        keep: 5,
    };
    let out = migrate(&db, &deep, NOW, &NoHooks).await.unwrap();
    db.close().await;
    assert_eq!(out.backup, Some(deep.dir.join(NEW_NAME)));
    assert_eq!(version(&dir.join("state.db")).await, shipped());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn migrate_new_file_takes_no_backup() {
    let dir = scratch("new");
    let db = open(&dir.join("state.db")).await;
    let out = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await.unwrap();
    db.close().await;
    assert_eq!((out.from, out.to, out.backup), (0, shipped(), None));
    assert!(!dir.join("backups").exists());
    assert_eq!(version(&dir.join("state.db")).await, shipped());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn migrate_foreign_file_refuses() {
    let dir = scratch("foreign");
    let path = dir.join("state.db");
    exec(&path, "CREATE TABLE someone_elses (x INTEGER)").await;
    let db = open(&path).await;
    let err = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await;
    assert_eq!(err, Err(StoreError::Corrupt));
    db.close().await;
    let pool = raw(&path).await;
    let tables: Vec<String> =
        sqlx::query_scalar("SELECT name FROM sqlite_master WHERE type = 'table'")
            .fetch_all(&pool)
            .await
            .unwrap();
    pool.close().await;
    assert_eq!(tables, ["someone_elses"]);
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn migrate_current_schema_is_noop() {
    let dir = scratch("current");
    let db = state_at(&dir, shipped()).await;
    let out = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await.unwrap();
    db.close().await;
    assert_eq!((out.from, out.to, out.backup), (shipped(), shipped(), None));
    assert!(!dir.join("backups").exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn record_migrated_writes_schema_migrated() {
    // contract: OPS-004
    let dir = scratch("record");
    let db = state_at(&dir, shipped()).await;
    let backup = PathBuf::from("/var/lib/fort/backups").join(NEW_NAME);
    let outcome = MigrationOutcome {
        db: Db::State,
        from: 4,
        to: shipped(),
        backup: Some(backup.clone()),
    };
    record_migrated(&db, &outcome, NOW).await.unwrap();
    let none = MigrationOutcome {
        backup: None,
        ..outcome.clone()
    };
    record_migrated(&db, &none, NOW).await.unwrap();
    db.close().await;
    let pool = raw(&dir.join("state.db")).await;
    let rows: Vec<(String, String, String)> =
        sqlx::query_as("SELECT stream_id, kind, record_json FROM ledger_outbox")
            .fetch_all(&pool)
            .await
            .unwrap();
    pool.close().await;
    assert_eq!(rows.len(), 1);
    let (stream, kind, json) = &rows[0];
    assert_eq!(
        (stream.as_str(), kind.as_str()),
        ("system", "schema_migrated")
    );
    let record: serde_json::Value = serde_json::from_str(json).unwrap();
    let payload = &record["payload"];
    assert_eq!(payload["db"], "state");
    assert_eq!(payload["from"], 4);
    assert_eq!(payload["to"], shipped());
    assert_eq!(payload["backup"], backup.to_str().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn record_migrated_refuses_the_ledger() {
    let dir = scratch("recordledger");
    let path = dir.join("ledger.db");
    let db = SqliteDb::open(Db::Ledger, &path, &SqliteOptions::default())
        .await
        .unwrap();
    let outcome = MigrationOutcome {
        db: Db::Ledger,
        from: 1,
        to: 1,
        backup: Some(PathBuf::from("x")),
    };
    let err = record_migrated(&db, &outcome, NOW).await;
    assert_eq!(err, Err(StoreError::Constraint("record_migrated")));
    db.close().await;
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ops_004_newer_schema_while_waiting_refuses() {
    // contract: OPS-004
    let dir = scratch("newerwait");
    let path = dir.join("state.db");
    let db = state_at(&dir, 4).await;
    // Another start holds the migration lock...
    std::fs::create_dir_all(dir.join("backups")).unwrap();
    let held = std::fs::File::create(dir.join("backups/.migrate.lock")).unwrap();
    held.lock().unwrap();
    let waiting = tokio::spawn({
        let dir = dir.clone();
        async move {
            let r = migrate(&db, &policy(&dir, 5), NOW, &NoHooks).await;
            db.close().await;
            r
        }
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    // ...and, being a newer binary, takes the schema past this one's before letting go.
    exec(
        &path,
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time)
         VALUES (999, 'from the future', 1, x'00', 0)",
    )
    .await;
    let before = shape(&path).await;
    drop(held);
    let found = StoreError::SchemaTooNew {
        found: 999,
        supported: shipped(),
    };
    assert_eq!(waiting.await.unwrap(), Err(found));
    assert_eq!(shape(&path).await, before);
    assert_eq!(names(&dir.join("backups"), "state-"), Vec::<String>::new());
    let _ = std::fs::remove_dir_all(&dir);
}
