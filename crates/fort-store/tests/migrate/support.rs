//! Shared by the M08i1 migration tests (`migrate.rs`, `migrate_backups.rs`).
#![allow(dead_code, unused_imports, reason = "each test binary uses part of it")]

pub use std::path::{Path, PathBuf};
pub use std::sync::Mutex;
pub use std::sync::atomic::{AtomicU32, Ordering};
pub use std::time::{Duration, Instant};

pub use async_trait::async_trait;
pub use fort_store::sqlite::{
    BackupPolicy, Db, MigrateHooks, MigrationOutcome, NoHooks, Progress, SqliteDb, SqliteOptions,
    migrate, record_migrated, shipped_version,
};
pub use fort_store::types::TimestampMs;
pub use fort_store::{Maintenance, StoreError};
pub use sqlx::SqlitePool;
pub use sqlx::migrate::Migrator;
pub use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};

pub static STATE: Migrator = sqlx::migrate!("migrations/state");

/// 2026-11-07T12:00:00Z.
pub const NOW: TimestampMs = TimestampMs::from_millis(1_794_052_800_000);
pub const NEW_NAME: &str = "state-4-20261107T120000Z.db";

pub fn shipped() -> i64 {
    shipped_version(Db::State)
}

pub fn scratch(name: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fort-m08i1-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub async fn raw(path: &Path) -> SqlitePool {
    let connect = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true);
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(connect)
        .await
        .unwrap()
}

pub async fn open(path: &Path) -> SqliteDb {
    SqliteDb::open(Db::State, path, &SqliteOptions::default())
        .await
        .unwrap()
}

/// `dir/state.db` at schema `version`, opened as fortd opens it.
pub async fn state_at(dir: &Path, version: i64) -> SqliteDb {
    let path = dir.join("state.db");
    let db = open(&path).await;
    let pool = raw(&path).await;
    STATE.run_to(version, &pool).await.unwrap();
    pool.close().await;
    db
}

pub async fn version(path: &Path) -> i64 {
    let pool = raw(path).await;
    let v = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
        .fetch_one(&pool)
        .await
        .unwrap();
    pool.close().await;
    v
}

/// The schema and the migration history, to show a refused file was not written.
pub async fn shape(path: &Path) -> (Vec<String>, Vec<i64>) {
    let pool = raw(path).await;
    let schema =
        sqlx::query_scalar("SELECT sql FROM sqlite_master WHERE sql IS NOT NULL ORDER BY name")
            .fetch_all(&pool)
            .await
            .unwrap();
    let history = sqlx::query_scalar("SELECT version FROM _sqlx_migrations ORDER BY version")
        .fetch_all(&pool)
        .await
        .unwrap();
    pool.close().await;
    (schema, history)
}

pub async fn exec(path: &Path, sql: &'static str) {
    let pool = raw(path).await;
    sqlx::query(sql).execute(&pool).await.unwrap();
    pool.close().await;
}

pub fn policy(dir: &Path, keep: u32) -> BackupPolicy {
    BackupPolicy {
        dir: dir.join("backups"),
        keep,
    }
}

/// The names in `dir` starting with `prefix`, sorted.
pub fn names(dir: &Path, prefix: &str) -> Vec<String> {
    let Ok(read) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut v: Vec<String> = read
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with(prefix))
        .collect();
    v.sort();
    v
}

/// Records every progress event with its time, and checks the backup as told.
#[derive(Default)]
pub struct Recorder {
    pub events: Mutex<Vec<(Instant, Progress)>>,
    pub fail: bool,
    pub pause: Option<Duration>,
    pub checked: Mutex<Option<(PathBuf, Instant, Instant)>>,
    pub backup_at_first_migration: Mutex<Option<bool>>,
}

impl Recorder {
    pub fn failing() -> Self {
        Self {
            fail: true,
            ..Self::default()
        }
    }
    pub fn kinds(&self) -> Vec<Progress> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .map(|(_, p)| *p)
            .collect()
    }
}

#[async_trait]
impl MigrateHooks for Recorder {
    async fn check_backup(&self, _db: Db, path: &Path) -> Result<(), StoreError> {
        let start = Instant::now();
        self.progress(Progress::Check { entries: 1 });
        if let Some(d) = self.pause {
            tokio::time::sleep(d).await;
        }
        *self.checked.lock().unwrap() = Some((path.to_path_buf(), start, Instant::now()));
        if self.fail {
            Err(StoreError::Corrupt)
        } else {
            Ok(())
        }
    }
    fn progress(&self, p: Progress) {
        if matches!(p, Progress::Migration { .. }) {
            let mut first = self.backup_at_first_migration.lock().unwrap();
            if first.is_none() {
                let checked = self.checked.lock().unwrap();
                *first = Some(checked.as_ref().is_some_and(|(p, _, _)| p.exists()));
            }
        }
        self.events.lock().unwrap().push((Instant::now(), p));
    }
}
