//! The embedded migrations and the start-up migration step (OPS-004, design/15 §3.1,
//! design/11 §3.10): a verified backup before any pending migration, then each migration in its
//! own transaction, reporting progress so fortd can extend its start-up timeout.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use fort_core::ledger::payload::{Database, EntryBody, SchemaMigrated};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
use sqlx::migrate::Migrator;

use super::approvals::rows::{begin, commit, db_error};
use super::backup::{BackupPolicy, backup_with, discard, prune};
use super::disk;
use super::outbox;
use super::pool::{Db, SqliteDb};
use crate::error::StoreError;
use crate::types::TimestampMs;

static STATE: Migrator = sqlx::migrate!("migrations/state");
static LEDGER: Migrator = sqlx::migrate!("migrations/ledger");

/// The free space a backup needs beyond the database's own size × 1.1 (design/11 §3.10).
const SPACE_MARGIN: u64 = 64 * 1024 * 1024;

fn migrator(db: Db) -> &'static Migrator {
    match db {
        Db::State => &STATE,
        Db::Ledger => &LEDGER,
    }
}

/// The schema version this binary ships for `db`: the highest embedded migration.
pub fn shipped_version(db: Db) -> i64 {
    migrator(db).iter().map(|m| m.version).max().unwrap_or(0)
}

/// What one start-up migration did, for `system: schema_migrated` and `doctor` (design/11 §3.10).
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub struct MigrationOutcome {
    /// The database that was checked.
    pub db: Db,
    /// Schema version before (0 for a new file).
    pub from: i64,
    /// Schema version after; equals `shipped_version(db)`.
    pub to: i64,
    /// The verified pre-migration backup, if migrations were pending on an existing schema.
    pub backup: Option<PathBuf>,
}

/// Work `migrate` has made progress on. Each is reported only when it happened, so a stalled
/// step reports nothing (design/11 §3.10: fortd extends its start-up timeout only on progress).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Progress {
    /// The free-space check is about to run.
    Space,
    /// The backup file has grown to `bytes`.
    Copy {
        /// The copy's size so far.
        bytes: u64,
    },
    /// The backup check has read `entries` rows so far (reported by the caller's hook).
    Check {
        /// Rows read so far: entries and checkpoints.
        entries: u64,
    },
    /// Migration `version` was applied.
    Migration {
        /// The version just applied.
        version: i64,
    },
    /// `ANALYZE` finished.
    Analyze,
}

/// What `migrate` asks of its caller: a further check of the backup, which fort-store cannot do
/// itself (the ledger's chain check is in fort-ledger, which depends on fort-store), and a sink
/// for progress.
#[async_trait]
pub trait MigrateHooks: Send + Sync {
    /// Checks the backup at `path` further; an error stops the migration and removes the copy.
    async fn check_backup(&self, db: Db, path: &Path) -> Result<(), StoreError>;
    /// Called on each piece of progress.
    fn progress(&self, p: Progress);
}

/// No further check and no progress sink.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoHooks;

#[async_trait]
impl MigrateHooks for NoHooks {
    async fn check_backup(&self, _db: Db, _path: &Path) -> Result<(), StoreError> {
        Ok(())
    }
    fn progress(&self, _p: Progress) {}
}

/// Brings `db` to the shipped schema before any listener is bound (OPS-004):
///
/// 1. A database newer than the binary returns `StoreError::SchemaTooNew` (exit 78), and a file
///    with tables but no migration history is `Corrupt`; neither is written.
/// 2. If migrations are pending on an existing schema: check free space (size × 1.1 + 64 MiB),
///    take a [`backup`], let `hooks` check it further, and only then prune old backups. A
///    failed or unverified backup stops here (OPS-009).
/// 3. Apply each pending migration in its own transaction; sqlx checksums reject an applied
///    migration whose file changed (ARC-011). A failed migration rolls back, and its backup
///    stays (design/15 §4).
/// 4. Run `ANALYZE` on the migrated database.
/// 5. On `state.db`, on every start, once its schema is current: the one-time backfill of
///    `applies.authorised_by` from each committed apply's envelope (SPA-626), then of
///    `agents.widening_apply_id` from the widening applies' diffs (SPA-636), each a no-op once it
///    has run.
///
/// [`backup`]: crate::sqlite::backup::backup
pub async fn migrate(
    db: &SqliteDb,
    policy: &BackupPolicy,
    now: TimestampMs,
    hooks: &dyn MigrateHooks,
) -> Result<MigrationOutcome, StoreError> {
    let outcome = migrate_schema(db, policy, now, hooks).await?;
    // Before anything is served: a failure stops start-up, as a failed migration does, so no
    // decision is ever taken with a pre-approver the database already names left unbarred.
    if db.db() == Db::State {
        let filled = crate::sqlite::applies::backfill::authorised_by(db, now).await;
        filled.inspect_err(|e| {
            tracing::error!(
                db = Db::State.name(),
                error = %e,
                "the applies.authorised_by backfill failed and was rolled back; start-up stops"
            );
        })?;
        // After `authorised_by`, which it reads: each agent's last widening (SPA-636).
        let named = crate::sqlite::applies::backfill_widening::widening_apply(db, now).await;
        named.inspect_err(|e| {
            tracing::error!(
                db = Db::State.name(),
                error = %e,
                "the agents.widening_apply_id backfill failed and was rolled back; start-up stops"
            );
        })?;
    }
    Ok(outcome)
}

/// Steps 1 to 4 of [`migrate`].
async fn migrate_schema(
    db: &SqliteDb,
    policy: &BackupPolicy,
    now: TimestampMs,
    hooks: &dyn MigrateHooks,
) -> Result<MigrationOutcome, StoreError> {
    let which = db.db();
    let applied = applied_or_new(db).await?;
    let shipped = shipped_version(which);
    if applied > shipped {
        return Err(too_new(which, applied, shipped));
    }
    let mut outcome = MigrationOutcome {
        db: which,
        from: applied,
        to: shipped,
        backup: None,
    };
    if applied > 0 {
        warn_auto_vacuum_none(db).await?;
    }
    if applied == shipped {
        return Ok(outcome);
    }
    // An existing schema: one migration of it at a time, from the backup to the last
    // migration, so two starts at once never prune each other's backup. The version is read
    // and judged again under the lock: the other start, perhaps a newer binary, may have
    // migrated it already.
    let mut _lock = None;
    if applied > 0 {
        backups_dir(&policy.dir)?;
        _lock = Some(MigrationLock::acquire(&policy.dir).await?);
        outcome.from = applied_or_new(db).await?;
        if outcome.from > shipped {
            return Err(too_new(which, outcome.from, shipped));
        }
        if outcome.from == shipped {
            return Ok(outcome);
        }
        let from = outcome.from;
        outcome.backup = Some(backed_up(db, policy, from, now, hooks).await?);
    }
    apply_pending(db, outcome.from, hooks).await?;
    analyze(db).await?;
    hooks.progress(Progress::Analyze);
    Ok(outcome)
}

fn too_new(db: Db, applied: i64, shipped: i64) -> StoreError {
    tracing::error!(
        db = db.name(),
        applied,
        shipped,
        "database schema is newer than this binary"
    );
    StoreError::SchemaTooNew {
        found: applied,
        supported: shipped,
    }
}

/// Each migration above `applied`, one `run_to` per version so each runs in its own
/// transaction; a failure has rolled that one back.
async fn apply_pending(
    db: &SqliteDb,
    applied: i64,
    hooks: &dyn MigrateHooks,
) -> Result<(), StoreError> {
    let which = db.db();
    let mut pending: Vec<i64> = migrator(which).iter().map(|m| m.version).collect();
    pending.retain(|v| *v > applied);
    pending.sort_unstable();
    pending.dedup();
    for version in pending {
        let done = migrator(which).run_to(version, db.writer()).await;
        done.map_err(|e| {
            tracing::error!(db = which.name(), version, error = %e, "migration failed and was rolled back");
            StoreError::Io
        })?;
        hooks.progress(Progress::Migration { version });
    }
    Ok(())
}

/// The space check, the copy and both checks, then pruning; returns the verified backup.
async fn backed_up(
    db: &SqliteDb,
    policy: &BackupPolicy,
    applied: i64,
    now: TimestampMs,
    hooks: &dyn MigrateHooks,
) -> Result<PathBuf, StoreError> {
    hooks.progress(Progress::Space);
    enough_space(db, &policy.dir)?;
    let progress = |p| hooks.progress(p);
    let path = backup_with(db, policy, applied, now.as_millis(), &progress).await?;
    if let Err(e) = hooks.check_backup(db.db(), &path).await {
        return Err(discard(&path, check_failed(db, &path, e)));
    }
    prune(policy, db.db(), &path).await?;
    tracing::info!(db = db.db().name(), path = %path.display(), "pre-migration backup verified");
    Ok(path)
}

/// An exclusive advisory lock on `<backups>/.migrate.lock`, released when dropped (the file is
/// closed). It serialises migrations of an existing schema, whatever the instance lock does.
struct MigrationLock {
    _file: std::fs::File,
}

impl MigrationLock {
    async fn acquire(dir: &Path) -> Result<Self, StoreError> {
        let path = dir.join(".migrate.lock");
        let opened = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&path);
        let file = opened.map_err(|e| lock_failed(&path, &e))?;
        let mut waited = false;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self { _file: file }),
                Err(std::fs::TryLockError::WouldBlock) => {
                    if !waited {
                        tracing::warn!(path = %path.display(), "another start is migrating; waiting");
                        waited = true;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
                Err(std::fs::TryLockError::Error(e)) => return Err(lock_failed(&path, &e)),
            }
        }
    }
}

fn lock_failed(path: &Path, e: &std::io::Error) -> StoreError {
    tracing::error!(path = %path.display(), error = %e.kind(), "cannot take the migration lock");
    StoreError::Io
}

/// Creates the backups directory, so `statvfs` sees its own volume even on the first upgrade.
fn backups_dir(dir: &Path) -> Result<(), StoreError> {
    std::fs::create_dir_all(dir).map_err(|e| {
        tracing::error!(path = %dir.display(), error = %e.kind(), "cannot create the backups directory");
        StoreError::Io
    })
}

fn check_failed(db: &SqliteDb, path: &Path, e: StoreError) -> StoreError {
    tracing::error!(db = db.db().name(), path = %path.display(), "backup check failed");
    e
}

/// The volume holding `dir` has room for a copy of `db`: its size with the WAL × 1.1 + 64 MiB.
fn enough_space(db: &SqliteDb, dir: &Path) -> Result<(), StoreError> {
    let size = disk::file_len(db.path())?.saturating_add(disk::file_len(&wal(db.path()))?);
    let need = (size.saturating_mul(11) / 10).saturating_add(SPACE_MARGIN);
    let free = disk::free_bytes(dir)?;
    if free < need {
        tracing::error!(
            db = db.db().name(),
            need,
            free,
            "no space for the pre-migration backup"
        );
        return Err(StoreError::Full);
    }
    Ok(())
}

fn wal(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push("-wal");
    PathBuf::from(p)
}

/// The applied version; 0 for a new, empty file. A file with tables but no `_sqlx_migrations`
/// is not a Fort database: `Corrupt`.
async fn applied_or_new(db: &SqliteDb) -> Result<i64, StoreError> {
    let history = sqlx::query_scalar!(
        "SELECT count(*) AS \"n!: i64\" FROM sqlite_master
         WHERE type = 'table' AND name = '_sqlx_migrations'"
    )
    .fetch_one(db.reader())
    .await
    .map_err(db_error)?;
    if history > 0 {
        return db.applied_version().await;
    }
    let tables = sqlx::query_scalar!(
        "SELECT count(*) AS \"n!: i64\" FROM sqlite_master WHERE type = 'table'"
    )
    .fetch_one(db.reader())
    .await
    .map_err(db_error)?;
    if tables > 0 {
        tracing::error!(
            db = db.db().name(),
            tables,
            "database has tables but no migration history"
        );
        return Err(StoreError::Corrupt);
    }
    Ok(0)
}

/// Warns when an existing file was created without `auto_vacuum` (the #3 note): retention
/// then never returns space to the volume.
#[allow(
    clippy::disallowed_methods,
    reason = "`query!` cannot describe a `PRAGMA`"
)]
async fn warn_auto_vacuum_none(db: &SqliteDb) -> Result<(), StoreError> {
    let mode: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
        .fetch_one(db.reader())
        .await
        .map_err(db_error)?;
    if mode == 0 {
        tracing::warn!(
            db = db.db().name(),
            "database has auto_vacuum = NONE; freed pages are not returned to the volume"
        );
    }
    Ok(())
}

#[allow(
    clippy::disallowed_methods,
    reason = "`query!` cannot describe `ANALYZE`"
)]
async fn analyze(db: &SqliteDb) -> Result<(), StoreError> {
    let done = sqlx::query("ANALYZE").execute(db.writer()).await;
    done.map(|_| ()).map_err(db_error)
}

/// Writes `system: schema_migrated` for `o` to state.db's outbox, in one transaction, when `o`
/// took a backup (a new file or a current schema records nothing). fortd calls it right after
/// each database migrates, so a later failure and a retry, which finds that database current,
/// lose no record. The ledger writer drains the outbox once it runs.
pub async fn record_migrated(
    state: &SqliteDb,
    o: &MigrationOutcome,
    now: TimestampMs,
) -> Result<(), StoreError> {
    if state.db() != Db::State {
        return Err(StoreError::Constraint("record_migrated"));
    }
    let Some(backup) = &o.backup else {
        return Ok(());
    };
    let version = |v: i64| u32::try_from(v).map_err(|_| StoreError::Constraint("schema_version"));
    let body = EntryBody::SchemaMigrated(SchemaMigrated {
        db: match o.db {
            Db::State => Database::State,
            Db::Ledger => Database::Ledger,
        },
        from: version(o.from)?,
        to: version(o.to)?,
        backup: backup
            .to_str()
            .ok_or(StoreError::Constraint("backup_path"))?
            .to_owned(),
    });
    let draft = LedgerDraft::new(StreamRef::System.id(), now, Actor::System {}, None, body)
        .map_err(|_| StoreError::Constraint("ledger_outbox_record"))?;
    let mut tx = begin(state).await?;
    outbox::insert(&mut tx, &[draft]).await?;
    commit(tx).await
}
