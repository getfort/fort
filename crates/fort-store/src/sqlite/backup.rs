//! The pre-migration backup (OPS-004, OPS-009, R26, design/11 §3.10): a `VACUUM INTO` copy,
//! fsynced and checked, then pruning to the newest `keep`, which runs only once every check of
//! the new copy has passed.

use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::time::MissedTickBehavior;

use super::disk;
use super::maintenance;
use super::migrate::Progress;
use super::pool::{Db, SqliteDb, SqliteOptions};
use crate::error::StoreError;
use crate::maintenance::Maintenance;

/// Where pre-migration backups are written and how many are kept per database (OPS-009).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupPolicy {
    /// Directory for backups; `/var/lib/fort/backups` on an install.
    pub dir: PathBuf,
    /// Newest backups kept per database (`store.backups_keep`, default 5).
    pub keep: u32,
}

/// Writes a consistent snapshot of `db` to
/// `<dir>/<db>-<schema_version>-<UTC yyyymmddThhmmssZ>.db` with `VACUUM INTO` (a plain copy
/// of a WAL database is not consistent), fsyncs it, checks the copy (state.db:
/// `integrity_check`; ledger.db: `quick_check`), deletes all but the newest `policy.keep`
/// backups of this database, never the new one, and returns the new path.
///
/// `now_ms` is Unix milliseconds UTC from the injected clock. Any failure is an error: the
/// caller refuses to migrate without a verified backup (OPS-009, exit 78).
pub async fn backup(
    db: &SqliteDb,
    policy: &BackupPolicy,
    schema_version: i64,
    now_ms: i64,
) -> Result<PathBuf, StoreError> {
    let path = backup_with(db, policy, schema_version, now_ms, &|_| {}).await?;
    prune(policy, db.db(), &path).await?;
    Ok(path)
}

/// [`backup`] without the pruning, reporting `Progress::Copy` while the copy grows. The copy is
/// written and checked under a name only this process uses, then published with a hard link,
/// which never replaces a file: a backup that already has the name is `Conflict` and is left
/// alone, and a failure removes only what this call created. So two starts at once (fortd's
/// instance lock is M08i2's) can never delete each other's backup.
pub(crate) async fn backup_with(
    db: &SqliteDb,
    policy: &BackupPolicy,
    schema_version: i64,
    now_ms: i64,
    progress: &(dyn Fn(Progress) + Send + Sync),
) -> Result<PathBuf, StoreError> {
    create_dir(&policy.dir)?;
    let file =
        name(db.db(), schema_version, now_ms).ok_or(StoreError::Constraint("backup_name"))?;
    let path = policy.dir.join(&file);
    if path.try_exists().map_err(io(&path))? {
        return Err(taken(&path));
    }
    let partial = policy
        .dir
        .join(format!(".{file}.partial-{}", std::process::id()));
    match copy(db, &partial, progress).await {
        // Only a leftover of this pid has that name: not ours to remove.
        Err(StoreError::Conflict) => return Err(StoreError::Conflict),
        Err(e) => return Err(discard(&partial, e)),
        Ok(()) => {}
    }
    if let Err(e) = seal_and_check(db.db(), &partial, &policy.dir).await {
        return Err(discard(&partial, e));
    }
    publish(&partial, &path, &policy.dir).await?;
    Ok(path)
}

/// Gives the checked copy its name without replacing anything, then drops the private name.
async fn publish(partial: &Path, path: &Path, dir: &Path) -> Result<(), StoreError> {
    match std::fs::hard_link(partial, path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(discard(partial, taken(path)));
        }
        Err(e) => return Err(discard(partial, io(path)(e))),
    }
    if let Err(e) = std::fs::remove_file(partial) {
        return Err(discard(path, io(partial)(e)));
    }
    match sync(dir).await {
        Ok(()) => Ok(()),
        Err(e) => Err(discard(path, e)),
    }
}

fn taken(path: &Path) -> StoreError {
    tracing::error!(path = %path.display(), "a backup with this name already exists");
    StoreError::Conflict
}

/// Deletes all but the newest `policy.keep` backups of `db`, keeping `current` (the copy just
/// made and checked) whatever its name sorts as: a clock that went backwards leaves older
/// copies with later names. Files that are not this database's backups are never touched.
pub(crate) async fn prune(policy: &BackupPolicy, db: Db, current: &Path) -> Result<(), StoreError> {
    let current = current.file_name().and_then(|n| n.to_str());
    let mut found: Vec<(String, String)> = Vec::new();
    let dir = std::fs::read_dir(&policy.dir).map_err(io(&policy.dir))?;
    for entry in dir {
        let entry = entry.map_err(io(&policy.dir))?;
        let file = entry.file_name();
        let Some(file) = file.to_str() else { continue };
        if Some(file) == current {
            continue;
        }
        if let Some(stamp) = parse_name(file, db) {
            found.push((stamp.to_owned(), file.to_owned()));
        }
    }
    found.sort();
    let others = usize::try_from(policy.keep.saturating_sub(1)).unwrap_or(usize::MAX);
    let excess = found.len().saturating_sub(others);
    for (_, file) in found.iter().take(excess) {
        let path = policy.dir.join(file);
        std::fs::remove_file(&path).map_err(io(&path))?;
        remove_side_files(&path);
        tracing::info!(path = %path.display(), "old backup removed");
    }
    if excess > 0 {
        sync(&policy.dir).await?;
    }
    Ok(())
}

/// `VACUUM INTO path`, sampling the file's length every second and reporting it only when it
/// grew, so a stalled copy reports nothing.
async fn copy(
    db: &SqliteDb,
    path: &Path,
    progress: &(dyn Fn(Progress) + Send + Sync),
) -> Result<(), StoreError> {
    let job = db.backup_into(path);
    tokio::pin!(job);
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut last = 0;
    let grew = |last: &mut u64| {
        let bytes = disk::file_len(path).unwrap_or(*last);
        if bytes > *last {
            *last = bytes;
            progress(Progress::Copy { bytes });
        }
    };
    loop {
        tokio::select! {
            done = &mut job => {
                // A copy faster than one tick still reports what it wrote.
                if done.is_ok() {
                    grew(&mut last);
                }
                return done;
            }
            _ = tick.tick() => grew(&mut last),
        }
    }
}

/// fsyncs the copy and its directory, then checks the copy opened read-only: state.db gets
/// `integrity_check`; ledger.db gets `quick_check`, and fortd's full chain check follows
/// (a 30 GB `integrity_check` takes about an hour, M0 L-L8).
async fn seal_and_check(db: Db, path: &Path, dir: &Path) -> Result<(), StoreError> {
    sync(path).await?;
    sync(dir).await?;
    let copy = SqliteDb::open_read_only(db, path, &SqliteOptions::default()).await?;
    let checked = match db {
        Db::State => copy.integrity_check().await,
        Db::Ledger => maintenance::quick_check(&copy).await,
    };
    copy.close().await;
    remove_side_files(path);
    checked
}

/// Removes a copy this call created, after `err`, and returns `err`.
pub(crate) fn discard(path: &Path, err: StoreError) -> StoreError {
    if let Err(e) = std::fs::remove_file(path) {
        tracing::warn!(path = %path.display(), error = %e.kind(), "cannot remove failed backup");
    }
    remove_side_files(path);
    err
}

/// The `-wal` and `-shm` files a read-only open may leave beside a copy.
fn remove_side_files(path: &Path) {
    for suffix in ["-wal", "-shm"] {
        let mut side = path.as_os_str().to_owned();
        side.push(suffix);
        let _ = std::fs::remove_file(PathBuf::from(side));
    }
}

fn create_dir(dir: &Path) -> Result<(), StoreError> {
    std::fs::create_dir_all(dir).map_err(io(dir))
}

async fn sync(path: &Path) -> Result<(), StoreError> {
    let file = tokio::fs::File::open(path).await.map_err(io(path))?;
    file.sync_all().await.map_err(io(path))
}

fn io(path: &Path) -> impl Fn(std::io::Error) -> StoreError + '_ {
    move |e| {
        tracing::error!(path = %path.display(), error = %e.kind(), "backup file operation failed");
        StoreError::Io
    }
}

/// `<db>-<schema_version>-<yyyymmddThhmmssZ>.db` (design/06 §3.2 step 5c).
fn name(db: Db, schema_version: i64, now_ms: i64) -> Option<String> {
    Some(format!(
        "{}-{schema_version}-{}.db",
        db.name(),
        utc(now_ms)?
    ))
}

/// `now_ms` as `yyyymmddThhmmssZ`, for a year 0–9999.
fn utc(now_ms: i64) -> Option<String> {
    let t = time::OffsetDateTime::from_unix_timestamp(now_ms.div_euclid(1000)).ok()?;
    if !(0..=9999).contains(&t.year()) {
        return None;
    }
    Some(format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    ))
}

/// The timestamp of a file named exactly as [`name`] names `db`'s backups, which sorts in time
/// order; anything else is `None`.
fn parse_name(file: &str, db: Db) -> Option<&str> {
    let rest = file.strip_prefix(db.name())?.strip_prefix('-')?;
    let (version, stamp) = rest.strip_suffix(".db")?.split_once('-')?;
    let version_ok = !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit());
    let stamp_ok = stamp.len() == 16
        && stamp.bytes().enumerate().all(|(i, b)| match i {
            8 => b == b'T',
            15 => b == b'Z',
            _ => b.is_ascii_digit(),
        });
    (version_ok && stamp_ok).then_some(stamp)
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod tests;
