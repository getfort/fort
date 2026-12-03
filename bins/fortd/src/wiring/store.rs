//! Store start-up (M08i1; design/15 §3.1 steps 1–6, design/06 §3.2 step 5): state.db then
//! ledger.db, each opened with the runtime pragmas, migrated behind a verified backup and its
//! migration recorded at once; then the install's meta facts. Every `migrate` error exits 78
//! (a newer schema, no space, a failed backup or check, a failed migration that rolled back and
//! kept its backup, design/15 §4), so systemd does not restart into a loop; a failed open or
//! meta step exits 1.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use fort_config::DaemonConfig;
use fort_config::daemon::Synchronous;
use fort_core::Clock;
use fort_ledger::verify::{Severity, VerifyReport, verify_db};
use fort_store::StoreError;
use fort_store::repos::{LedgerRepo, MetaRepo};
use fort_store::sqlite::{
    BackupPolicy, Db, MigrateHooks, MigrationOutcome, Progress, SqliteDb, SqliteLedger,
    SqliteOptions, SqliteStore, StreamInventory, migrate, record_migrated,
};
use fort_store::types::{InstallId, MetaKey, StreamSummary, TimestampMs};

use crate::notify::Notifier;
use crate::watchdog::extend::{self, Tracker};

/// The open, migrated stores.
pub(crate) struct Stores {
    /// `state.db`.
    #[allow(dead_code)] // the repositories are composed in M08i2
    pub(crate) state: Arc<SqliteDb>,
    /// `ledger.db`.
    #[allow(dead_code)] // the ledger writer is composed in M08i2
    pub(crate) ledger: Arc<SqliteDb>,
    /// The `state.db` repositories.
    #[allow(dead_code)] // the services are composed in M08i2
    pub(crate) store: SqliteStore,
    /// What each database's migration did, state.db first.
    pub(crate) migrated: Vec<MigrationOutcome>,
    /// `state.db` was created by this start (its install id written now).
    pub(crate) new_install: bool,
}

/// The step that stopped start-up, and the exit status it maps to.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StoreFailure {
    /// The step, for the one error line `main` logs.
    pub(crate) step: &'static str,
    /// 78 for any `migrate` error, 1 otherwise.
    pub(crate) exit: u8,
}

const EX_CONFIG: u8 = 78;
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Opens and migrates both databases, then records the install's meta facts.
///
/// While backups, checks and migrations run, systemd's start timeout is extended for as long as
/// they make progress (OPS-004, `watchdog::extend`); the extender stops with this call.
pub(crate) async fn open(
    cfg: &DaemonConfig,
    now: TimestampMs,
    start: Start,
) -> Result<Stores, StoreFailure> {
    let tracker = Arc::new(Tracker::new(start.clock));
    let hooks = Hooks {
        tracker: Arc::clone(&tracker),
    };
    let _extender = extend::spawn(tracker, start.notify, extend::EVERY, extend::EXTEND_BY);
    let s = &cfg.store;
    let (options, policy) = settings(cfg);
    let state = open_db(Db::State, &s.state_db, &options).await?;
    let state_out = migrated(&state, &policy, now, &hooks).await?;
    record(&state, &state_out, now).await?;
    let ledger = open_db(Db::Ledger, &s.ledger_db, &options).await?;
    let ledger_out = migrated(&ledger, &policy, now, &hooks).await?;
    record(&state, &ledger_out, now).await?;
    let store = SqliteStore::new(Arc::clone(&state), Arc::clone(&ledger))
        .map_err(failed("open the repositories", 1))?;
    let new_install = meta(&store, now).await?;
    Ok(Stores {
        new_install,
        state,
        ledger,
        store,
        migrated: vec![state_out, ledger_out],
    })
}

/// The runtime pragmas and the backup policy from `[store]`.
fn settings(cfg: &DaemonConfig) -> (SqliteOptions, BackupPolicy) {
    let s = &cfg.store;
    if s.synchronous == Synchronous::Normal {
        tracing::warn!("store.synchronous = normal is not applied yet; using FULL");
    }
    let options = SqliteOptions {
        busy_timeout_ms: u32::try_from(s.busy_timeout.get().as_millis()).unwrap_or(u32::MAX),
        read_pool_size: s.read_pool_size,
    };
    let policy = BackupPolicy {
        dir: s.backups_dir.clone(),
        keep: s.backups_keep,
    };
    (options, policy)
}

async fn open_db(
    db: Db,
    path: &Path,
    options: &SqliteOptions,
) -> Result<Arc<SqliteDb>, StoreFailure> {
    let opened = SqliteDb::open(db, path, options).await;
    opened.map(Arc::new).map_err(failed(step(db, true), 1))
}

async fn migrated(
    db: &SqliteDb,
    policy: &BackupPolicy,
    now: TimestampMs,
    hooks: &Hooks,
) -> Result<MigrationOutcome, StoreFailure> {
    let step = step(db.db(), false);
    migrate(db, policy, now, hooks)
        .await
        .map_err(failed(step, EX_CONFIG))
}

/// `schema_migrated` for `o`, in state.db's outbox before the next database is touched.
async fn record(
    state: &SqliteDb,
    o: &MigrationOutcome,
    now: TimestampMs,
) -> Result<(), StoreFailure> {
    record_migrated(state, o, now).await.map_err(|e| {
        let backup = o.backup.as_deref().map(Path::display);
        tracing::error!(db = o.db.name(), from = o.from, to = o.to, backup = ?backup.map(|b| b.to_string()), error = ?e, "migrated, but schema_migrated was not recorded");
        StoreFailure {
            step: "record schema_migrated",
            exit: 1,
        }
    })
}

/// `MetaRepo::init` on first start, then `record_opened` (design/15 §3.1 step 6); whether
/// this start created the install.
async fn meta(store: &SqliteStore, now: TimestampMs) -> Result<bool, StoreFailure> {
    let id = store.get(MetaKey::InstallId).await;
    let new = id.map_err(failed("read install_id", 1))?.is_none();
    if new {
        let fresh = InstallId::from_ulid(ulid::Ulid::generate());
        match store.init(fresh, VERSION, now).await {
            // A racing start initialised it first: still one install id.
            Ok(()) | Err(StoreError::Conflict) => {}
            Err(e) => return Err(failed("initialise schema_meta", 1)(e)),
        }
    }
    store
        .record_opened(VERSION)
        .await
        .map_err(failed("record last_opened_by_version", 1))?;
    Ok(new)
}

fn step(db: Db, open: bool) -> &'static str {
    match (db, open) {
        (Db::State, true) => "open state.db",
        (Db::Ledger, true) => "open ledger.db",
        (Db::State, false) => "migrate state.db",
        (Db::Ledger, false) => "migrate ledger.db",
    }
}

fn failed(step: &'static str, exit: u8) -> impl Fn(StoreError) -> StoreFailure {
    move |e| {
        tracing::error!(step, error = ?e, "store start-up failed");
        StoreFailure { step, exit }
    }
}

/// What start-up needs to extend systemd's start timeout while it migrates.
pub(crate) struct Start {
    /// systemd's notify socket.
    pub(crate) notify: Notifier,
    /// The clock the progress windows are measured on.
    pub(crate) clock: Arc<dyn Clock>,
}

#[cfg(test)]
impl Start {
    /// No systemd and the real clock: for tests that open the stores and need nothing else.
    pub(crate) fn silent() -> Self {
        Self {
            notify: Notifier::default(),
            clock: Arc::new(fort_core::clock::SystemClock),
        }
    }
}

/// fortd's side of `migrate`: the ledger backup's full check, and progress, which becomes
/// `EXTEND_TIMEOUT_USEC` (OPS-004).
struct Hooks {
    tracker: Arc<Tracker>,
}

#[async_trait]
impl MigrateHooks for Hooks {
    async fn check_backup(&self, db: Db, path: &Path) -> Result<(), StoreError> {
        let checked = match db {
            // `backup` already ran `integrity_check` on the copy.
            Db::State => Ok(()),
            Db::Ledger => check_ledger_copy(path, &|p| self.progress(p)).await,
        };
        // The first migration after the check is silent until it is done: its budget starts
        // here for either database, however long `integrity_check` (state.db) or the walk
        // (ledger.db) took after the last report.
        self.tracker.checked();
        checked
    }

    fn progress(&self, p: Progress) {
        self.tracker.report(p);
    }
}

/// Opens the ledger backup read-only and runs [`check_ledger`] on it.
async fn check_ledger_copy(
    path: &Path,
    progress: &(dyn Fn(Progress) + Send + Sync),
) -> Result<(), StoreError> {
    let db = Arc::new(SqliteDb::open_read_only(Db::Ledger, path, &SqliteOptions::default()).await?);
    let checked = match SqliteLedger::new(Arc::clone(&db)) {
        Ok(ledger) => match ledger.entry_inventory().await {
            Ok(inventory) => check_ledger(&ledger, &inventory, progress).await,
            Err(e) => Err(e),
        },
        Err(e) => Err(e),
    };
    db.close().await;
    checked
}

/// The full check of a ledger backup (OPS-004, M0 finding 14): `verify_db` finds no `error`,
/// and the walk covered every stored row: the inventory names exactly the walked streams, and
/// per stream the entry count equals the entries walked with the max at the head, and the
/// checkpoint count equals the checkpoints checked with none past the head. An empty ledger
/// passes. Only codes, stream ids and counts are logged (SEC-002).
pub(crate) async fn check_ledger(
    repo: &dyn LedgerRepo,
    inventory: &[StreamInventory],
    progress: &(dyn Fn(Progress) + Send + Sync),
) -> Result<(), StoreError> {
    let report = verify_db(repo, &|entries| progress(Progress::Check { entries })).await;
    let report = report.map_err(|e| {
        tracing::error!(error = %e, "ledger backup check could not finish");
        StoreError::Corrupt
    })?;
    let mut errors: BTreeMap<&str, usize> = BTreeMap::new();
    for f in report
        .findings()
        .iter()
        .filter(|f| f.severity() == Severity::Error)
    {
        *errors.entry(f.code.as_str()).or_default() += 1;
    }
    if !errors.is_empty() {
        tracing::error!(?errors, "ledger backup failed verification");
        return Err(StoreError::Corrupt);
    }
    let streams = repo.streams().await?;
    covered(&report, &streams, inventory)
}

fn covered(
    report: &VerifyReport,
    streams: &[StreamSummary],
    inventory: &[StreamInventory],
) -> Result<(), StoreError> {
    let walked: BTreeMap<&str, (u64, u64)> = report
        .streams()
        .iter()
        .map(|s| (s.stream_id.as_str(), (s.entries, s.checkpoints)))
        .collect();
    let head = |id: &str| {
        let s = streams.iter().find(|s| s.stream_id.as_str() == id);
        s.and_then(|s| s.head.seq)
    };
    let mismatch = |id: &str, what: &'static str| {
        tracing::error!(
            stream = id,
            what,
            "ledger backup holds rows the check did not cover"
        );
        StoreError::Corrupt
    };
    for inv in inventory {
        let id = inv.stream_id.as_str();
        let Some(&(entries, checkpoints)) = walked.get(id) else {
            return Err(mismatch(id, "rows of an unverified stream"));
        };
        let at = head(id);
        let stored = inv.entries.map_or(0, |e| e.count);
        if stored != entries || inv.entries.is_some_and(|e| Some(e.max) != at) {
            return Err(mismatch(id, "entries outside the verified range"));
        }
        let stored = inv.checkpoints.map_or(0, |c| c.count);
        let past_head = inv
            .checkpoints
            .is_some_and(|c| at.is_none_or(|h| c.max > h));
        if stored != checkpoints || past_head {
            return Err(mismatch(id, "checkpoints outside the verified range"));
        }
    }
    for id in walked.keys() {
        if !inventory.iter().any(|i| i.stream_id.as_str() == *id) {
            return Err(mismatch(id, "a verified stream with no stored rows"));
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
