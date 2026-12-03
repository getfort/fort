//! The ledger at start-up (design/04 §3.7, design/06 §3.2 step 5; M08i2): the start-up
//! check (LED-018), `ledger_meta` on a first start, the clock check, the writer, and the key
//! introduction before anything else is recorded. Also the `install_override` entries
//! (OPS-005), the `daemon_start`/`daemon_stop` payloads and the retention seam.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_config::DaemonConfig;
use fort_config::install_record::InstallRecord;
use fort_core::clock::Clock;
use fort_core::ledger::payload::{
    DaemonStart, DaemonStop, Ed25519PublicKey, EntryBody, EntryKind, InstallOverride, KeyAlg,
    KeyIntroduced, KeyPurpose, PreviousStop, StopCause,
};
use fort_core::ledger::{Actor, DurableSink, Hash32, LedgerId, LedgerRecord, StreamId, StreamRef};
use fort_core::{ActorRef, TimestampMs};
use fort_ledger::keys::LedgerKey;
use fort_ledger::startup::Bootstrap;
use fort_ledger::writer::{LedgerWriter, WriterDeps};
use fort_store::StoreError;
use fort_store::repos::{LedgerOutboxRepo, LedgerRepo, MetaRepo};
use fort_store::sqlite::{Db, SqliteLedger};
use fort_store::types::{EntryQuery, LedgerMeta};

use super::heads::{self, Heads, Seams};
use super::maintenance::RetentionRun;
use super::store::Stores;
use crate::startup::StartFailure;

/// How long a start-up record may wait for its commit.
const DURABLE: Duration = Duration::from_secs(10);

/// What the ledger gives the rest of start-up.
pub(crate) struct LedgerParts {
    /// The one writer.
    pub(crate) writer: Arc<LedgerWriter>,
    /// `ledger.db`, read side.
    pub(crate) repo: Arc<dyn LedgerRepo>,
    /// `ledger.db`'s schema version, for `daemon_start` and `LedgerApi`.
    pub(crate) schema_version: u32,
    /// Whether this is the install's first start.
    pub(crate) first_start: bool,
    /// The newest entry's time across every stream, read before this start wrote anything:
    /// `previous_stop.last_ts` (design/04 §3.7 step 6, architecture §F7).
    pub(crate) last_ts: Option<TimestampMs>,
    /// Whether the `system` stream's last entry, before this start wrote anything (the writer
    /// drains the outbox, and the drift watcher records, before `daemon_start`), is
    /// `daemon_stop`: `previous_stop.clean`.
    pub(crate) previous_clean: bool,
    /// The checkpoint heads kept in `state.db` (SEC-007), saved by its saver and at shutdown.
    pub(crate) heads: Arc<Heads>,
}

fn failed(step: &'static str) -> StartFailure {
    StartFailure { step, exit: 1 }
}

/// Opens the ledger: every check passes, or start-up ends (exit 1, nothing ready, LED-018).
pub(crate) async fn open(
    cfg: &DaemonConfig,
    stores: &Stores,
    key: &Arc<LedgerKey>,
    clock: Arc<dyn Clock>,
    seams: &Seams,
    #[cfg(test)] tuning: Option<fort_ledger::writer::WriterTuning>,
) -> Result<LedgerParts, StartFailure> {
    let ledger = SqliteLedger::new(stores.ledger.clone()).map_err(|_| failed("ledger_open"))?;
    let repo: Arc<dyn LedgerRepo> = Arc::new(ledger);
    let saved = seams.heads(Arc::new(stores.store.clone()));
    let verify = cfg.ledger.startup_verify_entries;
    // SEC-007: compared with the heads saved in state.db; a rollback flags, never refuses.
    let checked = heads::check(saved.as_ref(), repo.as_ref(), key, verify).await?;
    let report = &checked.report;
    let now = clock.now();
    meta_and_binding(
        repo.as_ref(),
        stores,
        report.bootstrap == Bootstrap::FirstStart,
        now,
    )
    .await?;
    let last_ts = clock_check(cfg, repo.as_ref(), now).await?;
    let last = system_entries(repo.as_ref(), Vec::new(), true, 1).await;
    let last = last.map_err(|_| failed("ledger_previous_stop"))?;
    let previous_clean = matches!(last.first(), Some(EntryBody::DaemonStop(_)));
    let outbox: Arc<dyn LedgerOutboxRepo> = Arc::new(stores.store.clone());
    let deps = WriterDeps {
        ledger: seams.ledger(repo.clone()),
        outbox,
        clock: Arc::clone(&clock),
        key: key.clone(),
        config: cfg.ledger.clone(),
    };
    // Test builds may start the writer with other timings; the binary has no such path.
    #[cfg(test)]
    let started = match tuning {
        Some(t) => LedgerWriter::start_with(deps, t).await,
        None => LedgerWriter::start(deps).await,
    };
    #[cfg(not(test))]
    let started = LedgerWriter::start(deps).await;
    let writer = Arc::new(started.map_err(|e| {
        tracing::error!(error = %e, "ledger writer did not start");
        failed("ledger_writer")
    })?);
    if matches!(
        report.bootstrap,
        Bootstrap::FirstStart | Bootstrap::KeyPending
    ) {
        introduce_key(&writer, key, now).await?;
    }
    heads::seal(saved.as_ref(), &writer, &checked, now).await?;
    let epoch = repo.meta().await.map_err(|_| failed("ledger_meta"))?.epoch;
    let every = seams.every();
    let heads = Heads::new(saved, repo.clone(), clock, epoch, every, checked.flagged);
    Ok(LedgerParts {
        writer,
        repo,
        schema_version: schema_version(stores, Db::Ledger),
        first_start: report.bootstrap == Bootstrap::FirstStart,
        last_ts,
        previous_clean,
        heads: Arc::new(heads),
    })
}

/// The ledger's identity: checked against `state.db`'s binding before anything is written,
/// created on a first start (decision 2), then bound.
async fn meta_and_binding(
    repo: &dyn LedgerRepo,
    stores: &Stores,
    empty: bool,
    now: TimestampMs,
) -> Result<(), StartFailure> {
    let id = |m: LedgerMeta| m.ledger_id;
    let existing = if empty {
        None
    } else {
        Some(
            repo.meta()
                .await
                .map(id)
                .map_err(|_| failed("ledger_meta"))?,
        )
    };
    bound_here(stores, existing).await?;
    let ledger_id = if let Some(e) = existing {
        e
    } else {
        {
            let millis = u64::try_from(now.as_millis()).unwrap_or(0);
            let ledger_id = LedgerId::from_ulid(ulid::Ulid::from_parts(millis, rand_tail()));
            let meta = LedgerMeta {
                ledger_id,
                epoch: 1,
                created_at: now,
            };
            repo.init_meta(&meta)
                .await
                .map_err(|_| failed("ledger_meta"))?;
            ledger_id
        }
    };
    let bind = stores.store.bind_ledger(ledger_id).await;
    bind.map_err(|_| refused("state.db is bound to another ledger"))
}

/// `state.db` and `ledger.db` belong together (coordinator decision on #206, gate 3 round 10),
/// checked before the ledger is initialised or written; exit 78 when they don't:
/// - bound to a ledger: the opened one must be it, not another and not an empty file;
/// - not bound yet (a first start, or an install from before the binding): an empty ledger is
///   refused only beside a `state.db` that already holds history (committed outbox rows),
///   which is the silent new evidence chain; otherwise the ledger is bound below.
async fn bound_here(stores: &Stores, existing: Option<LedgerId>) -> Result<(), StartFailure> {
    let store = &stores.store;
    let bound = store
        .ledger_id()
        .await
        .map_err(|_| failed("ledger_binding"))?;
    match (bound, existing) {
        (Some(b), Some(e)) if b == e => Ok(()),
        (Some(_), Some(_)) => Err(refused("ledger.db is not the ledger state.db is bound to")),
        (Some(_), None) => Err(refused(
            "ledger.db is empty but state.db is bound to a ledger",
        )),
        (None, Some(_)) => Ok(()),
        (None, None) if stores.new_install => Ok(()),
        (None, None) => {
            let history = store
                .pending(1)
                .await
                .map_err(|_| failed("ledger_binding"))?;
            if history.is_empty() {
                Ok(())
            } else {
                Err(refused(
                    "ledger.db is empty but state.db already holds ledger history",
                ))
            }
        }
    }
}

/// A store that is not this install's: exit 78 (OPS-018), naming why.
fn refused(why: &str) -> StartFailure {
    tracing::error!(step = "ledger_binding", reason = why, "fortd cannot start");
    StartFailure {
        step: "ledger_binding",
        exit: crate::startup::EX_CONFIG,
    }
}

/// The schema version `db` was migrated to (M08i1 lists every database it opened).
pub(crate) fn schema_version(stores: &Stores, db: Db) -> u32 {
    let to = stores
        .migrated
        .iter()
        .find(|o| o.db == db)
        .map_or(0, |o| o.to);
    u32::try_from(to).unwrap_or(0)
}

/// The low 80 bits of a ULID from the OS's random source (a new ledger id).
fn rand_tail() -> u128 {
    let mut b = [0u8; 16];
    if getrandom::fill(&mut b).is_err() {
        return 0;
    }
    u128::from_le_bytes(b) & ((1u128 << 80) - 1)
}

/// A wall clock behind the ledger's newest entry by more than the tolerance would order new
/// entries before old ones: start-up ends (design/04 §3.7).
/// The clock check (exit 1 if the clock is behind the ledger beyond the tolerance); returns
/// the newest head's time.
async fn clock_check(
    cfg: &DaemonConfig,
    repo: &dyn LedgerRepo,
    now: TimestampMs,
) -> Result<Option<TimestampMs>, StartFailure> {
    let heads = repo.heads().await.map_err(|_| failed("ledger_clock"))?;
    let newest = heads.iter().filter(|h| h.seq.is_some()).map(|h| h.ts).max();
    let tolerance =
        i64::try_from(cfg.daemon.clock_skew_tolerance.get().as_millis()).unwrap_or(i64::MAX);
    match newest {
        Some(ts) if ts.as_millis().saturating_sub(tolerance) > now.as_millis() => {
            tracing::error!(
                newest = ts.as_millis(),
                now = now.as_millis(),
                "the clock is behind the ledger's newest entry by more than daemon.clock_skew_tolerance"
            );
            Err(failed("ledger_clock"))
        }
        _ => Ok(newest),
    }
}

async fn introduce_key(
    writer: &LedgerWriter,
    key: &LedgerKey,
    now: TimestampMs,
) -> Result<(), StartFailure> {
    let body = EntryBody::KeyIntroduced(KeyIntroduced {
        key_id: key.key_id().clone(),
        alg: KeyAlg::Ed25519,
        public_key: Ed25519PublicKey::from_bytes(key.verifying_key().to_bytes()),
        purpose: KeyPurpose::Checkpoint,
    });
    record_system(writer, body, now)
        .await
        .map_err(|()| failed("ledger_key_introduced"))
}

/// One `system` entry by `Actor::System`, durable.
pub(crate) async fn record_system(
    writer: &LedgerWriter,
    body: EntryBody,
    now: TimestampMs,
) -> Result<(), ()> {
    record_system_within(writer, body, now, DURABLE).await
}

/// [`record_system`], waiting at most `within` for the commit (shutdown's remaining budget).
pub(crate) async fn record_system_within(
    writer: &LedgerWriter,
    body: EntryBody,
    now: TimestampMs,
    within: Duration,
) -> Result<(), ()> {
    let rec = LedgerRecord::new(StreamRef::System, now, Actor::System {}, None, body, None)
        .map_err(|e| tracing::error!(error = %e, "system record refused"))?;
    writer
        .record_durable(rec, within)
        .await
        .map(|_| ())
        .map_err(|e| tracing::error!(error = %e, "system record not committed"))
}

/// The `system` stream's entries of `kind`, oldest first, up to `limit`.
pub(crate) async fn system_entries(
    repo: &dyn LedgerRepo,
    kinds: Vec<EntryKind>,
    descending: bool,
    limit: u32,
) -> Result<Vec<EntryBody>, StoreError> {
    let system = StreamId::new("system").map_err(|_| StoreError::Corrupt)?;
    let q = EntryQuery {
        streams: Some(vec![system]),
        kinds,
        descending,
        limit,
        ..EntryQuery::default()
    };
    let page = repo.query(&q).await?;
    Ok(page.entries.into_iter().map(|e| e.core.body).collect())
}

/// Records each override in `install.json` that has no `install_override` entry yet
/// (OPS-005): a second start records none.
pub(crate) async fn record_overrides(
    writer: &LedgerWriter,
    repo: &dyn LedgerRepo,
    install: Option<&InstallRecord>,
    now: TimestampMs,
) -> Result<(), StartFailure> {
    let Some(install) = install.filter(|i| !i.overrides.is_empty()) else {
        return Ok(());
    };
    let seen = system_entries(repo, vec![EntryKind::InstallOverride], false, 1000)
        .await
        .map_err(|_| failed("install_override"))?;
    let recorded: Vec<String> = seen
        .into_iter()
        .filter_map(|b| match b {
            EntryBody::InstallOverride(o) => Some(o.check),
            _ => None,
        })
        .collect();
    let by = ActorRef::break_glass(0);
    for check in install.overrides.iter().filter(|c| !recorded.contains(c)) {
        let body = EntryBody::InstallOverride(InstallOverride {
            check: check.clone(),
            by: by.clone(),
        });
        record_system(writer, body, now)
            .await
            .map_err(|()| failed("install_override"))?;
    }
    Ok(())
}

/// `daemon_start`'s payload; `previous_stop` from the ledger as it was before this start wrote
/// anything: clean when the `system` stream's last entry was a `daemon_stop`, the newest entry's
/// time, and the downtime since it (design/04 §3.7 step 6).
pub(crate) fn daemon_start(
    parts: &LedgerParts,
    config_sha256: Hash32,
    state_schema_version: u32,
    openshell_version: Option<String>,
    now: TimestampMs,
) -> EntryBody {
    let previous_stop = (!parts.first_start).then(|| PreviousStop {
        clean: parts.previous_clean,
        last_ts: parts.last_ts,
        downtime_ms: parts.last_ts.map(|t| downtime(t, now)),
    });
    EntryBody::DaemonStart(DaemonStart {
        fort_version: env!("CARGO_PKG_VERSION").to_owned(),
        config_sha256,
        ledger_schema_version: parts.schema_version,
        state_schema_version,
        first_start: parts
            .first_start
            .then_some(fort_core::ledger::payload::True),
        previous_stop,
        openshell_version,
    })
}

/// How long fortd was down: from the ledger's newest entry to now, never negative.
fn downtime(last: TimestampMs, now: TimestampMs) -> fort_core::ledger::U53 {
    let ms = u64::try_from(now.as_millis().saturating_sub(last.as_millis())).unwrap_or(0);
    fort_core::ledger::U53::new(ms.min(fort_core::ledger::U53::MAX)).unwrap_or_default()
}

/// `daemon_stop`'s payload.
pub(crate) fn daemon_stop(cause: StopCause, uptime: Duration, drained: bool) -> EntryBody {
    let ms = u64::try_from(uptime.as_millis()).unwrap_or(u64::MAX);
    EntryBody::DaemonStop(DaemonStop {
        cause,
        uptime_ms: fort_core::ledger::U53::new(ms.min(fort_core::ledger::U53::MAX))
            .unwrap_or_default(),
        drained,
    })
}

/// The maintenance task's retention pass (M08j's seam, #68).
pub(crate) struct Retention {
    pub(crate) writer: Arc<LedgerWriter>,
    pub(crate) repo: Arc<dyn LedgerRepo>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) config: fort_config::ledger::LedgerRetention,
}

#[async_trait]
impl RetentionRun for Retention {
    async fn run_once(&self, _now: TimestampMs) -> Result<(), StoreError> {
        let outcomes = fort_ledger::retention::run_once(
            &self.writer,
            self.repo.as_ref(),
            self.clock.as_ref(),
            &self.config,
        )
        .await;
        tracing::debug!(streams = outcomes.len(), "ledger retention pass");
        Ok(())
    }
}
