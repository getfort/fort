#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use fort_config::ledger::LedgerConfig;
use fort_core::ledger::payload::{EntryBody, GlobalPolicyCleared, LedgerId};
use fort_core::ledger::{Actor, DurableSink, LedgerRecord, SealedEntry, Seq, StreamId, StreamRef};
use fort_ledger::keys::LedgerKey;
use fort_ledger::writer::{LedgerWriter, WriterDeps};
use fort_store::Maintenance;
use fort_store::repos::LedgerOutboxRepo;
use fort_store::sqlite::{NoHooks, SeqSpan};
use fort_store::types::{
    AppendBatch, AppendOutcome, Checkpoint, EntryPage, EntryQuery, LedgerKey as KeyRow, LedgerMeta,
    LedgerSnapshot, StreamHead,
};
use fort_testkit::{FakeStore, TestClock};

use super::*;

const T0: TimestampMs = TimestampMs::from_millis(1_794_052_800_000);
const WAIT: Duration = Duration::from_secs(5);

struct Ledger {
    db: Arc<SqliteDb>,
    repo: Arc<SqliteLedger>,
    dir: PathBuf,
}

impl Drop for Ledger {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A migrated, initialised `ledger.db`; `entries` system entries are written through the real
/// writer, which seals and signs them, and checkpointed.
async fn ledger(entries: usize) -> Ledger {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fortd-m08i1-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("ledger.db");
    let db = SqliteDb::open(Db::Ledger, &path, &SqliteOptions::default()).await;
    let db = Arc::new(db.unwrap());
    let policy = BackupPolicy {
        dir: dir.join("backups"),
        keep: 5,
    };
    let _ = migrate(&db, &policy, T0, &NoHooks).await.unwrap();
    let repo = Arc::new(SqliteLedger::new(Arc::clone(&db)).unwrap());
    if entries > 0 {
        write(&repo, entries).await;
    }
    Ledger { db, repo, dir }
}

async fn write(repo: &Arc<SqliteLedger>, entries: usize) {
    let key = signing_key();
    let meta = LedgerMeta {
        ledger_id: LedgerId::parse_upper("01JB2K6Y8Q9V3W4X5Y6Z7A8B9C").unwrap(),
        epoch: 1,
        created_at: T0,
    };
    repo.init_meta(&meta).await.unwrap();
    let row = KeyRow {
        key_id: key.key_id().clone(),
        alg: "ed25519".to_owned(),
        purpose: "checkpoint".to_owned(),
        public_key: key.verifying_key().to_bytes().to_vec(),
        introduced_seq: Seq::FIRST,
        retired_seq: None,
    };
    let keys = AppendBatch {
        keys: vec![row],
        ..AppendBatch::default()
    };
    repo.append_batch(&keys).await.unwrap();
    let writer = start_writer(repo, &key).await;
    // System seq 1 introduces the key, as a first start does; `ledger_keys` names it there.
    let public = key
        .verifying_key()
        .to_bytes()
        .iter()
        .fold(String::new(), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        });
    let introduced = serde_json::json!({"kind": "key_introduced", "payload": {
        "key_id": key.key_id().as_str(), "alg": "ed25519", "public_key": public,
        "purpose": "checkpoint"}});
    let body: EntryBody = serde_json::from_value(introduced).unwrap();
    let rec = LedgerRecord::new(StreamRef::System, T0, Actor::System {}, None, body, None);
    writer.record_durable(rec.unwrap(), WAIT).await.unwrap();
    for _ in 1..entries {
        let body = EntryBody::GlobalPolicyCleared(GlobalPolicyCleared {});
        let rec = LedgerRecord::new(StreamRef::System, T0, Actor::System {}, None, body, None);
        writer.record_durable(rec.unwrap(), WAIT).await.unwrap();
    }
    writer
        .force_checkpoint(&StreamRef::System.id(), WAIT)
        .await
        .unwrap();
    writer.close().await;
}

fn signing_key() -> Arc<LedgerKey> {
    Arc::new(LedgerKey::from_seed(&[7; 32]).unwrap())
}

async fn start_writer(repo: &Arc<SqliteLedger>, key: &Arc<LedgerKey>) -> LedgerWriter {
    LedgerWriter::start(WriterDeps {
        ledger: Arc::clone(repo) as Arc<dyn LedgerRepo>,
        outbox: Arc::new(FakeStore::new()) as Arc<dyn LedgerOutboxRepo>,
        clock: Arc::new(TestClock::new(T0)),
        key: Arc::clone(key),
        config: LedgerConfig::default(),
    })
    .await
    .unwrap()
}

async fn check(repo: &dyn LedgerRepo, inventory: &[StreamInventory]) -> Result<(), StoreError> {
    check_ledger(repo, inventory, &|_| {}).await
}

#[tokio::test]
async fn ledger_backup_check_runs_verify_db() {
    // An initialised, empty ledger passes.
    let empty = ledger(0).await;
    assert_eq!(empty.repo.entry_inventory().await, Ok(Vec::new()));
    assert_eq!(check(empty.repo.as_ref(), &[]).await, Ok(()));
    empty.db.close().await;

    // A clean ledger, its copy opened read-only as the hook does.
    let l = ledger(20).await;
    let inventory = l.repo.entry_inventory().await.unwrap();
    assert_eq!(check(l.repo.as_ref(), &inventory).await, Ok(()));
    let copy = l.dir.join("copy.db");
    l.db.backup_into(&copy).await.unwrap();
    let seen = std::sync::Mutex::new(Vec::new());
    let from_hook = check_ledger_copy(&copy, &|p| seen.lock().unwrap().push(p)).await;
    assert_eq!(from_hook, Ok(()));
    let checks = seen
        .lock()
        .unwrap()
        .iter()
        .filter(|p| matches!(p, Progress::Check { .. }))
        .count();
    assert!(checks > 0);

    // One entry's bytes changed under its stored hash.
    let tampered = Tampered(Arc::clone(&l.repo));
    assert_eq!(check(&tampered, &inventory).await, Err(StoreError::Corrupt));

    // The walk must cover every stored row.
    let system = StreamRef::System.id();
    let mut extra = inventory.clone();
    extra.push(StreamInventory {
        stream_id: StreamId::new("agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C").unwrap(),
        entries: Some(span(1, 1, 1)),
        checkpoints: None,
    });
    let bump = |edit: &dyn Fn(&mut StreamInventory)| {
        let mut v = inventory.clone();
        let s = v.iter_mut().find(|s| s.stream_id == system).unwrap();
        edit(s);
        v
    };
    let more_entries = bump(&|s| s.entries.as_mut().unwrap().count += 1);
    let more_checkpoints = bump(&|s| s.checkpoints.as_mut().unwrap().count += 1);
    let past_head = bump(&|s| {
        let c = s.checkpoints.as_mut().unwrap();
        c.max = Seq::new(c.max.get() + 100).unwrap();
    });
    for (case, inv) in [
        ("extra stream", extra),
        ("entry count", more_entries),
        ("checkpoint count", more_checkpoints),
        ("checkpoint past head", past_head),
    ] {
        let r = check(l.repo.as_ref(), &inv).await;
        assert_eq!(r, Err(StoreError::Corrupt), "{case}");
    }
    l.db.close().await;
}

fn span(min: u64, max: u64, count: u64) -> SeqSpan {
    SeqSpan {
        min: Seq::new(min).unwrap(),
        max: Seq::new(max).unwrap(),
        count,
    }
}

/// The ledger, with entry 2 of every read altered after it was sealed (no SQL here, ARC-009).
struct Tampered(Arc<SqliteLedger>);
struct TamperedSnapshot(Box<dyn LedgerSnapshot>);

fn alter(mut entries: Vec<SealedEntry>) -> Vec<SealedEntry> {
    for e in &mut entries {
        if e.core.seq.get() == 2 {
            let n = e.jcs.len();
            if let Some(b) = e.jcs.get_mut(n.saturating_sub(3)) {
                *b = if *b == b'0' { b'1' } else { b'0' };
            }
        }
    }
    entries
}

#[async_trait]
impl LedgerRepo for Tampered {
    async fn meta(&self) -> Result<LedgerMeta, StoreError> {
        self.0.meta().await
    }
    async fn init_meta(&self, m: &LedgerMeta) -> Result<(), StoreError> {
        self.0.init_meta(m).await
    }
    async fn heads(&self) -> Result<Vec<StreamHead>, StoreError> {
        self.0.heads().await
    }
    async fn last_checkpoints(&self) -> Result<Vec<Checkpoint>, StoreError> {
        self.0.last_checkpoints().await
    }
    async fn append_batch(&self, b: &AppendBatch) -> Result<AppendOutcome, StoreError> {
        self.0.append_batch(b).await
    }
    async fn ocsf_seen(&self, uids: &[String]) -> Result<Vec<String>, StoreError> {
        self.0.ocsf_seen(uids).await
    }
    async fn prune_ocsf_seen(&self, t: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.0.prune_ocsf_seen(t, limit).await
    }
    async fn purge_prefix(
        &self,
        s: &StreamId,
        to: Seq,
        purge: &SealedEntry,
    ) -> Result<u64, StoreError> {
        self.0.purge_prefix(s, to, purge).await
    }
    async fn query(&self, q: &EntryQuery) -> Result<EntryPage, StoreError> {
        self.0.query(q).await
    }
    async fn range(&self, s: &StreamId, a: Seq, b: Seq) -> Result<Vec<SealedEntry>, StoreError> {
        Ok(alter(self.0.range(s, a, b).await?))
    }
    async fn checkpoints(
        &self,
        s: &StreamId,
        a: Seq,
        b: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        self.0.checkpoints(s, a, b).await
    }
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.0.streams().await
    }
    async fn snapshot(&self) -> Result<Box<dyn LedgerSnapshot>, StoreError> {
        Ok(Box::new(TamperedSnapshot(self.0.snapshot().await?)))
    }
    async fn quick_check(&self) -> Result<(), StoreError> {
        self.0.quick_check().await
    }
    async fn free_bytes(&self) -> Result<u64, StoreError> {
        self.0.free_bytes().await
    }
}

#[async_trait]
impl LedgerSnapshot for TamperedSnapshot {
    async fn streams(&self) -> Result<Vec<StreamSummary>, StoreError> {
        self.0.streams().await
    }
    async fn range(&self, s: &StreamId, a: Seq, b: Seq) -> Result<Vec<SealedEntry>, StoreError> {
        Ok(alter(self.0.range(s, a, b).await?))
    }
    async fn checkpoints(
        &self,
        s: &StreamId,
        a: Seq,
        b: Seq,
    ) -> Result<Vec<Checkpoint>, StoreError> {
        self.0.checkpoints(s, a, b).await
    }
    async fn keys(&self) -> Result<Vec<KeyRow>, StoreError> {
        self.0.keys().await
    }
}

/// The card's acceptance timing (M0 L-L8 style): a ledger of `FORT_TIMING_GB` GB (default 30)
/// in the temp dir, backed up and checked as a ledger migration
/// would be. By hand, in release:
/// `FORT_TIMING_GB=30 cargo nextest run --release -p fortd --run-ignored only -E 'test(timing)'`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "builds a large ledger; run by hand for the acceptance timing"]
async fn ledger_backup_check_30gb_timing() {
    let var = |k: &str| std::env::var(k).ok();
    let gb: u64 = var("FORT_TIMING_GB")
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    let l = ledger(1).await;
    let agent: fort_core::AgentId = "01JB2K6Y8Q9V3W4X5Y6Z7A8B9C".parse().unwrap();
    let stream = StreamRef::Agent(agent);
    let meta = l.repo.meta().await.unwrap();
    let mut heads = fort_ledger::seal::StreamHeads::new(meta.ledger_id, meta.epoch);
    let pad = "x".repeat(1_000);
    let target = gb.saturating_mul(1 << 30);
    let started = std::time::Instant::now();
    let mut n: u64 = 0;
    while fs_len(&l.dir.join("ledger.db")) < target {
        let mut batch = AppendBatch::default();
        for _ in 0..10_000 {
            n += 1;
            let body = serde_json::json!({"kind": "ocsf", "payload": {"origin": "supervisor",
                "routing": "record_attribute", "metadata_uid": format!("u{n}"), "class_uid": 4001,
                "activity_id": 6, "severity_id": 1, "time_ms": 1, "observed_ms": 1,
                "summary": {"provider": "anthropic"}, "body": pad,
                "body_sha256": "33".repeat(32)}});
            let body: EntryBody = serde_json::from_value(body).unwrap();
            let ts = TimestampMs::from_millis(T0.as_millis() + i64::try_from(n).unwrap());
            let rec = LedgerRecord::new(stream, ts, Actor::Runtime {}, None, body, None).unwrap();
            batch
                .entries
                .push(fort_ledger::seal::seal(&mut heads, rec).unwrap());
        }
        l.repo.append_batch(&batch).await.unwrap();
    }
    let writer = start_writer(&l.repo, &signing_key()).await;
    writer.force_checkpoint(&stream.id(), WAIT).await.unwrap();
    writer.close().await;
    let built = started.elapsed();
    let policy = BackupPolicy {
        dir: l.dir.join("backups"),
        keep: 5,
    };
    let t = std::time::Instant::now();
    let copy = fort_store::sqlite::backup(&l.db, &policy, 1, T0.as_millis())
        .await
        .unwrap();
    let copied = t.elapsed();
    let t = std::time::Instant::now();
    check_ledger_copy(&copy, &|_| {}).await.unwrap();
    let checked = t.elapsed();
    eprintln!(
        "TIMING gb={gb} entries={n} bytes={} build={built:?} backup={copied:?} check={checked:?}",
        fs_len(&l.dir.join("ledger.db"))
    );
    l.db.close().await;
}

fn fs_len(p: &std::path::Path) -> u64 {
    std::fs::metadata(p).map_or(0, |m| m.len())
}

// contract: OPS-004 (fortd's hooks are what extends systemd's start timeout)
#[tokio::test]
async fn ops_004_hooks_feed_the_extender() {
    let l = ledger(2).await;
    let clock = TestClock::new(T0);
    let tracker = Arc::new(Tracker::new(Arc::new(clock.clone())));
    let hooks = Hooks {
        tracker: Arc::clone(&tracker),
    };
    assert!(!tracker.due(), "nothing reported yet");
    hooks.progress(Progress::Copy { bytes: 10 << 30 });
    assert!(tracker.due());
    // Silent copy check: longer than the 120 s a check allows, inside the 10 GiB budget.
    clock.advance(Duration::from_mins(10));
    assert!(tracker.due());
    // The ledger copy's check reports `Check` (120 s) and returns; the silent first migration
    // then runs on the size budget again, which only `check_backup` returning gives it.
    let copy = l.dir.join("ledger.db");
    hooks.check_backup(Db::Ledger, &copy).await.unwrap();
    clock.advance(Duration::from_mins(30));
    assert!(
        tracker.due(),
        "30 min into a silent first migration of a 10 GiB database"
    );
    clock.advance(Duration::from_mins(10));
    assert!(!tracker.due(), "past the budget");
}

// contract: OPS-004 (state.db's backup check is `integrity_check`, silent: the budget of the
// first migration restarts when it returns, as for the ledger)
#[tokio::test]
async fn ops_004_state_backup_check_restarts_the_migration_budget() {
    let clock = TestClock::new(T0);
    let tracker = Arc::new(Tracker::new(Arc::new(clock.clone())));
    let hooks = Hooks {
        tracker: Arc::clone(&tracker),
    };
    hooks.progress(Progress::Copy { bytes: 10 << 30 });
    // A long `integrity_check` of the copy, silent, inside the budget (about 34 min).
    clock.advance(Duration::from_mins(30));
    assert!(tracker.due());
    let path = std::path::Path::new("unused: state.db's check is done by `backup`");
    hooks.check_backup(Db::State, path).await.unwrap();
    // The first migration gets its own budget from here, not what the check left over.
    clock.advance(Duration::from_mins(30));
    assert!(tracker.due(), "30 min into the first migration");
}
