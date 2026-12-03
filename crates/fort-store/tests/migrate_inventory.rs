//! M08i1: what `ledger.db` stores, for fortd's pre-migration backup check (decision `M08i1-g2`
//! on #198), and the volume's free space (SPA-298).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_core::ledger::{EntryCore, Hash32, KeyId, SealedEntry, Seq, StreamId};
use fort_store::repos::LedgerRepo;
use fort_store::sqlite::{BackupPolicy, NoHooks};
use fort_store::sqlite::{
    Db, SeqSpan, SqliteDb, SqliteLedger, SqliteOptions, StreamInventory, migrate,
};
use fort_store::types::{AppendBatch, Checkpoint, TimestampMs};
use serde_json::{Value, json};

const SYSTEM: &str = "system";
const AGENT: &str = "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C";
const T0: i64 = 1_700_000_000_000;

struct Harness {
    repo: SqliteLedger,
    dir: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

async fn harness() -> Harness {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fort-m08i1-inv-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = SqliteDb::open(
        Db::Ledger,
        &dir.join("ledger.db"),
        &SqliteOptions::default(),
    )
    .await
    .unwrap();
    let policy = BackupPolicy {
        dir: dir.join("backups"),
        keep: 5,
    };
    let _ = migrate(&db, &policy, TimestampMs::from_millis(T0), &NoHooks)
        .await
        .unwrap();
    let repo = SqliteLedger::new(Arc::new(db)).unwrap();
    Harness { repo, dir }
}

fn seq(n: u64) -> Seq {
    Seq::new(n).unwrap()
}

fn stream(s: &str) -> StreamId {
    StreamId::new(s).unwrap()
}

fn ts(ms: i64) -> String {
    fort_core::ledger::ts::format(TimestampMs::from_millis(ms)).unwrap()
}

fn hex(b: u8) -> String {
    format!("{b:02x}").repeat(32)
}

/// Entry `n` of stream `s`, hash `[h; 32]`, chained to `[prev; 32]`.
fn entry(s: &str, n: u8, h: u8, prev: u8) -> SealedEntry {
    let at = ts(T0 + i64::from(n));
    let (kind, payload) = if s == SYSTEM {
        ("global_policy_cleared", json!({}))
    } else {
        let approval = format!("01JB2K700000000000000000{n:02}");
        (
            "approval_expired",
            json!({"approval_id": approval, "expired_at": at}),
        )
    };
    let core: Value = json!({"v": 1, "payload_version": 1, "stream_id": s, "seq": n, "ts": at,
        "prev_hash": hex(prev), "actor": {"kind": "system"}, "kind": kind, "payload": payload});
    let core: EntryCore = serde_json::from_value(core).unwrap();
    SealedEntry {
        jcs: serde_jcs::to_vec(&core).unwrap(),
        core,
        hash: Hash32::from_bytes([h; 32]),
    }
}

fn checkpoint(s: &str, n: u64) -> Checkpoint {
    Checkpoint {
        stream_id: stream(s),
        seq: seq(n),
        head_hash: Hash32::from_bytes([1; 32]),
        checkpoint_jcs: b"{}".to_vec(),
        signature: vec![7; 64],
        key_id: KeyId::new(format!("ed25519:{}", "ab".repeat(16))).unwrap(),
        ts: TimestampMs::from_millis(T0),
    }
}

fn span(min: u64, max: u64, count: u64) -> SeqSpan {
    SeqSpan {
        min: seq(min),
        max: seq(max),
        count,
    }
}

#[tokio::test]
async fn entry_inventory_counts_stored_entries() {
    let h = harness().await;
    assert_eq!(h.repo.entry_inventory().await.unwrap(), Vec::new());
    let sys: Vec<SealedEntry> = (1..=4).map(|n| entry(SYSTEM, n, n, n - 1)).collect();
    let agent: Vec<SealedEntry> = (1..=2).map(|n| entry(AGENT, n, 100 + n, 99 + n)).collect();
    let batch = AppendBatch {
        entries: sys.into_iter().chain(agent).map(|e| (e, None)).collect(),
        checkpoints: vec![
            checkpoint(SYSTEM, 2),
            checkpoint(SYSTEM, 4),
            checkpoint(AGENT, 1),
        ],
        ..AppendBatch::default()
    };
    h.repo.append_batch(&batch).await.unwrap();
    // The purge deletes entries 1–2 and keeps every checkpoint.
    let purge = entry(SYSTEM, 5, 5, 4);
    let deleted = h.repo.purge_prefix(&stream(SYSTEM), seq(2), &purge).await;
    assert_eq!(deleted, Ok(2));
    let inventory = h.repo.entry_inventory().await.unwrap();
    let expected = vec![
        StreamInventory {
            stream_id: stream(AGENT),
            entries: Some(span(1, 2, 2)),
            checkpoints: Some(span(1, 1, 1)),
        },
        StreamInventory {
            stream_id: stream(SYSTEM),
            entries: Some(span(3, 5, 3)),
            checkpoints: Some(span(2, 4, 2)),
        },
    ];
    assert_eq!(inventory, expected);
}

#[tokio::test]
async fn ledger_free_bytes_statvfs() {
    let h = harness().await;
    let free = h.repo.free_bytes().await.unwrap();
    let path = CString::new(h.dir.as_os_str().as_bytes()).unwrap();
    let vfs = rustix::fs::statvfs(path.as_c_str()).unwrap();
    assert!(free > 0);
    assert!(free <= vfs.f_blocks.saturating_mul(vfs.f_frsize));
}
