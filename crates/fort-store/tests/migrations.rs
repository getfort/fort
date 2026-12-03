//! Schema version 10 of `state.db` and 1 of `ledger.db` (design/15 §2.2, §2.3, §7).
#![allow(
    clippy::disallowed_methods,
    reason = "tests drive the schema with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, shipped_version};
use sqlx::migrate::Migrator;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions, SqliteQueryResult};
use sqlx::{Row, SqlitePool};

static STATE: Migrator = sqlx::migrate!("migrations/state");
static LEDGER: Migrator = sqlx::migrate!("migrations/ledger");

/// SHA-384 of each 0001 file as sqlx records it in `_sqlx_migrations.checksum`.
const STATE_0001_SHA384: &str = "75b037fc362a054ebfe775cc3dafc54f8d629e0b9150c54f5a5e7be4ed832dcfab5ee277cf737fd4699e3068f9ff7936";
const LEDGER_0001_SHA384: &str = "6c4558330d55bb9477b643cb7375421cfdc6014f9f3893a30f17324f36ae9d4f1e31d41226c42da039a86f47af907852";

/// Tables without `org_id` (design/15 §2.1.1 S1).
const STATE_INSTALL_SCOPED: &[&str] = &["schema_meta", "plugins", "bundles"];
const LEDGER_INSTALL_SCOPED: &[&str] = &[
    "ledger_meta",
    "entries",
    "checkpoints",
    "ocsf_seen",
    "ledger_keys",
];

const HASH: [u8; 32] = [7; 32];

fn migrator(db: Db) -> &'static Migrator {
    match db {
        Db::State => &STATE,
        Db::Ledger => &LEDGER,
    }
}

/// A fresh directory, removed on drop.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct TestDb {
    _dir: Scratch,
    pool: SqlitePool,
}

/// Creates the file with the store's opener, then applies the embedded migrations.
async fn migrated(db: Db) -> TestDb {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fort-mig-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{}.db", db.name()));
    let opened = SqliteDb::open(db, &path, &SqliteOptions::default())
        .await
        .unwrap();
    opened.close().await;

    // The connection pragmas that change how statements run, as in production.
    let connect = SqliteConnectOptions::new()
        .filename(&path)
        .foreign_keys(true)
        .pragma("trusted_schema", "OFF")
        .pragma("recursive_triggers", "ON");
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(connect)
        .await
        .unwrap();
    migrator(db).run(&pool).await.unwrap();
    TestDb {
        _dir: Scratch(dir),
        pool,
    }
}

async fn tables(pool: &SqlitePool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name <> '_sqlx_migrations' \
         ORDER BY name",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The message of a database error; panics if the statement succeeded.
fn rejected(result: Result<SqliteQueryResult, sqlx::Error>) -> String {
    match result {
        Err(sqlx::Error::Database(e)) => e.message().to_owned(),
        other => panic!("expected the database to reject the statement, got {other:?}"),
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[tokio::test]
async fn schema_versions_and_integrity() {
    for (db, version) in [(Db::State, 13), (Db::Ledger, 1)] {
        assert_eq!(shipped_version(db), version, "{db:?}");
        let t = migrated(db).await;
        let applied: i64 = sqlx::query_scalar("SELECT max(version) FROM _sqlx_migrations")
            .fetch_one(&t.pool)
            .await
            .unwrap();
        assert_eq!(applied, version);
        let integrity: String = sqlx::query_scalar("PRAGMA integrity_check")
            .fetch_one(&t.pool)
            .await
            .unwrap();
        assert_eq!(integrity, "ok");
        let fk = sqlx::query("PRAGMA foreign_key_check")
            .fetch_all(&t.pool)
            .await
            .unwrap();
        assert!(fk.is_empty());
        // design/15 §3.1 step 1: set on the empty file, before 0001 created any table.
        let auto_vacuum: i64 = sqlx::query_scalar("PRAGMA auto_vacuum")
            .fetch_one(&t.pool)
            .await
            .unwrap();
        assert_eq!(auto_vacuum, 2, "INCREMENTAL");
    }
}

// contract: ARC-011 (baseline; `xtask check-migrations` compares against main)
#[test]
fn arc_011_migrations_immutable() {
    let sets = [
        (
            &STATE,
            STATE_0001_SHA384,
            vec![
                (2, "approvals opening apply"),
                (3, "agents stable restart count"),
                (4, "api requests"),
                (5, "approval decisions void"),
                (6, "approval decisions seq"),
                (7, "ledger checkpoint heads"),
                (8, "local accounts"),
                (9, "apply step ups"),
                (10, "runtime stop context"),
                (11, "apply step ups local"),
                (12, "applies authorised by"),
                (13, "widening apply and local person"),
            ],
        ),
        (&LEDGER, LEDGER_0001_SHA384, vec![]),
    ];
    for (migrator, expected, later) in sets {
        let migrations: Vec<_> = migrator.iter().collect();
        assert_eq!(migrations.len(), 1 + later.len());
        let found: Vec<_> = migrations[1..]
            .iter()
            .map(|m| (m.version, &*m.description))
            .collect();
        assert_eq!(found, later, "later migrations, in order");
        let first = migrations[0];
        assert_eq!((first.version, &*first.description), (1, "initial"));
        assert_eq!(hex(&first.checksum), expected, "a 0001 file changed");
    }
}

// contract: ARC-012
#[tokio::test]
async fn arc_012_org_id_present() {
    for (db, install_scoped) in [
        (Db::State, STATE_INSTALL_SCOPED),
        (Db::Ledger, LEDGER_INSTALL_SCOPED),
    ] {
        let t = migrated(db).await;
        let names = tables(&t.pool).await;
        for scoped in install_scoped {
            assert!(names.iter().any(|n| n == scoped), "{scoped} missing");
        }
        for table in &names {
            let org_id = sqlx::query(
                "SELECT type, \"notnull\", dflt_value FROM pragma_table_info(?1) \
                 WHERE name = 'org_id'",
            )
            .bind(table)
            .fetch_optional(&t.pool)
            .await
            .unwrap();
            if install_scoped.contains(&table.as_str()) {
                assert!(org_id.is_none(), "{table} is install-scoped (S1)");
                continue;
            }
            let row = org_id.unwrap_or_else(|| panic!("{table} has no org_id"));
            let found: (String, i64, Option<String>) = (row.get(0), row.get(1), row.get(2));
            let expected = ("TEXT".to_owned(), 1, Some("'default'".to_owned()));
            assert_eq!(found, expected, "{table}.org_id");
        }
    }
}

/// Every object Fort defines, in creation order, as SQLite stored it.
async fn schema_dump(pool: &SqlitePool) -> String {
    let rows = sqlx::query(
        "SELECT type, name, sql FROM sqlite_schema \
         WHERE sql IS NOT NULL AND name <> '_sqlx_migrations' \
         AND substr(name, 1, 7) <> 'sqlite_' ORDER BY rowid",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    let mut dump = String::new();
    for row in rows {
        let (kind, name, sql): (String, String, String) = (row.get(0), row.get(1), row.get(2));
        let _ = write!(dump, "-- {kind} {name}\n{sql};\n\n");
    }
    dump
}

#[tokio::test]
async fn schema_snapshot() {
    let state = schema_dump(&migrated(Db::State).await.pool).await;
    let ledger = schema_dump(&migrated(Db::Ledger).await.pool).await;
    insta::with_settings!({ prepend_module_to_snapshot => false }, {
        insta::assert_snapshot!("state_schema_v13", state);
        insta::assert_snapshot!("ledger_schema_v1", ledger);
    });
}

/// Two `system` entries and one checkpoint.
async fn seed_ledger(p: &SqlitePool) {
    let entry = |seq: i64| {
        sqlx::query(
            "INSERT INTO entries (stream_id, seq, ts_ms, kind, entry_jcs, prev_hash, hash) \
             VALUES ('system', ?1, 0, 'genesis', x'00', ?2, ?2)",
        )
        .bind(seq)
        .bind(HASH.to_vec())
    };
    entry(1).execute(p).await.unwrap();
    entry(2).execute(p).await.unwrap();
    sqlx::query(
        "INSERT INTO checkpoints (stream_id, seq, head_hash, checkpoint_jcs, signature, key_id, \
         ts_ms) VALUES ('system', 1, ?1, x'00', ?2, 'ed25519:00', 0)",
    )
    .bind(HASH.to_vec())
    .bind(vec![0_u8; 64])
    .execute(p)
    .await
    .unwrap();
}

// contract: LED-002
#[tokio::test]
async fn led_002_triggers() {
    let t = migrated(Db::Ledger).await;
    let p = &t.pool;
    seed_ledger(p).await;
    let purge = |flag: &'static str| {
        sqlx::query("UPDATE ledger_meta SET value = ?1 WHERE key = 'purge_in_progress'").bind(flag)
    };

    let update = sqlx::query("UPDATE entries SET kind = 'x'")
        .execute(p)
        .await;
    assert_eq!(rejected(update), "ledger entries are immutable");
    let delete = sqlx::query("DELETE FROM entries").execute(p).await;
    assert_eq!(
        rejected(delete),
        "ledger entries are deleted only by retention purge"
    );

    purge("1").execute(p).await.unwrap();
    let update = sqlx::query("UPDATE entries SET kind = 'x'")
        .execute(p)
        .await;
    assert_eq!(
        rejected(update),
        "ledger entries are immutable",
        "even in purge"
    );
    let deleted = sqlx::query("DELETE FROM entries WHERE seq = 1")
        .execute(p)
        .await;
    assert_eq!(deleted.unwrap().rows_affected(), 1, "purge may delete");
    let cp_delete = sqlx::query("DELETE FROM checkpoints").execute(p).await;
    assert_eq!(rejected(cp_delete), "checkpoints are never deleted");
    let cp_update = sqlx::query("UPDATE checkpoints SET key_id = 'x'")
        .execute(p)
        .await;
    assert_eq!(rejected(cp_update), "checkpoints are immutable");

    // A missing flag row fails closed.
    sqlx::query("DELETE FROM ledger_meta WHERE key = 'purge_in_progress'")
        .execute(p)
        .await
        .unwrap();
    let delete = sqlx::query("DELETE FROM entries").execute(p).await;
    assert_eq!(
        rejected(delete),
        "ledger entries are deleted only by retention purge"
    );
}

// contract: LED-002
#[tokio::test]
async fn led_002_replace_cannot_rewrite() {
    let t = migrated(Db::Ledger).await;
    let p = &t.pool;
    seed_ledger(p).await;
    // REPLACE deletes the old row; SQLite fires DELETE triggers for it only with
    // `recursive_triggers = ON` (design/15 §2.1.3).
    for verb in ["INSERT OR REPLACE", "REPLACE"] {
        let entry: &'static str = if verb == "REPLACE" {
            "REPLACE INTO entries (stream_id, seq, ts_ms, kind, entry_jcs, prev_hash, hash) \
             VALUES ('system', 2, 0, 'forged', x'00', ?1, ?1)"
        } else {
            "INSERT OR REPLACE INTO entries (stream_id, seq, ts_ms, kind, entry_jcs, prev_hash, \
             hash) VALUES ('system', 2, 0, 'forged', x'00', ?1, ?1)"
        };
        let replace = sqlx::query(entry).bind(HASH.to_vec()).execute(p).await;
        assert_eq!(
            rejected(replace),
            "ledger entries are deleted only by retention purge",
            "{verb}"
        );
        let checkpoint: &'static str = if verb == "REPLACE" {
            "REPLACE INTO checkpoints (stream_id, seq, head_hash, checkpoint_jcs, signature, \
             key_id, ts_ms) VALUES ('system', 1, ?1, x'01', ?2, 'ed25519:00', 0)"
        } else {
            "INSERT OR REPLACE INTO checkpoints (stream_id, seq, head_hash, checkpoint_jcs, \
             signature, key_id, ts_ms) VALUES ('system', 1, ?1, x'01', ?2, 'ed25519:00', 0)"
        };
        let replace = sqlx::query(checkpoint)
            .bind(HASH.to_vec())
            .bind(vec![0_u8; 64])
            .execute(p)
            .await;
        assert_eq!(rejected(replace), "checkpoints are never deleted", "{verb}");
    }
    let kind: String = sqlx::query_scalar("SELECT kind FROM entries WHERE seq = 2")
        .fetch_one(p)
        .await
        .unwrap();
    assert_eq!(kind, "genesis");
    let jcs: Vec<u8> = sqlx::query_scalar("SELECT checkpoint_jcs FROM checkpoints WHERE seq = 1")
        .fetch_one(p)
        .await
        .unwrap();
    assert_eq!(jcs, [0]);
}

// contract: LED-002
#[tokio::test]
async fn led_002_upsert_cannot_rewrite() {
    let t = migrated(Db::Ledger).await;
    let p = &t.pool;
    seed_ledger(p).await;
    // UPSERT and UPDATE OR REPLACE go through the UPDATE triggers.
    let upsert = sqlx::query(
        "INSERT INTO entries (stream_id, seq, ts_ms, kind, entry_jcs, prev_hash, hash) \
         VALUES ('system', 2, 0, 'forged', x'00', ?1, ?1) ON CONFLICT DO UPDATE SET kind = 'forged'",
    )
    .bind(HASH.to_vec())
    .execute(p)
    .await;
    assert_eq!(rejected(upsert), "ledger entries are immutable");
    let update_or_replace = sqlx::query("UPDATE OR REPLACE entries SET seq = 2 WHERE seq = 1")
        .execute(p)
        .await;
    assert_eq!(rejected(update_or_replace), "ledger entries are immutable");
    let upsert = sqlx::query(
        "INSERT INTO checkpoints (stream_id, seq, head_hash, checkpoint_jcs, signature, key_id, \
         ts_ms) VALUES ('system', 1, ?1, x'01', ?2, 'ed25519:00', 0) \
         ON CONFLICT DO UPDATE SET checkpoint_jcs = x'01'",
    )
    .bind(HASH.to_vec())
    .bind(vec![0_u8; 64])
    .execute(p)
    .await;
    assert_eq!(rejected(upsert), "checkpoints are immutable");
    let update_or_replace = sqlx::query("UPDATE OR REPLACE checkpoints SET checkpoint_jcs = x'01'")
        .execute(p)
        .await;
    assert_eq!(rejected(update_or_replace), "checkpoints are immutable");
    let kind: String = sqlx::query_scalar("SELECT kind FROM entries WHERE seq = 2")
        .fetch_one(p)
        .await
        .unwrap();
    assert_eq!(kind, "genesis");
    let (seq, jcs): (i64, Vec<u8>) =
        sqlx::query_as("SELECT seq, checkpoint_jcs FROM checkpoints WHERE stream_id = 'system'")
            .fetch_one(p)
            .await
            .unwrap();
    assert_eq!((seq, jcs), (1, vec![0]));
}

// R107: signature and key lengths are pinned for ed25519 only, so a new signing
// algorithm needs no rebuild of the append-only `checkpoints`.
#[tokio::test]
async fn r107_ledger_algorithm_lengths() {
    let t = migrated(Db::Ledger).await;
    let p = &t.pool;
    let checkpoint = |seq: i64, key_id: &'static str, len: usize| {
        sqlx::query(
            "INSERT INTO checkpoints (stream_id, seq, head_hash, checkpoint_jcs, signature, \
             key_id, ts_ms) VALUES ('system', ?1, ?2, x'00', ?3, ?4, 0)",
        )
        .bind(seq)
        .bind(HASH.to_vec())
        .bind(vec![0_u8; len])
        .bind(key_id)
        .execute(p)
    };
    let bad = rejected(checkpoint(1, "ed25519:00", 72).await);
    assert!(
        bad.starts_with("CHECK constraint failed: substr(key_id, 1, 8)"),
        "{bad}"
    );
    checkpoint(1, "ed25519:00", 64).await.unwrap();
    checkpoint(2, "ecdsa-p256:00", 72).await.unwrap();

    let key = |key_id: &'static str, alg: &'static str, len: usize| {
        sqlx::query(
            "INSERT INTO ledger_keys (key_id, alg, public_key, introduced_seq) \
             VALUES (?1, ?2, ?3, 1)",
        )
        .bind(key_id)
        .bind(alg)
        .bind(vec![0_u8; len])
        .execute(p)
    };
    let bad = rejected(key("ed25519:01", "ed25519", 33).await);
    assert!(
        bad.starts_with("CHECK constraint failed: alg <> 'ed25519'"),
        "{bad}"
    );
    key("ed25519:02", "ed25519", 32).await.unwrap();
    key("ecdsa-p256:03", "ecdsa-p256", 65).await.unwrap();
}

#[path = "migrations/portable.rs"]
mod portable;
#[path = "migrations/state_vectors.rs"]
mod state_vectors;
