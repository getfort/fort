//! What the M05c test binaries share: the store under test ([`harness`]), the rows of other
//! cards' tables ([`seed`]), valid values ([`fixtures`]), and helpers that read the database
//! directly and inject failures between statements.
#![allow(dead_code, reason = "each test binary uses part of the shared support")]

pub mod fixtures;
pub mod harness;
pub mod seed;

use fort_core::ledger::LedgerDraft;
use fort_store::StoreError;
use sqlx::{Row, SqliteConnection};
use ulid::Ulid;

pub use self::harness::Harness;

/// Writes `draft` to `ledger_outbox` as a unit of work of another card would (the seeded
/// `create_user`), with an id above every existing one.
pub async fn outbox_row(
    conn: &mut SqliteConnection,
    draft: &LedgerDraft,
) -> Result<(), StoreError> {
    let io = |_| StoreError::Io;
    let max: Option<String> = sqlx::query_scalar("SELECT max(id) FROM ledger_outbox")
        .fetch_one(&mut *conn)
        .await
        .map_err(io)?;
    let ts = u64::try_from(draft.ts().as_millis()).unwrap_or(0);
    let mut id = Ulid::from_parts(ts, 1);
    if let Some(prev) = max.and_then(|m| Ulid::from_string(&m).ok())
        && id <= prev
    {
        id = prev.increment().map_err(|_| StoreError::Corrupt)?;
    }
    sqlx::query(
        "INSERT INTO ledger_outbox (id, stream_id, kind, payload_version, record_json, \
         created_at) VALUES (?, ?, ?, 1, ?, ?)",
    )
    .bind(id.to_string())
    .bind(draft.stream_id().as_str())
    .bind(draft.kind().as_str())
    .bind(serde_json::to_string(draft).map_err(|_| StoreError::Corrupt)?)
    .bind(draft.ts().as_millis())
    .execute(&mut *conn)
    .await
    .map_err(io)?;
    Ok(())
}

/// Every row of the tables a decision, a stop or a refusal writes, as text, read on the second
/// connection: what a restarted process would find on disk.
pub async fn dump(h: &Harness) -> Vec<String> {
    let mut out = Vec::new();
    for table in [
        "approvals",
        "approval_decisions",
        "grants",
        "step_up_challenges",
        "stops",
        "ledger_outbox",
    ] {
        // Table names come from the list above, never from input.
        let sql = format!("SELECT * FROM {table} ORDER BY 1");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
            .fetch_all(&h.raw)
            .await
            .expect("dump");
        for row in rows {
            let cols: Vec<String> = (0..row.len()).map(|i| cell(&row, i)).collect();
            out.push(format!("{table}: {}", cols.join("|")));
        }
    }
    let stopped = sqlx::query("SELECT id, stopped FROM agents ORDER BY id")
        .fetch_all(&h.raw)
        .await
        .expect("agents");
    out.extend(
        stopped
            .iter()
            .map(|r| format!("agents: {}|{}", cell(r, 0), cell(r, 1))),
    );
    out
}

fn cell(row: &sqlx::sqlite::SqliteRow, i: usize) -> String {
    if let Ok(v) = row.try_get::<Option<i64>, _>(i) {
        return format!("{v:?}");
    }
    if let Ok(v) = row.try_get::<Option<String>, _>(i) {
        return format!("{v:?}");
    }
    row.try_get::<Option<Vec<u8>>, _>(i)
        .map(|v| format!("{v:?}"))
        .unwrap_or_default()
}

/// The tables a unit of work writes, for [`arm_crash`].
const WRITTEN: &[&str] = &[
    "approvals",
    "approval_decisions",
    "grants",
    "step_up_challenges",
    "stops",
    "agents",
    "ledger_outbox",
];

/// Installs the fault injector: after `crash_at` is armed with `n`, the `n`-th row write (insert
/// or update) to any table a unit of work touches aborts its statement, so the store's
/// transaction fails at that point as if the process died there.
pub async fn install_crash(h: &Harness) {
    sqlx::query("CREATE TABLE crash_at (n INTEGER NOT NULL) STRICT")
        .execute(&h.raw)
        .await
        .expect("crash_at");
    sqlx::query("INSERT INTO crash_at (n) VALUES (0)")
        .execute(&h.raw)
        .await
        .expect("crash_at row");
    for table in WRITTEN {
        for op in ["INSERT", "UPDATE"] {
            let sql = format!(
                "CREATE TRIGGER crash_{table}_{op} AFTER {op} ON {table} \
                 WHEN (SELECT n FROM crash_at) > 0 BEGIN \
                 UPDATE crash_at SET n = n - 1; \
                 SELECT RAISE(ABORT, 'injected crash') WHERE (SELECT n FROM crash_at) = 0; \
                 END"
            );
            sqlx::query(sqlx::AssertSqlSafe(sql))
                .execute(&h.raw)
                .await
                .expect("trigger");
        }
    }
}

/// Arms the injector to fail the `n`-th row write from now (0 disarms it).
pub async fn arm_crash(h: &Harness, n: i64) {
    sqlx::query("UPDATE crash_at SET n = ?")
        .bind(n)
        .execute(&h.raw)
        .await
        .expect("arm");
}

/// The kinds of the undrained outbox rows, in id order.
pub async fn outbox_kinds(h: &Harness) -> Vec<String> {
    sqlx::query_scalar("SELECT kind FROM ledger_outbox ORDER BY id")
        .fetch_all(&h.raw)
        .await
        .expect("outbox kinds")
}
