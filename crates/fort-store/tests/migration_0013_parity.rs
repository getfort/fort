//! The schema-13 backfill against the live commit path (SPA-636, Codex P0s on #441): the same
//! history, committed through `commit_apply`, then read again by the backfill, bars at least
//! everyone the live path bars, and exactly them when the stored diffs say exactly what changed.
#![allow(
    clippy::disallowed_methods,
    reason = "tests clear the live path's writes with plain SQL; ARC-010 governs store code"
)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions may fail loudly"
)]

#[path = "migrate/support.rs"]
mod support;

use std::collections::BTreeSet;
use std::sync::Arc;

use fort_core::AgentId;
use fort_core::runtime::ApplyId;
use fort_store::conformance::widening_history::{
    apply as nth, history, mixed, random, widen_x_again,
};
use fort_store::repos::{AgentRepo, BundleRepo};
use fort_store::sqlite::SqliteStore;
use support::*;

/// A fresh schema-13 store in its own directory.
async fn fresh(name: &str) -> (SqliteStore, Arc<SqliteDb>, PathBuf) {
    let dir = scratch(name);
    let state = Arc::new(state_at(&dir, 13).await);
    let ledger = SqliteDb::open(
        Db::Ledger,
        &dir.join("ledger.db"),
        &SqliteOptions::default(),
    )
    .await
    .unwrap();
    let store = SqliteStore::new(state.clone(), Arc::new(ledger)).unwrap();
    (store, state, dir)
}

/// Clears what the live path wrote and runs the backfill on the same rows, as an upgrade would.
async fn backfill(state: &SqliteDb, dir: &Path) {
    let pool = raw(&dir.join("state.db")).await;
    for sql in [
        "UPDATE agents SET widening_apply_id = NULL",
        "DELETE FROM agent_legacy_wideners",
        "DELETE FROM schema_meta WHERE key = 'agents_widening_apply_backfilled'",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    pool.close().await;
    let _ = migrate(state, &policy(dir, 5), NOW, &NoHooks)
        .await
        .unwrap();
}

async fn widener(store: &SqliteStore, a: AgentId) -> Option<ApplyId> {
    AgentRepo::get(store, a)
        .await
        .unwrap()
        .unwrap()
        .widening_apply_id
}

/// Every apply rule a' bars for `a`: its widener and the legacy ones.
async fn barred(store: &SqliteStore, a: AgentId) -> BTreeSet<ApplyId> {
    let mut all: BTreeSet<_> = store
        .legacy_wideners(a)
        .await
        .unwrap()
        .into_iter()
        .collect();
    all.extend(widener(store, a).await);
    all
}

// contract: APR-003 (Codex P0 on #441: the backfill gives each agent the widener the live commit
// path gave it for the same history, plus only the bars the stored diffs cannot rule out; a later
// live widening moves the bar and drops those; a proof-bearing apply that narrows an agent is its
// widener, as the live path records it (Codex P1, round 2))
#[tokio::test]
async fn migration_0013_backfill_matches_the_live_path() {
    let (store, state, dir) = fresh("m0013-parity").await;
    let (x, y) = history(&store).await.unwrap();
    let live = (widener(&store, x).await, widener(&store, y).await);
    assert_eq!(live, (Some(nth(1)), Some(nth(4))), "the live path");
    backfill(&state, &dir).await;
    assert_eq!(
        (widener(&store, x).await, widener(&store, y).await),
        live,
        "the backfill"
    );
    // Bob's project-level widening may have changed x: kept; y's last changer widened it.
    assert_eq!(store.legacy_wideners(x).await.unwrap(), vec![nth(2)]);
    assert_eq!(store.legacy_wideners(y).await.unwrap(), vec![]);
    widen_x_again(&store).await.unwrap();
    assert_eq!(widener(&store, x).await, Some(nth(5)));
    assert_eq!(
        store.legacy_wideners(x).await.unwrap(),
        vec![],
        "the bar moved"
    );
    mixed(&store).await.unwrap();
    let live = (widener(&store, x).await, widener(&store, y).await);
    assert_eq!(live, (Some(nth(6)), Some(nth(6))), "W2/N3 on the live path");
    backfill(&state, &dir).await;
    assert_eq!(
        (widener(&store, x).await, widener(&store, y).await),
        live,
        "W2/N3 backfilled"
    );
}

// contract: APR-003 (coordinator on #441: for any history, reorders the display diff omits and
// clocks that run backward included, the backfill bars at least everyone the live path bars, and
// names the live path's widener when every proof-bearing diff named every agent it changed)
#[tokio::test]
async fn migration_0013_backfill_never_bars_less_than_the_live_path() {
    let mut exact_runs = 0;
    for seed in 1..=48_u64 {
        let (store, state, dir) = fresh(&format!("m0013-random-{seed}")).await;
        let (agents, exact) = random(&store, seed).await.unwrap();
        let mut live = Vec::new();
        for a in &agents {
            live.push(widener(&store, *a).await);
        }
        backfill(&state, &dir).await;
        for (a, want) in agents.iter().zip(live) {
            let got = barred(&store, *a).await;
            if let Some(w) = want {
                assert!(
                    got.contains(&w),
                    "seed {seed}: {a} lost its widener {w}: {got:?}"
                );
            }
            if exact {
                assert_eq!(widener(&store, *a).await, want, "seed {seed}: {a}");
            }
        }
        exact_runs += usize::from(exact);
    }
    assert!(
        exact_runs > 5,
        "the generator covers exact histories ({exact_runs})"
    );
}
