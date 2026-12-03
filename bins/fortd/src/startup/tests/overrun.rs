//! A mutation that overruns the shutdown drain (`M08i2-drain 1a`): it commits its state change
//! and its ledger fact together or not at all, and a mutation sent after the drain started is
//! refused and writes nothing.

use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, EntryKind};
use fort_store::repos::{BundleRepo, LedgerOutboxRepo};
use toml::Value;

use super::api;
use super::seed::{self, Seeded};
use super::support::{Install, stop};

fn applied(system: &[EntryBody], hash: &fort_core::BundleHash) -> bool {
    system
        .iter()
        .any(|e| matches!(e, EntryBody::BundleApplied(b) if b.bundle_hash() == hash))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn overrun_mutation_commits_nothing_when_refused() {
    let mut install = Install::new().await;
    // No drain time at all: any apply still running at shutdown overruns it.
    let daemon = install
        .table
        .get_mut("daemon")
        .unwrap()
        .as_table_mut()
        .unwrap();
    daemon.insert("api_drain_timeout".into(), Value::String("0s".into()));
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let (first, first_hash) = seed::source("");
    let (late, late_hash) = seed::source("# sent after the drain started\n");
    let racing = tokio::spawn({
        let ch = ch.clone();
        async move { api::apply(&ch, first, "").await }
    });
    tokio::time::sleep(Duration::from_millis(2)).await;
    let stopping = tokio::spawn(stop(running));
    tokio::time::sleep(Duration::from_millis(20)).await;
    let refused = api::apply(&ch, late, "").await;
    stopping.await.unwrap();
    let _ = racing.await.unwrap();
    // The late apply was refused (UNAVAILABLE while draining, or no connection once closed).
    assert!(
        refused.is_err(),
        "an apply after the drain started was accepted"
    );
    let system = install.system().await;
    let s = Seeded::open(&install.path("data")).await;
    let active = BundleRepo::active(&s.store, &fort_core::OrgId::default())
        .await
        .unwrap();
    let waiting: Vec<EntryKind> = s
        .store
        .pending(100)
        .await
        .unwrap()
        .iter()
        .map(|i| i.draft.kind())
        .collect();
    s.close().await;
    let fact = applied(&system, &first_hash) || waiting.contains(&EntryKind::BundleApplied);
    match active.map(|a| a.bundle_hash) {
        // Committed: its fact is in the ledger, or still in the outbox for the next start.
        Some(h) => {
            assert_eq!(h, first_hash);
            assert!(fact, "a bundle committed without its bundle_applied fact");
        }
        // Not committed: no fact either.
        None => assert!(!fact, "a bundle_applied fact for a bundle never committed"),
    }
    assert!(
        !applied(&system, &late_hash),
        "the late apply wrote its fact"
    );
}
