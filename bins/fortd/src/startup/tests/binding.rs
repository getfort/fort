//! `state.db` is bound to its ledger (coordinator decision on #206, gate 3 round 10): an empty
//! or swapped `ledger.db` beside an install that already has evidence exits 78 instead of
//! starting a new chain silently. One test per branch of the rule.

use std::path::Path;

use fort_store::repos::MetaRepo;

use super::seed::Seeded;
use super::support::{Install, now};
use crate::startup::EX_CONFIG;

/// The ledger `state.db` names.
async fn bound(install: &Install) -> Option<fort_core::ledger::LedgerId> {
    let s = Seeded::open(&install.path("data")).await;
    let id = s.store.ledger_id().await.unwrap();
    s.close().await;
    id
}

fn remove_ledger(data: &Path) {
    for side in ["ledger.db", "ledger.db-wal", "ledger.db-shm"] {
        let _ = std::fs::remove_file(data.join(side));
    }
}

/// `state.db` (and an empty `ledger.db`) as only M08i1's store start-up leaves them: an
/// install id, no ledger binding.
async fn m08i1_stores(install: &Install) {
    let s = crate::wiring::store::open(
        &install.config(),
        now(),
        crate::wiring::store::Start::silent(),
    )
    .await
    .unwrap();
    s.state.close().await;
    s.ledger.close().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ledger_binding_first_start_binds_and_restart_matches() {
    // Unbound and both new: bound at the first start; a restart on the same ledger starts.
    let install = Install::new().await;
    install.cycle().await;
    let id = bound(&install)
        .await
        .expect("the first start binds state.db");
    install.cycle().await;
    assert_eq!(bound(&install).await, Some(id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ledger_binding_refuses_an_empty_ledger() {
    // Bound, and the opened ledger is empty: refused, and no new chain is started.
    let install = Install::new().await;
    install.cycle().await;
    let id = bound(&install).await;
    remove_ledger(&install.path("data"));
    assert_eq!(install.refused(install.options()).await.exit, EX_CONFIG);
    assert_eq!(bound(&install).await, id, "the binding changed");
    assert!(
        install.system().await.is_empty(),
        "a new evidence chain was written"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ledger_binding_refuses_another_ledger() {
    // Bound, and the opened ledger is another install's: refused.
    let (mine, theirs) = (Install::new().await, Install::new().await);
    mine.cycle().await;
    theirs.cycle().await;
    let data = mine.path("data");
    remove_ledger(&data);
    std::fs::copy(theirs.path("data/ledger.db"), data.join("ledger.db")).unwrap();
    // Their ledger is signed by their key: use it too, so only the binding can refuse.
    let key = mine.path("keys/ledger.ed25519");
    std::fs::copy(theirs.path("keys/ledger.ed25519"), &key).unwrap();
    assert_eq!(mine.refused(mine.options()).await.exit, EX_CONFIG);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ledger_binding_binds_an_existing_install_to_its_ledger() {
    // Unbound (an install M08i1's fortd opened), beside a ledger with entries: bound, starts.
    let (install, donor) = (Install::new().await, Install::new().await);
    donor.cycle().await;
    m08i1_stores(&install).await;
    let data = install.path("data");
    remove_ledger(&data);
    std::fs::copy(donor.path("data/ledger.db"), data.join("ledger.db")).unwrap();
    std::fs::copy(
        donor.path("keys/ledger.ed25519"),
        install.path("keys/ledger.ed25519"),
    )
    .unwrap();
    assert_eq!(bound(&install).await, None);
    install.cycle().await;
    assert!(
        bound(&install).await.is_some(),
        "the existing install was not bound"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ledger_binding_refuses_an_empty_ledger_beside_history() {
    // Unbound, an empty ledger, and a state.db that already holds history (a migration's
    // `schema_migrated` waiting in the outbox): refused, and the record stays waiting.
    let install = Install::new().await;
    let data = install.path("data");
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/state-v4.db");
    std::fs::copy(fixture, data.join("state.db")).unwrap();
    m08i1_stores(&install).await;
    assert_eq!(install.refused(install.options()).await.exit, EX_CONFIG);
    let s = Seeded::open(&data).await;
    let waiting = fort_store::repos::LedgerOutboxRepo::pending(&s.store, 10)
        .await
        .unwrap();
    s.close().await;
    assert_eq!(waiting.len(), 1, "the waiting record was lost");
}
