//! What is left of the M01l skeleton checks: the handle enqueues and triggers, and the config
//! drift watcher fails closed. (The probe flows, deploy, remove and the start-up cleanup, are real
//! since M08e2c; their tests are `probe_*.rs`.)

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing,
    clippy::struct_excessive_bools,
    clippy::many_single_char_names
)]

use std::sync::Arc;

use fort_core::AgentId;
use fort_core::runtime::ReconcileTrigger;
use fort_reconciler::config_drift::{ConfigDriftDeps, ConfigDriftWatcher};
use fort_reconciler::{Handle, QueueKey, Reconciler, ReconcilerDeps};
use fort_testkit::FakeStore;

mod support;

fn deps() -> (ReconcilerDeps, Arc<FakeStore>) {
    let w = support::harness::World::new();
    (w.deps, w.store)
}

#[tokio::test]
async fn handle_enqueues_and_triggers() {
    let (deps, _) = deps();
    let handle: Handle = Reconciler::spawn(deps);
    handle.enqueue(QueueKey::Agent(AgentId::from_ulid(ulid::Ulid::from_parts(
        1, 9,
    ))));
    handle.enqueue_all();
    let trigger: &dyn ReconcileTrigger = &handle;
    trigger.enqueue(AgentId::from_ulid(ulid::Ulid::from_parts(1, 9)));
}

#[tokio::test]
async fn config_drift_watcher_missing_record_is_drift() {
    let (deps, _) = deps();
    let w = ConfigDriftWatcher::spawn(
        ConfigDriftDeps {
            install_record: "/nonexistent/fort/install.json".into(),
            ledger: deps.ledger.clone(),
            clock: deps.clock.clone(),
            interval: std::time::Duration::from_mins(1),
        },
        &deps.tasks,
        deps.cancel.clone(),
    )
    .unwrap();
    assert!(w.drifted(), "an unreadable install record fails closed");
    deps.cancel.cancel();
}
