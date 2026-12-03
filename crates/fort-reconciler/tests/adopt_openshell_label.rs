//! Adoption across the OpenShell upgrade (M26a; RTM-003, RTM-008): a sandbox Fort created before
//! the `fort.io/openshell` label existed is still adopted, and the upgrade rule then takes it
//! down for a new generation on the pinned OpenShell.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

use std::sync::Arc;

use fort_core::runtime::OPENSHELL_VERSION_LABEL;
use fort_reconciler::Reconciler;
use fort_testkit::{FakeLedger, RuntimeMethod};

mod support;

use support::adopt_world::{RESYNC, restored, sandbox};
use support::exec::within;
use support::harness::World;

// contract: RTM-003 (a labelled sandbox from before M26a, with no `fort.io/openshell`, is
// adopted like any other; RTM-008 then stops and deletes it, never starting it)
#[tokio::test(start_paused = true)]
async fn rtm_003_adopts_sandbox_without_openshell_label() {
    let mut w = World::new();
    let ledger = FakeLedger::new();
    w.deps.ledger = Arc::new(ledger.clone());
    let a = w.agent().await;
    let annotations = restored(&w, a.id).await;
    let mut old = sandbox(a.id, &annotations);
    assert!(old.labels.remove(OPENSHELL_VERSION_LABEL).is_some());
    w.runtime.oob_add(old);
    let _h = Reconciler::spawn(w.deps.clone());
    let kinds = || -> Vec<&'static str> {
        ledger
            .records()
            .iter()
            .map(|r| r.body().kind().as_str())
            .collect()
    };
    within(RESYNC, "the pre-upgrade sandbox adopted", async || {
        kinds().contains(&"sandbox_adopted")
    })
    .await;
    // RTM-008: the upgrade rule takes the old sandbox down (this world makes no new create).
    let writes = |m: RuntimeMethod| {
        w.runtime
            .calls()
            .writes()
            .iter()
            .any(|c| c.method == m && c.target.ends_with("orphan1"))
    };
    within(
        RESYNC,
        "the pre-upgrade sandbox stopped and deleted",
        async || writes(RuntimeMethod::Stop) && writes(RuntimeMethod::Delete),
    )
    .await;
    assert!(kinds().contains(&"redeploy_requested"));
    assert!(
        !writes(RuntimeMethod::Start),
        "the old sandbox is never started"
    );
}
