//! The system stream's restriction edges (`runtime_connected`, `runtime_disconnected`,
//! `runtime_not_governed`, `global_policy_detected`, `global_policy_cleared`) are appended in
//! the order they were seen, retried until durable, bounded in size, and gate only the Stop
//! whose cause they report.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

mod support;

use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::StopScope;
use fort_core::ledger::LedgerRecord;
use fort_core::ledger::payload::EntryBody;
use fort_core::runtime::RuntimeError;
use fort_testkit::{FakeLedger, RuntimeMethod as M};
use support::exec::{ExecWorld, FIVE_S, within};
use support::harness::World;
use support::ledger_fault::LedgerFault;

/// The kinds on the ledger, in append order, for the five system edges only.
fn edge_kinds(ledger: &FakeLedger) -> Vec<&'static str> {
    ledger
        .records()
        .iter()
        .filter_map(|r| match r.body() {
            EntryBody::RuntimeConnected(_) => Some("connected"),
            EntryBody::RuntimeDisconnected(_) => Some("disconnected"),
            EntryBody::RuntimeNotGoverned(_) => Some("not_governed"),
            EntryBody::GlobalPolicyDetected(_) => Some("detected"),
            EntryBody::GlobalPolicyCleared(_) => Some("cleared"),
            _ => None,
        })
        .collect()
}

fn stuck_connected(inner: FakeLedger) -> Arc<LedgerFault> {
    let ledger = Arc::new(LedgerFault::new(inner, "runtime_connected"));
    ledger.fail(true);
    ledger
}

async fn drain_world(w: &World) {
    w.deps.cancel.cancel();
    w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, w.deps.tasks.wait())
        .await
        .unwrap();
}

#[tokio::test]
async fn rtm_010_global_status_edges_retry_in_order() {
    // contract: RTM-010
    let mut w = World::new();
    let ledger = stuck_connected(FakeLedger::new());
    w.deps.ledger = ledger.clone();
    w.deps.control.bootstrap(&w.deps).unwrap();
    within(FIVE_S, "the connection edge is tried", async || {
        !ledger.attempts().is_empty()
    })
    .await;
    let exact: LedgerRecord = ledger.attempts()[0].clone();
    w.runtime.oob_set_global_policy(true);
    assert!(w.deps.runtime.global_policy_active().await.unwrap());
    w.runtime.oob_set_global_policy(false);
    within(FIVE_S, "a fresh absence is observed", async || {
        w.deps.control.snapshot().global_policy_active == Some(false)
    })
    .await;
    assert!(
        edge_kinds(&ledger.inner).is_empty(),
        "nothing overtakes the failed first edge"
    );
    ledger.fail(false);
    within(FIVE_S, "the three edges, in order", async || {
        edge_kinds(&ledger.inner).len() == 3
    })
    .await;
    assert_eq!(
        edge_kinds(&ledger.inner),
        ["connected", "detected", "cleared"]
    );
    assert!(
        ledger.inner.records().contains(&exact),
        "the retry keeps the record, timestamp included"
    );
    assert!(ledger.attempts().iter().all(|rec| rec == &exact));
    drain_world(&w).await;
}

#[tokio::test]
async fn rtm_010_disconnect_and_reconnect_edges_follow_the_link() {
    // contract: RTM-010
    let mut w = World::new();
    let ledger = Arc::new(LedgerFault::new(FakeLedger::new(), "runtime_connected"));
    w.deps.ledger = ledger.clone();
    w.deps.control.bootstrap(&w.deps).unwrap();
    tokio::time::timeout(FIVE_S, w.deps.control.ready())
        .await
        .unwrap()
        .unwrap();
    within(FIVE_S, "the first connection edge", async || {
        edge_kinds(&ledger.inner) == ["connected"]
    })
    .await;
    w.runtime.fail_next(
        M::Info,
        RuntimeError::Unavailable {
            retry_after: Duration::from_secs(1),
        },
        1,
    );
    within(FIVE_S, "the link drops and returns", async || {
        edge_kinds(&ledger.inner) == ["connected", "disconnected", "connected"]
    })
    .await;
    drain_world(&w).await;
}

#[tokio::test]
async fn enf_011_stuck_status_edge_does_not_block_ready() {
    // contract: ENF-011
    let mut w = World::new();
    let ledger = stuck_connected(FakeLedger::new());
    w.deps.ledger = ledger.clone();
    w.deps.control.bootstrap(&w.deps).unwrap();
    tokio::time::timeout(FIVE_S, w.deps.control.ready())
        .await
        .expect("a connection edge is not a restriction edge")
        .unwrap();
    within(FIVE_S, "the edge keeps being tried", async || {
        !ledger.attempts().is_empty()
    })
    .await;
    assert!(edge_kinds(&ledger.inner).is_empty());
    drain_world(&w).await;
}

#[tokio::test]
async fn stp_006_stop_not_held_by_unrelated_status_edge() {
    // contract: STP-006
    let mut x = ExecWorld::new();
    let ledger = stuck_connected(x.ledger.clone());
    x.w.deps.ledger = ledger.clone();
    let (agents, _h) = x.running(&["worker"]).await;
    assert!(
        !ledger.attempts().is_empty(),
        "the connection edge is stuck"
    );
    x.stop(StopScope::Agent(agents[0].id), 71);
    within(FIVE_S, "the switch Stop is sent", async || {
        !x.runtime.entered(M::Stop).is_empty()
    })
    .await;
    assert!(edge_kinds(&x.ledger).is_empty());
    x.w.deps.cancel.cancel();
    x.w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, x.w.deps.tasks.wait())
        .await
        .unwrap();
}

#[tokio::test]
async fn enf_011_a_failing_status_edge_ahead_of_a_global_sighting() {
    // contract: ENF-011
    let mut x = ExecWorld::new();
    let ledger = stuck_connected(x.ledger.clone());
    x.w.deps.ledger = ledger.clone();
    let (_agents, _h) = x.running(&["worker"]).await;
    x.runtime.inner.oob_set_global_policy(true);
    assert!(x.w.deps.runtime.global_policy_active().await.unwrap());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        x.runtime.entered(M::Stop).is_empty(),
        "the sighting is not durable behind the failing edge, so no Stop leaves"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(10), x.w.deps.control.ready())
            .await
            .is_err()
    );
    ledger.fail(false);
    within(
        FIVE_S,
        "the Stop follows the durable sighting",
        async || !x.runtime.entered(M::Stop).is_empty(),
    )
    .await;
    assert_eq!(edge_kinds(&x.ledger), ["connected", "detected"]);
    x.w.deps.cancel.cancel();
    x.w.deps.tasks.close();
    tokio::time::timeout(FIVE_S, x.w.deps.tasks.wait())
        .await
        .unwrap();
}

#[tokio::test]
async fn enf_011_oversized_status_entry_reaches_the_ledger_bounded() {
    // contract: ENF-011
    use fort_core::runtime::Runtime;
    let mut w = World::new();
    let ledger = FakeLedger::new();
    w.deps.ledger = Arc::new(ledger.clone());
    let mut info = w.runtime.info().await.unwrap();
    info.governed = false;
    info.version = "v".repeat(100_000);
    info.missing = (0..1_000)
        .map(|i| format!("{i}{}", "m".repeat(500)))
        .collect();
    w.runtime.set_info(info);
    w.deps.control.bootstrap(&w.deps).unwrap();
    within(FIVE_S, "both entries are durable", async || {
        edge_kinds(&ledger) == ["connected", "not_governed"]
    })
    .await;
    for r in ledger.records() {
        match r.body() {
            EntryBody::RuntimeConnected(c) => assert!(c.gateway_version.len() <= 128),
            EntryBody::RuntimeNotGoverned(n) => {
                assert!(n.missing.len() <= 64 && n.missing.iter().all(|m| m.len() <= 128));
            }
            _ => {}
        }
    }
    drain_world(&w).await;
}
