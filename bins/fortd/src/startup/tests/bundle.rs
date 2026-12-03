//! Step 10 and step 14 with stored state: an older stored IR is `reapply_needed`, and the probe
//! cleanup runs, and never fails start-up, before the reconciler is spawned (TRU-003).

use std::time::Duration;

use fort_api::Readiness;
use fort_core::gate::GateRegistry;
use fort_store::repos::ProbeRepo;

use super::seed::{self, Seeded};
use super::support::{Install, logged, logs, stop};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn startup_reapply_needed_on_older_ir() {
    let install = Install::new().await;
    install.cycle().await;
    let s = Seeded::open(&install.path("data")).await;
    seed::activate(
        &s.store,
        5,
        seed::bundle(5, fort_core::policy_ir::IR_VERSION - 1),
    )
    .await;
    s.close().await;
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    assert_eq!(
        *running.readiness.borrow(),
        Readiness::NotReady("reapply_needed")
    );
    // Nothing was loaded, so the gate denies every call (FAIL_POLICY_UNLOADED).
    assert!(running.gate.active().is_none());
    assert!(
        logs().contains("change the policy source"),
        "the warn line names the repair"
    );
    stop(running).await;
}

// contract: TRU-003
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn probe_cleanup_before_reconciler() {
    let install = Install::new().await;
    install.cycle().await;
    let s = Seeded::open(&install.path("data")).await;
    seed::probe_leftover(&s.store).await;
    s.close().await;
    let mark = logs().len();
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    assert!(logged(mark, "reconciler started").await);
    let this_run = logs().split_off(mark);
    let cleanup = this_run
        .find("probe cleanup finished")
        .expect("the cleanup ran and was logged");
    assert!(this_run[cleanup..].contains("runs=1"), "{this_run}");
    let started = this_run.find("reconciler started").unwrap();
    assert!(
        cleanup < started,
        "the reconciler started before the cleanup returned"
    );
    // READY follows the reconciler's start (it used to precede it).
    let ready = this_run.find("fortd is ready").unwrap();
    assert!(
        started < ready,
        "READY went out before the reconciler started"
    );
    // The cleanup never fails start-up: fortd stays up and ready.
    assert_eq!(*running.readiness.borrow(), Readiness::Ready);
    stop(running).await;
    // The run it cleaned is gone with its rows.
    let s = Seeded::open(&install.path("data")).await;
    assert!(s.store.leftovers().await.unwrap().is_empty());
    s.close().await;
}
