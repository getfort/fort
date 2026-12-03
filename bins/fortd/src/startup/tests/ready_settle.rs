//! READY waits for the start-up task (M18d run 10): the reconciler running and the tool
//! containers adopted, so "ready" never means "not serving yet"; and it never waits for ever
//! (R97: start-up does not fail because the runtime or Docker is down).

use std::time::{Duration, Instant};

use fort_api::Readiness;
use fort_store::repos::ProbeRepo;
use fort_testkit::docker::DockerOp;
use fort_toolhost::container::DockerError;

use super::seed::{self, Seeded};
use super::support::{Install, logs, stop};

// contract: OPS-003 (READY only after the listeners are bound: still true, and it now also
// follows the reconciler's start and the tool adoption)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ready_follows_the_probe_cleanup_the_reconciler_and_the_adoption() {
    let install = Install::new().await;
    install.cycle().await;
    let s = Seeded::open(&install.path("data")).await;
    seed::probe_leftover(&s.store).await;
    s.close().await;
    let mark = logs().len();
    let running = install.start().await.unwrap();
    // `start` returns once READY=1 is out, so everything before it is already in the log.
    let this_run = logs().split_off(mark);
    let at = |needle: &str| {
        this_run
            .find(needle)
            .unwrap_or_else(|| panic!("`{needle}` was not logged: {this_run}"))
    };
    let (cleanup, reconciler, adopted, ready) = (
        at("probe cleanup finished"),
        at("reconciler started"),
        at("tool containers adopted"),
        at("fortd is ready"),
    );
    assert!(cleanup < reconciler, "the cleanup comes first (R97)");
    assert!(
        reconciler < ready,
        "READY went out before the reconciler started"
    );
    assert!(
        adopted < ready,
        "READY went out before the tool containers were adopted"
    );
    assert_eq!(*running.readiness.borrow(), Readiness::Ready);
    stop(running).await;
    let s = Seeded::open(&install.path("data")).await;
    assert!(s.store.leftovers().await.unwrap().is_empty());
    s.close().await;
}

// contract: OPS-003 (start-up never fails because of a down tool host: READY is sent after the
// bound, and the adoption keeps retrying behind it)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ready_goes_out_after_the_bound_when_adoption_cannot_finish() {
    let install = Install::new().await;
    install.cycle().await;
    install
        .docker
        .fail(DockerOp::ListContainers, DockerError::Unavailable);
    let mark = logs().len();
    let started = Instant::now();
    let opts = crate::startup::StartOptions {
        settle: Duration::from_millis(600),
        ..install.options()
    };
    let running = install.start_with(opts).await.unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(600),
        "READY did not wait for the adoption: {:?}",
        started.elapsed()
    );
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    let this_run = logs().split_off(mark);
    assert!(this_run.contains("not serving yet"), "{this_run}");
    assert!(!this_run.contains("tool containers adopted"), "{this_run}");
    stop(running).await;
}
