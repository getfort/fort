use fort_core::TimestampMs;
use fort_core::runtime::ApplyId;
use fort_store::repos::ProbeRepo;
use ulid::Ulid;

use super::*;
use crate::probe::rows::build;
use crate::probe::template::{self, TemplateInputs};
use crate::probe::test_support::{FakeDeployer, RecRelay};
use crate::services::test_world::world;
use tokio_util::task::TaskTracker;

const IMAGE: &str = "ghcr.io/getfort/fort-probe@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

async fn setup() -> (crate::services::test_world::World, ProbeIds) {
    let w = world();
    let s = w.deps.services_handle().unwrap().0;
    let id = ApplyId::from_ulid(Ulid::generate());
    let files = template::files(&TemplateInputs {
        image: IMAGE,
        probe_id: &id.to_string(),
        plan_a: "QQ==",
        plan_b: "Qg==",
        escape: None,
    });
    let built = build(&s, files, id).await.unwrap();
    w.store.put_bundle(&built.stored).await.unwrap();
    let ids = w
        .store
        .create_rows(&built.rows, TimestampMs::from_millis(1))
        .await
        .unwrap();
    (w, ids)
}

const NOW: TimestampMs = TimestampMs::from_millis(5);
const LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

// contract: TRU-003
#[tokio::test]
async fn tru_003_probe_cleanup_keeps_rows_when_runtime_removal_fails() {
    let (w, ids) = setup().await;
    let (deployer, relay) = (
        std::sync::Arc::new(FakeDeployer::default()),
        RecRelay::default(),
    );
    *deployer.fail_remove.lock().unwrap() = 1;

    let c = finish(
        deployer.clone(),
        w.store.clone(),
        w.gate.as_ref(),
        &relay,
        &TaskTracker::new(),
        &ids,
        NOW,
        false,
        LIMIT,
    )
    .await;
    assert_eq!(
        c,
        Cleaned {
            clean: false,
            kept: false
        }
    );
    // Neither slot outlives the run, even though the removal failed.
    assert_eq!(*w.gate.probe_unloads.lock().unwrap(), 1);
    assert_eq!(*relay.unloads.lock().unwrap(), 1);
    // The rows stay live: the start-up cleanup still sees the run, and the next RunProbe would
    // answer probe_cleanup_pending.
    assert_eq!(w.store.leftovers().await.unwrap().len(), 1);

    // Later the removal succeeds and then the rows go.
    let c = finish(
        deployer.clone(),
        w.store.clone(),
        w.gate.as_ref(),
        &relay,
        &TaskTracker::new(),
        &ids,
        NOW,
        false,
        LIMIT,
    )
    .await;
    assert_eq!(
        c,
        Cleaned {
            clean: true,
            kept: false
        }
    );
    assert!(w.store.leftovers().await.unwrap().is_empty());
    assert_eq!(deployer.removes.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn keep_on_failure_touches_nothing() {
    let (w, ids) = setup().await;
    let (deployer, relay) = (
        std::sync::Arc::new(FakeDeployer::default()),
        RecRelay::default(),
    );
    let c = finish(
        deployer.clone(),
        w.store.clone(),
        w.gate.as_ref(),
        &relay,
        &TaskTracker::new(),
        &ids,
        NOW,
        true,
        LIMIT,
    )
    .await;
    assert_eq!(
        c,
        Cleaned {
            clean: true,
            kept: true
        }
    );
    assert!(deployer.removes.lock().unwrap().is_empty());
    assert_eq!(*w.gate.probe_unloads.lock().unwrap(), 0);
    assert_eq!(
        w.store.leftovers().await.unwrap().len(),
        1,
        "kept for inspection; the next start-up removes it"
    );
}

#[tokio::test]
async fn a_clean_run_removes_everything_in_order() {
    let (w, ids) = setup().await;
    let (deployer, relay) = (
        std::sync::Arc::new(FakeDeployer::default()),
        RecRelay::default(),
    );
    let c = finish(
        deployer.clone(),
        w.store.clone(),
        w.gate.as_ref(),
        &relay,
        &TaskTracker::new(),
        &ids,
        NOW,
        false,
        LIMIT,
    )
    .await;
    assert!(c.clean && !c.kept);
    assert_eq!(*w.gate.probe_unloads.lock().unwrap(), 1);
    assert_eq!(*relay.unloads.lock().unwrap(), 1);
    assert!(w.store.leftovers().await.unwrap().is_empty());
}

#[derive(Clone, Default)]
struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_failed_deploy_logs_its_reason_with_the_run() {
    // #211's VM run: every attempt `deploy_failed` and nothing in the journal said why.
    let log = Log::default();
    let w = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    let failed: Result<(), &str> = Err("tool host: image localhost/probe@sha256:ab not found");
    assert_eq!(logged(failed, "the probe deploy failed", &"run-7"), Err(()));
    assert_eq!(logged(Ok::<u8, &str>(1), "unused", &"run-8"), Ok(1));
    let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("the probe deploy failed"), "{text}");
    assert!(
        text.contains("run=run-7") && text.contains("image localhost/probe@sha256:ab not found"),
        "{text}"
    );
    assert!(!text.contains("run-8"), "a success logs nothing: {text}");
}

// contract: TRU-003
#[tokio::test]
async fn a_slow_removal_is_unclean_at_its_budget_and_finishes_later() {
    let (w, ids) = setup().await;
    let (deployer, relay) = (
        std::sync::Arc::new(FakeDeployer::default()),
        RecRelay::default(),
    );
    *deployer.remove_delay.lock().unwrap() = std::time::Duration::from_millis(400);
    let started = std::time::Instant::now();
    let c = finish(
        deployer.clone(),
        w.store.clone(),
        w.gate.as_ref(),
        &relay,
        &TaskTracker::new(),
        &ids,
        NOW,
        false,
        std::time::Duration::from_millis(100),
    )
    .await;
    // The cleanup returns at its limit, so the probe mutex is not held by a hung removal.
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    assert_eq!(
        c,
        Cleaned {
            clean: false,
            kept: false
        }
    );
    // Fail closed: the rows stay, so the start-up cleanup still sees the run.
    assert_eq!(w.store.leftovers().await.unwrap(), vec![ids.clone()]);
    assert_eq!(
        *relay.unloads.lock().unwrap(),
        1,
        "the slots are emptied anyway"
    );
    // The removal was never cancelled: it completes, and then the rows go.
    let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while !w.store.leftovers().await.unwrap().is_empty() && std::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(w.store.leftovers().await.unwrap().is_empty());
}
