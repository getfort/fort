//! How long READY waits for step 14's task (M18d run 10, R97).

use std::sync::Arc;
use std::time::Duration;

use fort_core::runtime::{Runtime, RuntimeError};
use fort_testkit::{FakeRuntime, RuntimeMethod, TestClock};
use tokio::sync::oneshot;

use super::settle;

fn runtime() -> Arc<FakeRuntime> {
    Arc::new(FakeRuntime::new(Arc::new(TestClock::new(
        fort_core::TimestampMs::from_millis(1_700_000_000_000),
    ))))
}

const LIMIT: Duration = Duration::from_mins(1);

async fn waited(settled: oneshot::Receiver<()>, rt: Arc<dyn Runtime>) -> Duration {
    let start = tokio::time::Instant::now();
    settle(settled, LIMIT, rt).await;
    start.elapsed()
}

// contract: OPS-003 (READY follows the start-up task once it has run)
#[tokio::test(start_paused = true)]
async fn ready_goes_out_as_soon_as_the_start_up_task_is_done() {
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(5)).await;
        let _ = tx.send(());
    });
    let took = waited(rx, runtime()).await;
    assert_eq!(took, Duration::from_secs(5));
    task.await.unwrap();
}

// contract: OPS-003 (the gateway starts only after READY: READY must not wait for a cleanup that
// waits for the gateway)
#[tokio::test(start_paused = true)]
async fn ready_does_not_wait_while_the_runtime_is_unreachable() {
    let rt = runtime();
    rt.fail_next(
        RuntimeMethod::Info,
        RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        },
        10_000,
    );
    let (_tx, rx) = oneshot::channel::<()>();
    let took = waited(rx, rt).await;
    assert!(took < Duration::from_secs(3), "{took:?}");
}

// contract: OPS-003 (start-up never fails: READY goes out after the bound)
#[tokio::test(start_paused = true)]
async fn ready_goes_out_after_the_bound_when_the_task_never_settles() {
    let (_tx, rx) = oneshot::channel::<()>();
    let took = waited(rx, runtime()).await;
    assert_eq!(took, LIMIT);
}
