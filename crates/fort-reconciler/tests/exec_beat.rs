//! What the watchdog reads from a real reconciler (OPS-012, coordinator decision
//! `M08i3-reconciler B2`): a worker wedged inside one runtime call is a stall after one
//! allowance, and an idle pool keeps ticking.

mod support;

use std::time::Duration;

use fort_reconciler::QueueKey;
use fort_testkit::RuntimeMethod as M;
use support::exec::ExecWorld;

const IDLE: Duration = Duration::from_mins(1);
const ALLOWANCE: Duration = Duration::from_mins(30);
const SEC: Duration = Duration::from_secs(1);
/// A second short of one allowance.
const JUST_INSIDE: Duration = Duration::from_secs(1799);

// contract: OPS-012
#[tokio::test]
async fn heartbeat_reconciler_worker_wedged_in_a_runtime_call() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["a0", "a1"]).await;
    let beat = h.beat();
    assert_eq!(beat.check(IDLE, ALLOWANCE), Ok(()));
    // A worker's pass hangs inside `Runtime.info`; the other worker, idle, cannot mask it.
    x.runtime.block(M::Info, None);
    h.enqueue(QueueKey::Agent(agents[1].id));
    x.held(M::Info, 1).await;
    x.advance(JUST_INSIDE);
    assert_eq!(beat.check(IDLE, ALLOWANCE), Ok(()), "inside one allowance");
    x.advance(2 * SEC);
    assert_eq!(beat.check(IDLE, ALLOWANCE), Err("reconciler_lease"));
}

// contract: OPS-012
#[tokio::test(start_paused = true)]
async fn heartbeat_reconciler_idle_workers_keep_ticking() {
    let x = ExecWorld::new();
    let (_agents, h) = x.running(&["a0"]).await;
    let beat = h.beat();
    // Eight minutes of nothing to do, a worker tick every 5 s of it.
    for _ in 0..96 {
        tokio::time::sleep(5 * SEC).await;
        x.advance(5 * SEC);
        assert_eq!(beat.check(IDLE, ALLOWANCE), Ok(()));
    }
    assert_eq!(beat.oldest_idle(), None);
}
