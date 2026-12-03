//! The post-commit audit worker's beat (OPS-012) on its real loop.

#![allow(clippy::unwrap_used)]

use std::collections::HashMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::Heartbeat;
use fort_core::control_plane::{
    CommittedOp, ControlPlaneGuard, ControlPlaneOp, GuardDecision, RuntimePrincipal,
};
use tokio_util::sync::CancellationToken;

use super::{Event, channel, worker};
use crate::beats::tests::TokioClock;
use crate::interceptor::Stats;

/// Allows everything, and takes `committed()` at once.
struct Quick;

#[async_trait]
impl ControlPlaneGuard for Quick {
    async fn check(&self, _: ControlPlaneOp, _: RuntimePrincipal) -> GuardDecision {
        GuardDecision::Allow
    }
    async fn committed(&self, _: CommittedOp, _: RuntimePrincipal) {}
}

/// `committed()` blocks its thread until told, as a synchronous call into a wedged dependency.
struct Wedged(Arc<(Mutex<bool>, Condvar)>);

#[async_trait]
impl ControlPlaneGuard for Wedged {
    async fn check(&self, _: ControlPlaneOp, _: RuntimePrincipal) -> GuardDecision {
        GuardDecision::Allow
    }
    async fn committed(&self, _: CommittedOp, _: RuntimePrincipal) {
        let (open, cv) = &*self.0;
        let mut open = open.lock().unwrap();
        while !*open {
            open = cv.wait(open).unwrap();
        }
    }
}

/// Lets a [`Wedged`] guard go, on drop too (a failed assertion must not hang the runtime).
struct Release(Arc<(Mutex<bool>, Condvar)>);

impl Release {
    fn open(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
}

impl Drop for Release {
    fn drop(&mut self) {
        self.open();
    }
}

fn event() -> Event {
    // A method outside the audited twelve is `Unknown`: no response needed.
    Event {
        method: "Frobnicate".into(),
        principal: HashMap::new(),
        committed: None,
    }
}

// contract: OPS-012
#[tokio::test(start_paused = true)]
async fn heartbeat_audit_worker_idle_stays_fresh() {
    let beat = Heartbeat::with_clock(Arc::new(TokioClock::new()), false);
    let stats = Arc::new(Stats::default());
    let (_queue, rx) = channel(Arc::clone(&stats));
    let stop = CancellationToken::new();
    let task = tokio::spawn(worker(
        rx,
        Arc::new(Quick),
        Duration::from_millis(100),
        stats,
        (stop.clone(), beat.clone()),
    ));
    for _ in 0..120 {
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(beat.age() < Duration::from_secs(15), "{:?}", beat.age());
    }
    stop.cancel();
    task.abort();
}

// contract: OPS-012
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn heartbeat_audit_worker_blocked_recording_goes_stale() {
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let release = Release(Arc::clone(&gate));
    let beat = Heartbeat::ticking();
    let stats = Arc::new(Stats::default());
    let (queue, rx) = channel(Arc::clone(&stats));
    let stop = CancellationToken::new();
    let task = tokio::spawn(worker(
        rx,
        Arc::new(Wedged(gate)),
        Duration::from_millis(50),
        stats,
        (stop.clone(), beat.clone()),
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(beat.age() < Duration::from_millis(250), "idle and fresh");
    // One event whose recording blocks a thread; the socket handlers, which only queue, go on.
    queue.offer(event());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        beat.age() >= Duration::from_millis(350),
        "a worker stuck in a recording still read fresh: {:?}",
        beat.age()
    );
    // The recording ends: the worker is back in its loop and the beat is fresh again.
    release.open();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(beat.age() < Duration::from_millis(250), "{:?}", beat.age());
    stop.cancel();
    task.abort();
}
