//! The reconciler's progress rules (OPS-012; coordinator decision `M08i3-reconciler B2`), over a
//! hand-moved clock. Nothing here needs a worker: a lease is opened by hand and steps are marked
//! the way the executor marks them.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use fort_core::TimestampMs;
use fort_testkit::TestClock;
use tokio::sync::Notify;

use super::{ReconcilerBeat, step, within};

const IDLE: Duration = Duration::from_mins(1);
const ALLOWANCE: Duration = Duration::from_mins(30);
const SEC: Duration = Duration::from_secs(1);
/// A second short of one allowance, and of the idle window.
const JUST_INSIDE: Duration = Duration::from_secs(1799);
const JUST_UNDER_IDLE: Duration = Duration::from_secs(59);

fn beat() -> (ReconcilerBeat, TestClock) {
    let clock = TestClock::new(TimestampMs(0));
    (ReconcilerBeat::new(Arc::new(clock.clone())), clock)
}

fn running() -> (ReconcilerBeat, TestClock) {
    let (b, c) = beat();
    b.set_running();
    (b, c)
}

/// A lease that stays open until the returned notify is told.
fn hold(b: &ReconcilerBeat) -> (Arc<Notify>, tokio::task::JoinHandle<()>) {
    let release = Arc::new(Notify::new());
    let (b, r) = (b.clone(), Arc::clone(&release));
    let task = tokio::spawn(async move { b.lease(r.notified()).await });
    (release, task)
}

/// Lets the spawned lease task run until it parks.
async fn settle() {
    for _ in 0..5 {
        tokio::task::yield_now().await;
    }
}

// contract: OPS-012
#[test]
fn heartbeat_reconciler_dead_workers() {
    let (b, clock) = running();
    clock.advance(JUST_UNDER_IDLE);
    assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()));
    clock.advance(2 * SEC);
    assert_eq!(b.check(IDLE, ALLOWANCE), Err("reconciler_workers"));
    b.idle_tick();
    assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()));
}

// contract: OPS-012
#[test]
fn heartbeat_reconciler_never_started_workers_are_stale() {
    // Running, but no worker ever ticked: the keep-alives must stop (a part that never started).
    let (b, clock) = beat();
    b.0.running.store(true, std::sync::atomic::Ordering::SeqCst);
    clock.advance(SEC);
    assert_eq!(b.check(IDLE, ALLOWANCE), Err("reconciler_workers"));
}

// contract: OPS-012
#[tokio::test]
async fn heartbeat_reconciler_lease_past_allowance_stops_pings() {
    let (b, clock) = running();
    let (release, task) = hold(&b);
    settle().await;
    clock.advance(JUST_INSIDE);
    assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()), "inside one allowance");
    clock.advance(2 * SEC);
    assert_eq!(b.check(IDLE, ALLOWANCE), Err("reconciler_lease"));
    // The lease ends: it is gone, and the workers' beat ticked.
    release.notify_one();
    task.await.unwrap();
    assert_eq!(b.oldest_idle(), None);
    assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()));
}

// contract: OPS-012
#[tokio::test]
async fn heartbeat_reconciler_long_loop_of_quick_steps() {
    // A project removal deleting 50 providers, each step quick: the lease lasts several
    // allowances and is never a stall.
    let (b, clock) = running();
    let outcome = b
        .lease(async {
            for _ in 0..50 {
                clock.advance(ALLOWANCE / 10);
                within(async {}).await;
                assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()));
            }
        })
        .await;
    let () = outcome;
}

// contract: OPS-012
#[tokio::test]
async fn heartbeat_reconciler_long_step_inside_allowance() {
    let (b, clock) = running();
    b.lease(async {
        clock.advance(JUST_INSIDE);
        assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()));
        step();
        clock.advance(JUST_INSIDE);
        assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()));
        clock.advance(2 * SEC);
        assert_eq!(b.check(IDLE, ALLOWANCE), Err("reconciler_lease"));
    })
    .await;
}

// contract: OPS-012
#[tokio::test]
async fn heartbeat_reconciler_two_workers_one_wedged() {
    // One worker idle, one wedged: stalled. An idle tick cannot mask the wedged lease either.
    let (b, clock) = running();
    let (release, task) = hold(&b);
    settle().await;
    clock.advance(ALLOWANCE + SEC);
    b.idle_tick();
    // A second lease that steps regularly does not hide the first.
    let busy = b
        .lease(async {
            step();
            b.check(IDLE, ALLOWANCE)
        })
        .await;
    assert_eq!(busy, Err("reconciler_lease"));
    release.notify_one();
    task.await.unwrap();
}

// contract: OPS-012
#[tokio::test]
async fn heartbeat_reconciler_status_polling_cannot_tick_leases() {
    // `step()` outside a lease (the status task, the start-up cleanup) is a no-op.
    let (b, clock) = running();
    let (release, task) = hold(&b);
    settle().await;
    clock.advance(ALLOWANCE + SEC);
    tokio::spawn(async {
        step();
        within(async {}).await;
    })
    .await
    .unwrap();
    assert_eq!(b.check(IDLE, ALLOWANCE), Err("reconciler_lease"));
    release.notify_one();
    task.await.unwrap();
}

// contract: OPS-012
#[test]
fn heartbeat_reconciler_waiting_for_runtime() {
    let (b, clock) = running();
    clock.advance(10 * ALLOWANCE);
    assert_eq!(b.check(IDLE, ALLOWANCE), Err("reconciler_workers"));
    b.set_waiting(true);
    assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()), "the runtime is down");
    b.set_waiting(false);
    assert_eq!(b.check(IDLE, ALLOWANCE), Err("reconciler_workers"));
}

// contract: OPS-012
#[tokio::test]
async fn heartbeat_reconciler_startup_cleanup_beyond_window() {
    // Before `spawn`, a cleanup of 20 steps of 10 s each (200 s in all) stays healthy; one
    // wedged step past the allowance stalls; the workers' beat is not consulted until running.
    let (b, clock) = beat();
    b.startup_scope(async {
        for _ in 0..20 {
            clock.advance(10 * SEC);
            within(async {}).await;
            assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()));
        }
    })
    .await;
    clock.advance(JUST_INSIDE);
    assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()));
    clock.advance(2 * SEC);
    assert_eq!(b.check(IDLE, ALLOWANCE), Err("reconciler_startup"));
    // A completed `adopt` page is progress too.
    b.startup_tick();
    assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()));
    b.set_running();
    assert_eq!(b.check(IDLE, ALLOWANCE), Ok(()));
}

/// Every `.rs` file under `dir` that is not a test file, with its text.
fn sources(dir: &std::path::Path, out: &mut Vec<(String, String)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
            continue;
        }
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.extension().is_some_and(|e| e == "rs") && !name.ends_with("_tests.rs") {
            out.push((name, std::fs::read_to_string(&path).unwrap()));
        }
    }
}

// contract: OPS-012 (every runtime or tool-host call a lease makes is one step)
#[test]
fn reconciler_runtime_calls_are_stepped() {
    // Calls whose future is built on one line and awaited, inside `within`, on the next.
    const AWAITED_NEXT_LINE: [&str; 2] = [
        "let read = cx.deps().runtime.get_agent(&sref);",
        "let read = cx.deps().runtime.policy_status(&sref);",
    ];
    // `watch` returns a stream and awaits nothing, and a watcher task holds no lease.
    const NOT_A_LEASE_CALL: [&str; 1] = ["let stream = deps.runtime.watch(&sref);"];
    let mut files = Vec::new();
    sources(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    let mut bare = Vec::new();
    for (name, text) in files {
        // The in-file test modules (`mod tests {`) are not lease paths.
        let text = text.split("#[cfg(test)]").next().unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            let call = [
                "deps.runtime.",
                "deps().runtime.",
                "deps.toolhost.",
                "deps().toolhost.",
            ]
            .iter()
            .any(|p| line.contains(p));
            // `within(` on this line, or opening the statement a few lines up (rustfmt wraps).
            let from = i.saturating_sub(3);
            let stepped = lines[from..=i].iter().any(|l| l.contains("within("))
                || AWAITED_NEXT_LINE.iter().any(|l| line.trim() == *l)
                || NOT_A_LEASE_CALL.iter().any(|l| line.trim() == *l);
            if call && !stepped {
                bare.push(format!("{name}: {}", line.trim()));
            }
        }
    }
    assert!(
        bare.is_empty(),
        "runtime or tool-host calls outside beat::within:\n{}",
        bare.join("\n")
    );
}
