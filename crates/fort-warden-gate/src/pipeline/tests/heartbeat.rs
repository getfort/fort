//! The gate executor's heartbeat (OPS-012, M08i3): an idle gate and a pending approval are
//! fresh; a decision wedged behind the shell's deadline is not.

use std::time::Duration;

use fort_core::gate::ToolCallGate as _;

use super::support::{Mode, SpyEngine, World, call, post};

/// The watchdog's limit for the gate executor.
const LIMIT: Duration = Duration::from_secs(15);

#[tokio::test]
async fn heartbeat_gate_idle_is_fresh() {
    let w = World::new().await;
    assert_eq!(w.gate.heartbeat().age(), Duration::ZERO);
    // A decision that finished leaves it fresh, however long ago.
    let list = call("list_deployments", "{}");
    assert_eq!(w.eval(post(1, &list)).await, "allow");
    w.clock.advance(Duration::from_mins(10));
    assert_eq!(w.gate.heartbeat().age(), Duration::ZERO);
}

#[tokio::test]
async fn heartbeat_gate_pending_approval_is_not_a_stall() {
    // An `ask` returns at once and the approval waits for a person outside any decision task,
    // so a long wait never reads as a stall.
    let w = World::new().await;
    let restart = call(
        "restart_deployment",
        r#"{"name":"api","namespace":"checkout"}"#,
    );
    assert_eq!(w.eval(post(1, &restart)).await, "ask");
    w.clock.advance(Duration::from_hours(1));
    assert_eq!(w.gate.heartbeat().age(), Duration::ZERO);
}

/// Releases a parked engine when dropped, so a failed assertion cannot leave the runtime
/// waiting for its blocking thread forever.
struct Unpark<'a>(&'a SpyEngine);

impl Drop for Unpark<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn heartbeat_gate_wedged_engine_stops_beat() {
    // An engine that never returns, behind the shell's deadline: the shell gives up (as
    // `middleware/service.rs` does, with `arc_fail_timeout`), but the decision task lives on,
    // so the beat's age grows past the limit; when the engine returns it is fresh again.
    let w = World::new().await;
    let _unpark = Unpark(&w.engine);
    *w.engine.mode.lock().unwrap() = Mode::Park;
    let r = post(1, &call("list_deployments", "{}"));
    let shell = tokio::time::timeout(Duration::from_millis(450), w.gate.evaluate(r)).await;
    assert!(shell.is_err(), "the shell's deadline cut the wait");
    // The engine is entered (its thread parked in it) before the clock moves.
    while w.engine_calls() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    w.clock.advance(LIMIT + Duration::from_secs(1));
    let age = w.gate.heartbeat().age();
    assert!(age > LIMIT, "{age:?}");
    w.engine.release();
    w.gate.drain_late().await;
    assert_eq!(w.gate.heartbeat().age(), Duration::ZERO);
}
