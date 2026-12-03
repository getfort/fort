//! The follower: turns the control's link and global-policy changes into what the rest of the
//! reconciler reacts to. It never polls the runtime (the control's reporter does, once a
//! second); it reads what that left.

use std::sync::Arc;
use std::time::Duration;

use super::quiet;
use crate::beat::ReconcilerBeat;
use crate::queue::KeyedQueue;
use crate::{ReconcilerDeps, worker};

/// Compared at least this often although nothing was signalled.
const TICK: Duration = Duration::from_secs(1);
/// How often the quiet exit is checked while degraded.
const QUIET_CHECK: Duration = Duration::from_secs(30);

pub(crate) fn start(deps: &ReconcilerDeps, queue: &Arc<KeyedQueue>, beat: &ReconcilerBeat) {
    let (deps, queue, beat) = (deps.clone(), Arc::clone(queue), beat.clone());
    deps.tasks.clone().spawn(async move {
        let mut changed = deps.control.subscribe();
        let mut counts = deps.control.link_counts();
        let mut global = deps.control.snapshot().global_policy_active;
        let mut tick = tokio::time::interval(TICK);
        let mut quiet = tokio::time::interval(QUIET_CHECK);
        loop {
            tokio::select! {
                () = deps.cancel.cancelled() => return,
                _ = changed.changed() => {}
                _ = tick.tick() => {}
                _ = quiet.tick() => quiet::check(&deps).await,
            }
            let snap = deps.control.snapshot();
            beat.set_waiting(!snap.connected);
            if snap.connected {
                deps.status.note_contact();
            }
            let now = deps.control.link_counts();
            if now.0 > counts.0
                && let Some(e) = deps.control.enforcer()
            {
                // The link came up: adoption looks at every sandbox again.
                e.request_relist();
            }
            if now.1 > counts.1 {
                // The link came back after a failure: row 17a's reference time, and every key
                // is looked at again.
                deps.status.note_reconnect();
                worker::enqueue_all(&deps, &queue, true);
            }
            counts = now;
            // A global policy that starts or stops changes what every agent may do.
            let flipped = (snap.global_policy_active == Some(true) && global != Some(true))
                || (global == Some(true) && snap.global_policy_active == Some(false));
            if flipped {
                worker::enqueue_all(&deps, &queue, false);
            }
            global = snap.global_policy_active;
        }
    });
}
