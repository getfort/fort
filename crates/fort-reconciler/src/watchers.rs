//! Per-sandbox watchers (design/06 §3.8, §3.9): one task per live sandbox, started and stopped as
//! passes see its row. A snapshot whose phase, policy version, image or providers changed
//! enqueues the agent within half a second (an event push is not held behind the key's backoff
//! floor), so the next pass, which also detects drift, sees it (RTM-009, RTM-010). A lag means
//! the adapter reconnected to the gateway: the status counts a reconnect, the next listing republishes every
//! sandbox for adoption, and every key is looked at again. An end means the sandbox is gone or
//! the watch was refused; the next pass starts another unless it can never be watched.
//!
//! A watcher decides nothing and writes nothing: restriction is the enforcer's, which reads
//! every target itself.

use std::collections::HashMap;
use std::future::poll_fn;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_core::runtime::{BoxStream, RuntimeError, RuntimeEvent, SandboxPhase, SandboxRef};
use fort_core::{AgentId, SandboxId};
use fort_store::types::SandboxRecord;
use tokio_util::sync::CancellationToken;

use crate::queue::KeyedQueue;
use crate::{QueueKey, ReconcilerDeps};

/// What a snapshot is compared on: phase, policy version, image and providers.
type Seen = (SandboxPhase, u32, String, Vec<String>);

/// A real change asks for a pass this soon: the burst of snapshots one write makes is one pass,
/// and a change this process made itself (an update's version bump) does not start a pass on the
/// heels of the one that made it. It is not held behind the key's backoff floor.
const CHANGED: Duration = Duration::from_millis(500);
/// A lag or an end asks for a pass this soon, not at once: the adapter is reconnecting.
const SETTLE: Duration = Duration::from_secs(2);

struct Entry {
    agent: AgentId,
    /// Cancelled when the sandbox is no longer the agent's live one.
    token: Option<CancellationToken>,
    /// The runtime cannot watch it (`Ended{NotImplemented}`): never restarted.
    permanent: bool,
}

/// The longest wait before a refused watch is started again.
const MAX_REWATCH: Duration = Duration::from_mins(5);
/// A watch that stayed up this long before it ended starts a new streak: it was not refused.
const HEALTHY: Duration = Duration::from_secs(30);

/// The watcher tasks, by sandbox.
#[derive(Default)]
pub(crate) struct Watchers {
    tasks: Mutex<HashMap<SandboxId, Entry>>,
    /// Per sandbox, the ends in a row with no event between, and when the next watch may start:
    /// a watch the gateway keeps refusing is started again after a growing wait.
    ends: Mutex<HashMap<SandboxId, (u32, tokio::time::Instant)>>,
}

impl Watchers {
    fn lock(&self) -> MutexGuard<'_, HashMap<SandboxId, Entry>> {
        self.tasks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// After a pass of `agent`: a watcher for its live sandbox `sbx` (none if `None`), and none
    /// for any sandbox that is no longer its live one.
    pub(crate) fn ensure(
        self: &Arc<Self>,
        deps: &ReconcilerDeps,
        queue: &Arc<KeyedQueue>,
        agent: AgentId,
        sbx: Option<&SandboxRecord>,
    ) {
        let mut tasks = self.lock();
        tasks.retain(|id, e| {
            let keep = e.agent != agent || sbx.is_some_and(|s| &s.sandbox_id == id);
            if !keep && let Some(t) = &e.token {
                t.cancel();
            }
            keep
        });
        let Some(sbx) = sbx else { return };
        if tasks.contains_key(&sbx.sandbox_id) {
            return;
        }
        let waiting = self
            .ends
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&sbx.sandbox_id)
            .is_some_and(|(_, at)| tokio::time::Instant::now() < *at);
        if waiting {
            return;
        }
        let token = deps.cancel.child_token();
        tasks.insert(
            sbx.sandbox_id.clone(),
            Entry {
                agent,
                token: Some(token.clone()),
                permanent: false,
            },
        );
        drop(tasks);
        let sref = SandboxRef {
            workspace: sbx.workspace.clone(),
            name: sbx.name.clone(),
            id: Some(sbx.sandbox_id.clone()),
        };
        let stream = deps.runtime.watch(&sref);
        let task = Task {
            watchers: Arc::clone(self),
            deps: deps.clone(),
            queue: Arc::clone(queue),
            agent,
            sandbox: sbx.sandbox_id.clone(),
            recorded: sbx.policy_version,
        };
        deps.tasks.spawn(task.run(stream, token));
    }

    /// The stream ended: forget the task, so the next pass starts another, unless it can never
    /// be watched. Returns how many ends in a row this one is, and the wait before the next watch
    /// (2 s, doubling, at most five minutes).
    fn ended(&self, sbx: &SandboxId, permanent: bool, lasted: Duration) -> (u32, Duration) {
        let mut tasks = self.lock();
        if permanent {
            if let Some(e) = tasks.get_mut(sbx) {
                e.token = None;
                e.permanent = true;
            }
        } else {
            tasks.remove(sbx);
        }
        drop(tasks);
        let mut ends = self.ends.lock().unwrap_or_else(PoisonError::into_inner);
        if lasted >= HEALTHY {
            ends.remove(sbx);
        }
        let streak = ends.get(sbx).map_or(1, |(n, _)| n.saturating_add(1));
        let wait = SETTLE
            .saturating_mul(1_u32 << streak.saturating_sub(1).min(16))
            .min(MAX_REWATCH);
        ends.insert(sbx.clone(), (streak, tokio::time::Instant::now() + wait));
        (streak, wait)
    }
}

struct Task {
    watchers: Arc<Watchers>,
    deps: ReconcilerDeps,
    queue: Arc<KeyedQueue>,
    agent: AgentId,
    sandbox: SandboxId,
    /// The policy version the store recorded when the watch started.
    recorded: u64,
}

impl Task {
    /// A real change: the key is due soon, whatever its backoff floor. Not while a stop covers
    /// the agent: its sandbox is the enforcer's (it reads every target itself and stops a
    /// violation), and an ordinary pass planned beside a Stop in flight only issues a second
    /// Stop row it cannot submit. Releasing the stop enqueues the agent.
    fn change(&self) {
        if self.deps.stops.is_stopped(self.agent).is_some() {
            return;
        }
        let at = tokio::time::Instant::now() + CHANGED;
        self.queue.push(QueueKey::Agent(self.agent), at);
    }

    /// A lag or an end: due once the adapter has had a moment to reconnect.
    fn later(&self) {
        let at = tokio::time::Instant::now() + SETTLE;
        self.queue.push(QueueKey::Agent(self.agent), at);
    }

    /// The adapter reconnected to the gateway (one reconnect per debounce window): adoption
    /// looks at every sandbox again and every key is planned again.
    fn reconnected(&self) {
        if self.deps.status.reconnect_hint() {
            if let Some(e) = self.deps.control.enforcer() {
                e.request_relist();
            }
            crate::worker::enqueue_all(&self.deps, &self.queue, true);
        }
        self.later();
    }

    async fn run(self, mut stream: BoxStream<'static, RuntimeEvent>, token: CancellationToken) {
        let started = tokio::time::Instant::now();
        // The phase, policy version, image and providers last seen. A change of any asks for a
        // pass: an out-of-band policy, image or provider change leaves the sandbox Ready
        // (design/06 §3.9, RTM-010). The first snapshot does when its policy version is not the
        // one recorded; a snapshot of a write that changes none of them (a new resource version
        // only) needs no pass.
        let mut last: Option<Seen> = None;
        loop {
            let next = tokio::select! {
                () = token.cancelled() => return,
                ev = poll_fn(|cx| stream.as_mut().poll_next(cx)) => ev,
            };
            match next {
                Some(RuntimeEvent::Snapshot(obs)) => {
                    let seen = (
                        obs.phase,
                        obs.current_policy_version,
                        obs.image.clone(),
                        obs.providers.clone(),
                    );
                    let changed = match &last {
                        Some(prev) => *prev != seen,
                        None => u64::from(seen.1) != self.recorded,
                    };
                    if changed {
                        self.change();
                    }
                    last = Some(seen);
                }
                Some(RuntimeEvent::Platform { .. }) => {}
                Some(RuntimeEvent::Lagged) => self.reconnected(),
                Some(RuntimeEvent::Ended { error }) => {
                    let permanent = matches!(error, Some(RuntimeError::NotImplemented { .. }));
                    self.finish(permanent, started.elapsed());
                    return;
                }
                None => {
                    self.finish(false, started.elapsed());
                    return;
                }
            }
        }
    }

    /// The stream ended: the sandbox is gone, or the gateway refused the watch (the adapter
    /// reconnects by itself otherwise, yielding `Lagged`). Not a reconnect, so no reconnect hint
    /// (a sandbox's end is no gateway restart): forget the task, ask adoption for a fresh pass
    /// over every sandbox, as a lag does (design/06 §3.8, A8), and let the next pass decide.
    /// A watch the gateway keeps refusing is not a fresh cause each time: only the first end of
    /// a streak asks for the relist, and the next pass waits out a growing backoff.
    fn finish(&self, permanent: bool, lasted: Duration) {
        let (streak, wait) = self.watchers.ended(&self.sandbox, permanent, lasted);
        if streak == 1
            && let Some(e) = self.deps.control.enforcer()
        {
            e.request_relist();
        }
        let at = tokio::time::Instant::now() + wait;
        self.queue.push(QueueKey::Agent(self.agent), at);
    }
}
