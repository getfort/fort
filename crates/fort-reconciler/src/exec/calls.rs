//! What this process remembers about runtime calls (STP-006): the Stop calls in flight or just
//! returned, the `stop_id`s the stop switch announced (question 5, decided (a) on #156), and per
//! op the last call and its answer ([`OpCalls`]), which settlement reads.
//!
//! The private control invoker owns every Stop independently of a worker pass.
//! This module remembers call results; it grants no dispatch authority.
//!
//! The memory is lost with the process. Settlement then falls back to the op row: `created_at`
//! stands in for the last call, and an unknown answer is neither `Accepted` nor failed.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use fort_core::approval::{StopChange, StopTarget};
use fort_core::runtime::{OpId, RuntimeError, SandboxRef};
use fort_core::{AgentId, StopId, TimestampMs};
use tokio::time::Instant;

use super::ledger_events;
use crate::ReconcilerDeps;
use crate::queue::KeyedQueue;

/// How long after its call returned a Stop op still stands for the Stop: a planned Stop of the
/// same sandbox is dropped meanwhile (impl-plan "The plan after settlement").
pub(crate) const STOP_GRACE: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, Debug)]
enum Call {
    InFlight,
    Returned(Instant),
    /// A Start went to the sandbox after this Stop: whatever the Stop did is undone, so it no
    /// longer stands for a Stop, even if its response comes later.
    Void,
}

/// Stop ids, newest first by `seq`.
#[derive(Debug, Default)]
struct Ids {
    seq: u64,
    by_target: HashMap<StopTarget, (u64, StopId)>,
}

/// The stop calls and ids this process knows; shared by the workers and the dispatcher.
#[derive(Debug)]
pub(crate) struct StopState {
    /// Each Stop call by op, with the sandbox it targets (`workspace/name`).
    calls: Mutex<HashMap<OpId, (String, Call)>>,
    ids: Mutex<Ids>,
    /// Every op's last call and its answer.
    pub(crate) ops: OpCalls,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl StopState {
    pub(crate) fn new(_queue: Arc<KeyedQueue>) -> Self {
        Self {
            calls: Mutex::new(HashMap::new()),
            ids: Mutex::new(Ids::default()),
            ops: OpCalls::default(),
        }
    }

    /// The Stop call of `op` is in flight in this process.
    #[cfg(test)]
    pub(crate) fn in_flight(&self, op: OpId) -> bool {
        matches!(lock(&self.calls).get(&op), Some((_, Call::InFlight)))
    }

    /// The Stop call of `op` is in flight, or returned successfully less than [`STOP_GRACE`]
    /// ago.
    pub(crate) fn live(&self, op: OpId) -> bool {
        match lock(&self.calls).get(&op) {
            Some((_, Call::InFlight)) => true,
            Some((_, Call::Returned(at))) => at.elapsed() < STOP_GRACE,
            Some((_, Call::Void)) | None => false,
        }
    }

    pub(crate) fn started(&self, op: OpId, target: String) {
        let mut calls = lock(&self.calls);
        calls.retain(|_, (_, c)| match c {
            Call::InFlight => true,
            Call::Returned(at) => at.elapsed() < STOP_GRACE,
            Call::Void => false,
        });
        calls.insert(op, (target, Call::InFlight));
    }

    /// A failed call stands for nothing: the next planned Stop goes out. A call voided by a
    /// later Start stays void when its response arrives.
    pub(crate) fn returned(&self, op: OpId, ok: bool) {
        let mut calls = lock(&self.calls);
        match calls.get_mut(&op) {
            Some((_, Call::Void)) | None => {}
            Some((_, c)) if ok => *c = Call::Returned(Instant::now()),
            Some(_) => {
                calls.remove(&op);
            }
        }
    }

    /// A Start is about to go to `sandbox`: every earlier Stop call on it, in flight or just
    /// returned, stops standing for a Stop, so the next stop sends a fresh one (STP-006).
    pub(crate) fn void_stops_of(&self, sandbox: &SandboxRef) {
        let target = sandbox_key(sandbox);
        for (t, c) in lock(&self.calls).values_mut() {
            if *t == target {
                *c = Call::Void;
            }
        }
    }

    /// Remembers the id of a stop engaged, forgets it once released.
    pub(crate) fn note(&self, change: &StopChange) {
        let mut ids = lock(&self.ids);
        match *change {
            StopChange::Stopped { target, stop_id } => {
                ids.seq = ids.seq.saturating_add(1);
                let seq = ids.seq;
                ids.by_target.insert(target, (seq, stop_id));
            }
            StopChange::Released { target } => {
                ids.by_target.remove(&target);
            }
        }
    }

    /// Nonblocking event-cache identity for a fresh independent Stop. The existing
    /// generic intent remains the fallback when no id has been observed yet.
    pub(crate) fn cached_stop_id(&self, agent: AgentId) -> Option<StopId> {
        let ids = lock(&self.ids);
        [StopTarget::Agent(agent), StopTarget::All]
            .iter()
            .filter_map(|t| ids.by_target.get(t).copied())
            .max_by_key(|(seq, _)| *seq)
            .map(|(_, id)| id)
    }

    /// The `stop_id` of the stop covering `agent`: the newest announced (its own or `All`),
    /// else the newest active persisted one; `None` when neither is known.
    pub(crate) async fn stop_id(&self, deps: &ReconcilerDeps, agent: AgentId) -> Option<StopId> {
        let cached = {
            let ids = lock(&self.ids);
            [StopTarget::Agent(agent), StopTarget::All]
                .iter()
                .filter_map(|t| ids.by_target.get(t).copied())
                .max_by_key(|(seq, _)| *seq)
                .map(|(_, id)| id)
        };
        match cached {
            Some(id) => Some(id),
            None => ledger_events::stop_id(deps, agent).await,
        }
    }
}

/// What the last call of an op answered, as this process saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// Sent, not answered yet.
    InFlight,
    /// Done (for a delete: completed or already absent).
    Ok,
    /// A delete the runtime goes on with.
    Accepted,
    /// Failed, cancelled or lost.
    Failed,
    /// `PERMISSION_DENIED` or `UNAUTHENTICATED`.
    Denied,
}

impl Answer {
    /// The answer of a call that returned `r`.
    pub(crate) fn of<T>(r: &Result<T, RuntimeError>) -> Self {
        match r {
            Ok(_) => Self::Ok,
            Err(e) => Self::failed(e),
        }
    }

    /// The answer of a call that failed with `e`.
    pub(crate) fn failed(e: &RuntimeError) -> Self {
        match e {
            RuntimeError::Denied { .. } => Self::Denied,
            _ => Self::Failed,
        }
    }
}

/// One op's last call.
#[derive(Clone, Copy, Debug)]
struct OpCall {
    /// When it was sent (`deps.clock`).
    at: Option<TimestampMs>,
    answer: Answer,
    /// When it returned, for [`STOP_GRACE`].
    returned: Option<Instant>,
    /// Its `runtime_write_denied` is written.
    denied_reported: bool,
    /// When it was first seen unreplayable (a digest mismatch, a reused-id refusal, no longer
    /// wanted, an uncertain answer).
    unreplayable: Option<TimestampMs>,
    /// The runtime answered it with an unknown outcome (`Timeout`: OpenShell's
    /// `REQUEST_OUTCOME_UNCERTAIN`, SPA-620): settled by observation only, within the shorter
    /// window of an uncertain create.
    uncertain: bool,
}

impl Default for OpCall {
    fn default() -> Self {
        Self {
            at: None,
            answer: Answer::InFlight,
            returned: None,
            denied_reported: false,
            unreplayable: None,
            uncertain: false,
        }
    }
}

/// How many ops the memory keeps before it forgets the oldest answers.
const OP_CALLS_KEPT: usize = 4096;

/// Per op, the last call this process made and its answer; per sandbox, the fresh-op retries.
#[derive(Debug, Default)]
pub(crate) struct OpCalls {
    ops: Mutex<HashMap<OpId, OpCall>>,
    retries: Mutex<HashMap<String, u32>>,
}

impl OpCalls {
    fn with<R>(&self, op: OpId, f: impl FnOnce(&mut OpCall) -> R) -> R {
        let mut ops = lock(&self.ops);
        if ops.len() >= OP_CALLS_KEPT && !ops.contains_key(&op) {
            ops.retain(|_, c| c.answer == Answer::InFlight);
        }
        f(ops.entry(op).or_default())
    }

    fn get(&self, op: OpId) -> Option<OpCall> {
        lock(&self.ops).get(&op).copied()
    }

    /// `op` is sent now; its answer is unknown until [`OpCalls::answered`].
    pub(crate) fn called(&self, op: OpId, now: TimestampMs) {
        self.with(op, |c| {
            c.at = Some(now);
            c.answer = Answer::InFlight;
            c.returned = None;
        });
    }

    /// The call of `op` returned `answer`.
    pub(crate) fn answered(&self, op: OpId, answer: Answer) {
        self.with(op, |c| {
            c.answer = answer;
            c.returned = Some(Instant::now());
        });
    }

    /// A call of `op` in flight here until the guard is answered or dropped (a cancelled pass
    /// leaves `Failed`).
    pub(crate) fn call(&self, op: OpId, now: TimestampMs) -> CallGuard<'_> {
        self.called(op, now);
        CallGuard {
            calls: self,
            op,
            done: false,
        }
    }

    /// When `op` was last sent by this process.
    pub(crate) fn last_call(&self, op: OpId) -> Option<TimestampMs> {
        self.get(op).and_then(|c| c.at)
    }

    /// The last answer this process saw for `op`.
    pub(crate) fn answer(&self, op: OpId) -> Option<Answer> {
        self.get(op).filter(|c| c.at.is_some()).map(|c| c.answer)
    }

    /// `op`'s call is in flight, or returned successfully less than [`STOP_GRACE`] ago.
    pub(crate) fn live(&self, op: OpId) -> bool {
        match self.get(op) {
            Some(c) if c.at.is_some() && c.answer == Answer::InFlight => true,
            Some(c) if c.answer == Answer::Ok => {
                c.returned.is_some_and(|t| t.elapsed() < STOP_GRACE)
            }
            _ => false,
        }
    }

    /// `op`'s `runtime_write_denied` is not written yet.
    pub(crate) fn denial_unreported(&self, op: OpId) -> bool {
        !self.get(op).is_some_and(|c| c.denied_reported)
    }

    /// `op`'s `runtime_write_denied` is written.
    pub(crate) fn denial_reported(&self, op: OpId) {
        self.with(op, |c| c.denied_reported = true);
    }

    /// `op` can no longer be replayed from `now` on (kept from the first time it was seen).
    pub(crate) fn unreplayable(&self, op: OpId, now: TimestampMs) {
        self.with(op, |c| {
            c.unreplayable.get_or_insert(now);
        });
    }

    /// `op`'s outcome is unknown (SPA-620): it is unreplayable from `now` on, as a reused-id
    /// refusal makes it, and an absent create of it is given up sooner.
    pub(crate) fn uncertain(&self, op: OpId, now: TimestampMs) {
        self.with(op, |c| {
            c.unreplayable.get_or_insert(now);
            c.uncertain = true;
        });
    }

    /// `op` was answered with an unknown outcome in this process.
    pub(crate) fn seen_uncertain(&self, op: OpId) -> bool {
        self.get(op).is_some_and(|c| c.uncertain)
    }

    /// `op` was seen unreplayable before (a reused-id refusal makes it so).
    pub(crate) fn seen_unreplayable(&self, op: OpId) -> Option<TimestampMs> {
        self.get(op).and_then(|c| c.unreplayable)
    }

    /// The fresh-op retries of `sandbox` (`workspace/name`) so far.
    pub(crate) fn retries(&self, sandbox: &str) -> u32 {
        lock(&self.retries).get(sandbox).copied().unwrap_or(0)
    }

    /// One more fresh-op retry of `sandbox`.
    pub(crate) fn retried(&self, sandbox: &str) {
        let mut retries = lock(&self.retries);
        let n = retries.entry(sandbox.to_owned()).or_insert(0);
        *n = n.saturating_add(1);
    }
}

/// A call in flight; [`CallGuard::answer`] records how it ended, dropping it records `Failed`.
pub(crate) struct CallGuard<'c> {
    calls: &'c OpCalls,
    op: OpId,
    done: bool,
}

impl CallGuard<'_> {
    /// The call returned `answer`.
    pub(crate) fn answer(mut self, answer: Answer) {
        self.done = true;
        self.calls.answered(self.op, answer);
    }
}

impl Drop for CallGuard<'_> {
    fn drop(&mut self) {
        if !self.done {
            self.calls.answered(self.op, Answer::Failed);
        }
    }
}

/// The key of a sandbox in this process's memory: `workspace/name`.
pub(crate) fn sandbox_key(s: &SandboxRef) -> String {
    format!("{}/{}", s.workspace.as_str(), s.name.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fort_core::runtime::{SandboxName, WorkspaceRef};

    fn sandbox(name: &str) -> SandboxRef {
        SandboxRef {
            workspace: WorkspaceRef::new("proj").unwrap_or_else(|_| unreachable!()),
            name: SandboxName::new(name).unwrap_or_else(|_| unreachable!()),
            id: None,
        }
    }

    /// A Start voids the earlier Stop calls on its sandbox, in flight or just returned, and a
    /// late response does not revive them; other sandboxes keep theirs (STP-006).
    #[test]
    fn a_start_voids_earlier_stops_of_its_sandbox() {
        let state = StopState::new(Arc::new(KeyedQueue::default()));
        let (a, b, c) = (
            OpId::from_random([1; 16]),
            OpId::from_random([2; 16]),
            OpId::from_random([3; 16]),
        );
        state.started(a, sandbox_key(&sandbox("a1")));
        state.started(b, sandbox_key(&sandbox("a1")));
        state.returned(b, true);
        state.started(c, sandbox_key(&sandbox("a2")));
        assert!(state.in_flight(a) && state.live(b) && state.live(c));
        state.void_stops_of(&sandbox("a1"));
        assert!(!state.in_flight(a) && !state.live(a) && !state.live(b));
        state.returned(a, true);
        assert!(!state.live(a), "a late response stays void");
        assert!(state.in_flight(c), "another sandbox's Stop still stands");
    }
}
