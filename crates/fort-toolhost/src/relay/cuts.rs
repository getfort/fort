//! Cutting an agent's open calls when it is stopped (design/10 §3.8). The relay refuses a stopped
//! agent's new calls at step 9; this ends the ones already forwarded, instead of leaving a POST
//! to run for `max_request_secs` or an SSE stream for `max_sse_stream_secs` until the sandbox is
//! stopped (STP-006). Each admitted call holds its agent's [`CancellationToken`]; a stop
//! cancels the covered agents' tokens, and the send and the response pump both race theirs.
//!
//! **One queue, applied in order.** The stop switch's changes are read from one subscription,
//! under the same lock as the tokens, by the watcher and by every admission ([`Cuts::token`]
//! applies everything queued before it hands out a token). So a stop still queued when its
//! release lands is applied to the old token before a call admitted after the release gets its
//! own, and cannot cut it. A change sent after an admission's token reaches that token through
//! the watcher.
//!
//! **A stop already released is not enforced.** The switch puts a stop in effect, and only then
//! announces it, so an announcement can arrive after the stop was released and a new call
//! admitted. A `Stopped` change therefore cuts only the covered agents that are *still* stopped
//! when the relay applies it; a stop released before the relay learns of it cuts nothing, since
//! there is nothing left to enforce and the calls admitted since cannot be told from older ones.
//!
//! **Fail closed (ENF-011).** A lagged queue may have dropped a stop: every token is cut. A
//! closed queue, or a watcher that has ended, means no later stop would reach a call: every token
//! is cut and [`Cuts::token`] returns `None`, so no call is admitted.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use fort_core::approval::{StopChange, StopSwitch, StopTarget};
use fort_core::ids::AgentId;
use tokio::sync::broadcast::Receiver;
use tokio::sync::broadcast::error::{RecvError, TryRecvError};
use tokio_util::sync::CancellationToken;

struct State {
    tokens: HashMap<AgentId, CancellationToken>,
    rx: Receiver<StopChange>,
    stop: Arc<dyn StopSwitch>,
    dead: bool,
}

impl State {
    /// Applies every change queued so far, in order.
    fn drain(&mut self) {
        loop {
            match self.rx.try_recv() {
                Ok(StopChange::Stopped { target, .. }) => self.cut(target),
                Ok(StopChange::Released { .. }) => {}
                Err(TryRecvError::Empty) => return,
                // A change was dropped; it may have been a stop.
                Err(TryRecvError::Lagged(_)) => self.cut_all(),
                Err(TryRecvError::Closed) => {
                    self.end();
                    return;
                }
            }
        }
    }

    /// Cancels and forgets the tokens of the covered agents that are still stopped: a later call
    /// gets a fresh one. An agent whose stop has been released since keeps its calls.
    fn cut(&mut self, target: StopTarget) {
        let covered = |a: &AgentId| match target {
            StopTarget::Agent(t) => t == *a,
            StopTarget::All => true,
        };
        let stop = &self.stop;
        self.tokens.retain(|a, t| {
            let cut = covered(a) && stop.is_stopped(*a).is_some();
            if cut {
                t.cancel();
            }
            !cut
        });
    }

    fn cut_all(&mut self) {
        for (_, t) in self.tokens.drain() {
            t.cancel();
        }
    }

    /// Nothing will cut later: cut everything now and admit nothing more.
    fn end(&mut self) {
        self.cut_all();
        self.dead = true;
    }
}

struct Shared {
    state: Mutex<State>,
    /// Only wakes the watcher; the changes are read from `state.rx`.
    wake: Mutex<Option<Receiver<StopChange>>>,
}

/// The per-agent cut tokens of the relay.
#[derive(Clone)]
pub(crate) struct Cuts(Arc<Shared>);

impl Cuts {
    /// Subscribes to `stop` (twice: the queue that decides, and the watcher's wake-up), so no
    /// change after this point is missed.
    pub fn new(stop: Arc<dyn StopSwitch>) -> Self {
        Self::from_receivers(stop.subscribe(), stop.subscribe(), stop)
    }

    pub(crate) fn from_receivers(
        rx: Receiver<StopChange>,
        wake: Receiver<StopChange>,
        stop: Arc<dyn StopSwitch>,
    ) -> Self {
        Self(Arc::new(Shared {
            state: Mutex::new(State {
                tokens: HashMap::new(),
                rx,
                stop,
                dead: false,
            }),
            wake: Mutex::new(Some(wake)),
        }))
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The token a call of `a` holds until it ends, after applying every change queued so far.
    /// `None` once the relay can no longer cut (the queue closed or the watcher ended).
    pub fn token(&self, a: AgentId) -> Option<CancellationToken> {
        let mut s = self.lock();
        s.drain();
        if s.dead {
            return None;
        }
        Some(s.tokens.entry(a).or_default().clone())
    }

    /// Applies the switch's changes as they arrive, until `done` or until the queue closes; then
    /// cuts everything and refuses admissions. One watcher per `Cuts`: a second returns at once
    /// after doing the same.
    pub async fn watch(self, done: CancellationToken) {
        let wake = self
            .0
            .wake
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(mut wake) = wake {
            self.lock().drain();
            loop {
                tokio::select! {
                    () = done.cancelled() => break,
                    r = wake.recv() => {
                        self.lock().drain();
                        if matches!(r, Err(RecvError::Closed)) {
                            break;
                        }
                    }
                }
            }
        }
        let mut s = self.lock();
        s.drain();
        s.end();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use async_trait::async_trait;
    use fort_core::ActorRef;
    use fort_core::approval::{StopError, StopOutcome, StopReason, StopScope, StopVia};
    use fort_core::ids::StopId;
    use tokio::sync::broadcast;

    use super::*;

    fn agent(n: u128) -> AgentId {
        AgentId::from_ulid(ulid::Ulid(n))
    }

    fn stopped(target: StopTarget) -> StopChange {
        StopChange::Stopped {
            target,
            stop_id: StopId::from_ulid(ulid::Ulid(1)),
        }
    }

    /// Which agents are stopped right now; the changes are sent by the test.
    #[derive(Default)]
    struct Switch(Mutex<HashSet<AgentId>>);

    impl Switch {
        fn set(&self, agents: &[AgentId]) {
            *self.0.lock().unwrap() = agents.iter().copied().collect();
        }
    }

    #[async_trait]
    impl StopSwitch for Switch {
        async fn stop(
            &self,
            _: StopTarget,
            _: &ActorRef,
            _: StopVia,
            _: Option<&StopReason>,
        ) -> Result<StopOutcome, StopError> {
            Err(StopError::Internal)
        }
        async fn release(
            &self,
            _: StopTarget,
            _: &ActorRef,
            _: Option<&StopReason>,
        ) -> Result<u32, StopError> {
            Err(StopError::Internal)
        }
        fn is_stopped(&self, a: AgentId) -> Option<StopScope> {
            self.0
                .lock()
                .unwrap()
                .contains(&a)
                .then_some(StopScope::Agent(a))
        }
        fn subscribe(&self) -> broadcast::Receiver<StopChange> {
            broadcast::channel(1).1
        }
    }

    fn cuts(capacity: usize) -> (broadcast::Sender<StopChange>, Arc<Switch>, Cuts) {
        let (tx, rx) = broadcast::channel(capacity);
        let wake = tx.subscribe();
        let switch = Arc::new(Switch::default());
        (tx, switch.clone(), Cuts::from_receivers(rx, wake, switch))
    }

    // contract: STP-001
    #[test]
    fn cut_one_agent_only() {
        let (tx, switch, c) = cuts(8);
        let (a, b) = (c.token(agent(1)).unwrap(), c.token(agent(2)).unwrap());
        switch.set(&[agent(1)]);
        tx.send(stopped(StopTarget::Agent(agent(1)))).unwrap();
        // The next admission applies the change.
        let a2 = c.token(agent(1)).unwrap();
        assert!(a.is_cancelled() && !b.is_cancelled());
        assert!(
            !a2.is_cancelled(),
            "a call after the cut gets a fresh token"
        );
        switch.set(&[agent(1), agent(2), agent(3)]);
        tx.send(stopped(StopTarget::All)).unwrap();
        c.token(agent(3)).unwrap();
        assert!(b.is_cancelled() && a2.is_cancelled());
    }

    // contract: STP-001 (a stop already released when the relay learns of it cuts nothing: a
    // call admitted since the release cannot be told from an older one)
    #[test]
    fn a_stop_released_before_it_is_applied_cuts_nothing() {
        let (tx, switch, c) = cuts(8);
        let t = c.token(agent(1)).unwrap();
        switch.set(&[]);
        tx.send(stopped(StopTarget::Agent(agent(1)))).unwrap();
        tx.send(stopped(StopTarget::All)).unwrap();
        let again = c.token(agent(1)).unwrap();
        assert!(!t.is_cancelled() && !again.is_cancelled());
        // Only the agents still stopped are cut by a global announcement.
        let other = c.token(agent(2)).unwrap();
        switch.set(&[agent(2)]);
        tx.send(stopped(StopTarget::All)).unwrap();
        c.token(agent(3)).unwrap();
        assert!(other.is_cancelled() && !t.is_cancelled());
    }

    // contract: STP-001
    #[test]
    fn token_is_shared_until_it_is_cut() {
        let (_tx, _switch, c) = cuts(8);
        let first = c.token(agent(1)).unwrap();
        let again = c.token(agent(1)).unwrap();
        first.cancel();
        assert!(again.is_cancelled(), "one token per agent until it is cut");
    }

    // contract: ENF-011 (a change dropped by a full queue may have been a stop: cut everything)
    #[test]
    fn lagged_receiver_cuts_all() {
        let (tx, _switch, c) = cuts(1);
        let t = c.token(agent(1)).unwrap();
        for n in 5..8 {
            tx.send(stopped(StopTarget::Agent(agent(n)))).unwrap();
        }
        let after = c.token(agent(1)).unwrap();
        assert!(t.is_cancelled());
        assert!(
            !after.is_cancelled(),
            "the queue is alive, so new calls are admitted"
        );
    }

    // contract: ENF-011 (a queue that closes cuts everything and refuses admissions)
    #[test]
    fn closed_channel_cuts_all_and_latches() {
        let (tx, _switch, c) = cuts(8);
        let t = c.token(agent(1)).unwrap();
        drop(tx);
        assert!(c.token(agent(1)).is_none());
        assert!(t.is_cancelled());
        assert!(c.token(agent(2)).is_none(), "and it stays refused");
    }

    // contract: ENF-011 (a watcher that has ended cuts everything and refuses admissions)
    #[tokio::test]
    async fn an_ended_watcher_latches() {
        let (_tx, _switch, c) = cuts(8);
        let t = c.token(agent(1)).unwrap();
        let done = CancellationToken::new();
        done.cancel();
        c.clone().watch(done).await;
        assert!(t.is_cancelled());
        assert!(c.token(agent(1)).is_none());
    }
}
