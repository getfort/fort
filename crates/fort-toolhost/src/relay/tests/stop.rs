//! The stop switch fake of the relay tests: stop state, a countdown, and a live change channel.

use std::sync::Mutex;

use async_trait::async_trait;
use fort_core::ActorRef;
use fort_core::approval::{
    StopChange, StopError, StopOutcome, StopReason, StopScope, StopSwitch, StopTarget, StopVia,
};
use fort_core::ids::AgentId;
use tokio::sync::broadcast;

/// The stop switch; `after = Some(n)` engages a global stop from the `n + 1`th check on. Its
/// changes go out on a live channel, as the real switch's do (`.2` is the sender; `close` drops it).
pub(in crate::relay) struct Stop(
    pub(in crate::relay) Mutex<Option<StopScope>>,
    pub(in crate::relay) Mutex<Option<u32>>,
    pub(in crate::relay) Mutex<Option<broadcast::Sender<StopChange>>>,
);

impl Default for Stop {
    fn default() -> Self {
        Self(
            Mutex::default(),
            Mutex::default(),
            Mutex::new(Some(broadcast::channel(64).0)),
        )
    }
}

impl Stop {
    fn send(&self, c: StopChange) {
        if let Some(tx) = self.2.lock().unwrap().as_ref() {
            let _ = tx.send(c);
        }
    }

    /// Engages a stop and announces it, as the real switch does (in effect first, then sent).
    pub(in crate::relay) fn engage(&self, scope: StopScope) {
        self.engage_unannounced(scope);
        self.announce(scope);
    }

    /// The stop is in effect, but its announcement has not been sent yet (the real switch puts
    /// a stop in effect, then does other work, then sends it).
    pub(in crate::relay) fn engage_unannounced(&self, scope: StopScope) {
        *self.0.lock().unwrap() = Some(scope);
    }

    /// Sends the announcement of a stop.
    pub(in crate::relay) fn announce(&self, scope: StopScope) {
        let target = match scope {
            StopScope::Agent(a) => StopTarget::Agent(a),
            StopScope::All => StopTarget::All,
        };
        let stop_id = fort_core::ids::StopId::from_ulid(ulid::Ulid(1));
        self.send(StopChange::Stopped { target, stop_id });
    }

    /// Releases the stop and announces it.
    pub(in crate::relay) fn release(&self) {
        let target = match self.0.lock().unwrap().take() {
            Some(StopScope::Agent(a)) => StopTarget::Agent(a),
            _ => StopTarget::All,
        };
        self.send(StopChange::Released { target });
    }

    /// The switch goes away: its channel closes.
    pub(in crate::relay) fn close(&self) {
        self.2.lock().unwrap().take();
    }
}

#[async_trait]
impl StopSwitch for Stop {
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
        if let Some(n) = self.1.lock().unwrap().as_mut() {
            if *n == 0 {
                return Some(StopScope::All);
            }
            *n -= 1;
        }
        let s = *self.0.lock().unwrap();
        s.filter(|s| matches!(s, StopScope::All) || *s == StopScope::Agent(a))
    }
    fn subscribe(&self) -> broadcast::Receiver<StopChange> {
        match self.2.lock().unwrap().as_ref() {
            Some(tx) => tx.subscribe(),
            None => broadcast::channel(1).1,
        }
    }
}
