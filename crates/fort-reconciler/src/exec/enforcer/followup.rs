//! Follow-up leases never own dispatch or the Runtime call lifetime.
use super::Enforcer;
use crate::control::lock;
use crate::{QueueKey, worker};
use std::sync::Arc;
use std::time::Duration;

impl Enforcer {
    pub(super) fn follow_up(self: &Arc<Self>, agent: fort_core::AgentId) {
        let mut follow = lock(&self.follow);
        let Some(shared) = self.shared() else {
            follow.insert(agent, true);
            return;
        };
        if let Some(again) = follow.get_mut(&agent) {
            *again = true;
            return;
        }
        follow.insert(agent, false);
        drop(follow);
        let actor = self.clone();
        self.deps.tasks.spawn(async move {
            loop {
                let lease = tokio::select! {
                    () = actor.control.cancel.cancelled() => { lock(&actor.follow).remove(&agent); return; },
                    lease = actor.queue.lease_now(QueueKey::Agent(agent)) => lease,
                };
                if let Some(lease) = lease { worker::run_lease(&shared, lease, Some(Duration::from_secs(2))).await; }
                let mut follow = lock(&actor.follow);
                if follow.get(&agent) == Some(&true) { follow.insert(agent, false); }
                else { follow.remove(&agent); return; }
            }
        });
    }
}
