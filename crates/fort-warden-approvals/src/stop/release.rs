//! Release (design/03 §3.13 "Release"): written first, and out of the set only after it
//! commits, so a failed release leaves the target stopped.

use std::sync::Arc;

use fort_core::approval::{StopChange, StopError, StopReason, StopTarget};
use fort_core::ledger::Actor;
use fort_core::{ActorRef, AgentId, StopId};
use fort_store::error::StoreError;
use fort_store::types::ReleaseUnit;
use tokio::sync::{MutexGuard, OwnedMutexGuard};

use super::{Inner, ledger};

/// What a release holds while it writes: the stop it releases, the agents that stop covers,
/// their open barriers and `writes`.
struct Held<'a> {
    stop: StopId,
    agents: Vec<AgentId>,
    _barriers: Vec<OwnedMutexGuard<()>>,
    _writes: MutexGuard<'a, ()>,
}

impl Inner {
    /// A stop not yet written is engaged by the release: as in `stop`, no open may commit
    /// around it. The barriers are those of the stop being released, taken after it engaged;
    /// if another stop replaced it meanwhile, its covered agents are read again. `None` when
    /// `t` is not stopped.
    async fn hold(&self, t: StopTarget) -> Result<Option<Held<'_>>, StopError> {
        loop {
            let Some(stop) = self.current(t)? else {
                return Ok(None);
            };
            let agents = self.covered(t);
            let barriers = self.barriers(&agents).await;
            let writes = self.writes.lock().await;
            if self.current(t)? == Some(stop) {
                return Ok(Some(Held {
                    stop,
                    agents,
                    _barriers: barriers,
                    _writes: writes,
                }));
            }
        }
    }

    /// [`super::Stops`]' `release`, run in its own task.
    pub(super) async fn release(
        self: &Arc<Self>,
        t: StopTarget,
        by: &ActorRef,
        reason: Option<&StopReason>,
    ) -> Result<u32, StopError> {
        let actor = ledger::actor(by, None).ok_or(StopError::Internal)?;
        let Some(held) = self.hold(t).await? else {
            return Ok(0);
        };
        let (ours, agents) = (held.stop, &held.agents);
        // The store's own row if the write adopted one (see `persist`).
        let id = match self.persist(ours).await {
            Ok(written) => written.map_or(ours, |(id, _)| id),
            Err(e) => {
                tracing::warn!(stop = %ours, error = %e, "release refused: stop not persisted");
                return Err(StopError::Internal);
            }
        };
        self.write_release(id, t, by, actor, reason).await?;
        self.remove(t, id);
        let _ = self.changes.send(StopChange::Released { target: t });
        self.kick(t, agents);
        Ok(1)
    }

    /// Writes the release of stop `id`; the target stays stopped when it fails.
    async fn write_release(
        &self,
        id: StopId,
        t: StopTarget,
        by: &ActorRef,
        actor: Actor,
        reason: Option<&StopReason>,
    ) -> Result<(), StopError> {
        let now = self.deps.clock.now();
        let draft = ledger::released(id, t, actor, reason, now).ok_or(StopError::Internal)?;
        let unit = ReleaseUnit {
            stop_id: id,
            released_by: by.clone(),
            released_at: now,
            outbox: vec![draft],
        };
        match self.deps.stop_repo.release(&unit).await {
            // `Conflict`: an earlier release committed although it reported a failure.
            Ok(()) | Err(StoreError::Conflict) => Ok(()),
            Err(e) => {
                tracing::warn!(stop = %id, error = %e, "release not persisted; still stopped");
                Err(StopError::Internal)
            }
        }
    }
}
