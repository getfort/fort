//! Retirement of one historical mapped target. Only a completed exact absent read
//! of an ended (or missing) map row qualifies, and only while nothing holds it.
//! Discovery inbox data is independent and survives until its exact consumer ack.
use super::super::identity::Origin;
use super::{Registry, Target, VerificationKey};
use fort_core::runtime::SandboxRef;
use fort_core::{AgentId, Generation, SandboxId};
use fort_store::types::SandboxRecord;

/// The exact target state that one completed absent read left behind.
pub(in crate::exec::enforcer) struct Candidate {
    key: String,
    slot: u64,
    revision: u64,
    serial: u64,
    verification: VerificationKey,
    pub(in crate::exec::enforcer) id: SandboxId,
    pub(in crate::exec::enforcer) agent: AgentId,
    generation: Generation,
    pub(in crate::exec::enforcer) sandbox: SandboxRef,
}

impl Target {
    pub(super) fn touch(&mut self) {
        if let Some(next) = self.revision.checked_add(1) {
            self.revision = next;
        } else {
            // Fail closed: a wrapped revision could match a stale candidate.
            self.replaced = true;
        }
    }

    /// Idle, unrestricted and unreplaced; Creating/Discovered targets wait for promotion.
    fn idle_mapped(&self) -> Option<&SandboxId> {
        let Origin::Mapped(id) = &self.identity.origin else {
            return None;
        };
        (!self.replaced
            && self.cause.is_none()
            && self.reading.is_none()
            && self.dispatching.is_none()
            && self.identity.sandbox.id.as_ref() == Some(id))
        .then_some(id)
    }

    /// Captured right after this target's exact absent read completed.
    pub fn candidate(&self, key: &str) -> Option<Candidate> {
        let id = self.idle_mapped()?.clone();
        Some(Candidate {
            key: key.to_owned(),
            slot: self.slot,
            revision: self.revision,
            serial: self.serial,
            verification: self.verification_key(),
            id,
            agent: self.identity.agent,
            generation: self.identity.generation,
            sandbox: self.identity.sandbox.clone(),
        })
    }
}

impl Candidate {
    /// The exact original map row has positively ended, or no map row exists at all.
    /// A live or mismatched row retains the target.
    pub fn ended(&self, row: Option<&SandboxRecord>) -> bool {
        row.is_none_or(|r| {
            r.ended_at.is_some()
                && r.sandbox_id == self.id
                && r.agent_id == self.agent
                && r.generation == self.generation
                && r.workspace == self.sandbox.workspace
                && r.name == self.sandbox.name
        })
    }
}

impl Registry {
    /// Removes the target only if it is exactly the captured, still idle one. The
    /// caller holds this lock and has already checked the actor-level holds.
    pub fn retire(&mut self, c: &Candidate) -> bool {
        if self.overflow
            || self.collisions.contains(&c.agent)
            || self.hard_collisions.contains(&c.agent)
            || self.unclassified.keys().any(|d| d.key == c.key)
        {
            return false;
        }
        let unchanged = self.targets.get(&c.key).is_some_and(|t| {
            t.slot == c.slot
                && t.revision == c.revision
                && t.serial == c.serial
                && t.verification_key() == c.verification
                && t.idle_mapped() == Some(&c.id)
        });
        if unchanged {
            self.targets.remove(&c.key);
            // Its mapping ended: a later listing of the sandbox is classified anew, and is
            // republished although it did not change.
            self.classified.retain(|d| d.key != c.key || d.id != c.id);
            self.last_discovery.remove(&c.id);
        }
        unchanged
    }
}
