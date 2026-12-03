//! Managed sandboxes whose labels cannot name an agent and a generation (A6, design/06 §3.10).
//!
//! Such a sandbox is a separate class from the named targets: nothing keyed by an agent (Switch,
//! Global, Ungoverned, holds, follow-ups) ever reads it. The only thing done to it is the orphan
//! quarantine, whose authority is the exact sandbox id, its workspace and name, and a digest of
//! the `fort.io/*` labels it had when it was first seen: a changed label set is another
//! identity, re-evaluated, never stopped under the old proof.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use fort_core::runtime::{AdoptedSandbox, ApplyId, SandboxObservation, SandboxRef};
use fort_core::{AgentId, SandboxId};
use fort_store::types::{StopContextV1, StopContextV2, StopOrigin, StopTargetIdentity};
use sha2::{Digest as _, Sha256};
use tokio::time::Instant;

use super::registry::Registry;

/// The agent of the in-memory bookkeeping view of an unnamed Stop. It is never stored, never
/// shown, never put in the registry's named targets: debt and job bookkeeping are keyed by
/// workspace and name, and everything keyed by an agent skips it.
#[allow(
    clippy::default_trait_access,
    reason = "the nil ULID; the ulid crate is not a dependency of this crate"
)]
pub(super) fn no_agent() -> AgentId {
    // The nil ULID.
    AgentId::from_ulid(Default::default())
}

/// SHA-256 over the sorted `fort.io/*` label pairs, length-prefixed.
pub(crate) fn labels_digest(labels: &BTreeMap<String, String>) -> [u8; 32] {
    let mut h = Sha256::new();
    for (k, v) in labels.iter().filter(|(k, _)| k.starts_with("fort.io/")) {
        for part in [k, v] {
            h.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_be_bytes());
            h.update(part.as_bytes());
        }
    }
    h.finalize().into()
}

/// The probe label in its one canonical text, when it is a valid run.
fn probe_of(labels: &BTreeMap<String, String>) -> Option<ApplyId> {
    labels.get("fort.io/probe").and_then(|p| p.parse().ok())
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of one target, each set by its own read or claim"
)]
#[derive(Debug)]
pub(super) struct UnnamedTarget {
    pub sandbox: SandboxRef,
    pub digest: [u8; 32],
    pub probe: Option<ApplyId>,
    /// An exact read proved the id, workspace, name and label digest.
    pub verified: bool,
    pub replaced: bool,
    pub reading: bool,
    pub next_read: Instant,
    pub saw_down: bool,
    /// The last answered read of the exact id found nothing: positively absent.
    pub absent: bool,
    /// Running reads of the exact id (Provisioning, Starting or Ready only).
    pub up_reads: u64,
    /// A quarantine Stop of this id is between its claim and its answer.
    pub dispatching: bool,
    /// The registry's number for this entry: a re-inserted identity starts its counters over.
    pub incarnation: u64,
}

impl UnnamedTarget {
    fn new(o: &SandboxObservation) -> Self {
        Self {
            sandbox: o.sandbox.clone(),
            digest: labels_digest(&o.labels),
            probe: probe_of(&o.labels),
            verified: false,
            replaced: false,
            reading: false,
            next_read: Instant::now(),
            saw_down: false,
            absent: false,
            up_reads: 0,
            dispatching: false,
            incarnation: 0,
        }
    }

    /// Managed by fortd, the exact id, workspace and name, and the same label digest.
    pub fn proves(&self, o: &SandboxObservation) -> bool {
        o.sandbox.id.is_some()
            && o.sandbox.id == self.sandbox.id
            && o.sandbox.workspace == self.sandbox.workspace
            && o.sandbox.name == self.sandbox.name
            && o.labels.get("fort.io/managed-by").map(String::as_str) == Some("fortd")
            && labels_digest(&o.labels) == self.digest
    }

    /// One bounded read of the exact id. A mismatch makes this identity unusable for good.
    pub fn observe(&mut self, answer: Result<Option<SandboxObservation>, ()>) {
        self.reading = false;
        self.next_read = Instant::now() + Duration::from_secs(1);
        match answer {
            Ok(None) => {
                self.saw_down = true;
                self.absent = true;
                self.verified = false;
            }
            Ok(Some(o)) if self.proves(&o) => {
                self.absent = false;
                self.verified = true;
                if matches!(
                    o.phase,
                    fort_core::runtime::SandboxPhase::Provisioning
                        | fort_core::runtime::SandboxPhase::Starting
                        | fort_core::runtime::SandboxPhase::Ready
                ) {
                    self.up_reads = self.up_reads.saturating_add(1);
                    self.saw_down = false;
                } else if !super::registry::up(o.phase) {
                    self.saw_down = true;
                }
            }
            // Another id under the name, or other labels: not this identity any more.
            Ok(Some(_)) => {
                self.absent = false;
                self.verified = false;
                self.replaced = true;
            }
            Err(()) => self.verified = false,
        }
    }

    /// The v2 context of a Stop of this target.
    pub fn context(
        &self,
        lifetime: fort_core::runtime::OpId,
        predecessor: Option<fort_core::runtime::OpId>,
        purpose: fort_store::types::NonWorkerStopPurpose,
    ) -> StopContextV2 {
        StopContextV2 {
            lifetime,
            target: fort_store::types::UnnamedStopTarget {
                sandbox: self.sandbox.clone(),
                labels_digest: self.digest,
                probe: self.probe,
            },
            owner: fort_store::types::StopOwner::NonWorker {
                purpose,
                predecessor,
            },
        }
    }
}

/// The in-memory view of a v2 context that the job, debt and recovery bookkeeping share with
/// the named ones: keyed by workspace and name, with the sentinel agent and no evidence.
pub(super) fn shadow(c: &StopContextV2) -> StopContextV1 {
    StopContextV1 {
        lifetime: c.lifetime,
        target: StopTargetIdentity {
            agent: no_agent(),
            generation: fort_core::Generation::FIRST,
            sandbox: c.target.sandbox.clone(),
            origin: StopOrigin::Discovered,
            probe: c.target.probe,
            agent_row: false,
        },
        owner: c.owner.clone(),
        evidence: None,
    }
}

/// The ids of the sandboxes of `labels` that are the unnamed class: managed by fortd, but not
/// naming an agent and a generation.
pub(super) fn is_unnamed(s: &AdoptedSandbox) -> bool {
    s.observation
        .labels
        .get("fort.io/managed-by")
        .map(String::as_str)
        == Some("fortd")
        && (s.agent.is_none() || s.generation.is_none())
        && s.observation.sandbox.id.is_some()
}

impl Registry {
    /// A discovered unnamed sandbox: registered as its own target (a changed label set is a new
    /// identity). If its agent label still parses, that agent is held like a named orphan's.
    pub(super) fn discover_unnamed(&mut self, s: &AdoptedSandbox) {
        let o = &s.observation;
        let Some(id) = o.sandbox.id.clone() else {
            return;
        };
        let fresh = UnnamedTarget::new(o);
        let same = self
            .unnamed
            .get(&id)
            .is_some_and(|t| t.digest == fresh.digest && !t.replaced);
        if !same {
            let mut fresh = fresh;
            fresh.incarnation = self.next_slot();
            self.unnamed.insert(id.clone(), fresh);
        }
        let Some(found) = super::discovery::DiscoveryId::of(o) else {
            return;
        };
        if !self.classified.contains(&found) {
            // Another identity of this sandbox: what was classified before no longer holds.
            self.classified.retain(|d| !d.same_sandbox(&found));
        }
        if let Some(agent) = s.agent
            && !self.classified.contains(&found)
        {
            self.unclassified.insert(found, agent);
            self.collisions.insert(agent);
        }
    }

    /// A named managed sandbox that could not take its name's slot (it is held by a replaced or
    /// another target, which stays as history): it is also registered by its exact id, as an
    /// unnamed target is, so it is verified and quarantined on its own (rule (a): another
    /// entry's history is never proof that this sandbox is gone).
    pub(super) fn shadow_displaced(&mut self, s: &AdoptedSandbox) {
        let o = &s.observation;
        let key = format!(
            "{}/{}",
            o.sandbox.workspace.as_str(),
            o.sandbox.name.as_str()
        );
        let owns = self
            .targets
            .get(&key)
            .is_some_and(|t| !t.replaced && t.identity.sandbox == o.sandbox);
        if !owns {
            self.discover_unnamed(s);
        }
    }

    /// Drops the unnamed (and shadowed) targets nothing needs any more: positively absent, no
    /// read or Stop of them in flight, no discovery of them waiting, no hold on them, and no
    /// Stop debt (`owed`) naming them. Otherwise each would be read once a second for the
    /// process lifetime.
    pub(super) fn prune_unnamed(&mut self, owed: &HashSet<SandboxId>) {
        let waiting: HashSet<SandboxId> = self
            .inbox
            .values()
            .filter_map(|s| s.observation.sandbox.id.clone())
            .collect();
        let held: HashSet<SandboxId> = self.unclassified.keys().map(|d| d.id.clone()).collect();
        let done = |id: &SandboxId, t: &UnnamedTarget| {
            t.absent
                && !t.reading
                && !t.dispatching
                && !waiting.contains(id)
                && !held.contains(id)
                && !owed.contains(id)
        };
        let gone: Vec<SandboxId> = self
            .unnamed
            .iter()
            .filter(|(id, t)| done(id, t))
            .map(|(id, _)| id.clone())
            .collect();
        for id in gone {
            self.unnamed.remove(&id);
            self.last_discovery.remove(&id);
        }
    }

    /// The unnamed target of this exact sandbox, by workspace, name and id.
    pub(super) fn unnamed_of(&self, s: &SandboxRef) -> Option<&UnnamedTarget> {
        s.id.as_ref()
            .and_then(|id: &SandboxId| self.unnamed.get(id))
            .filter(|t| t.sandbox == *s)
    }
}

/// Starts one bounded read of every unnamed target that is due and not being read.
pub(super) fn read_due(e: &std::sync::Arc<super::Enforcer>) {
    let now = Instant::now();
    // The debt snapshot is taken before, never under, the registry lock.
    let owed: HashSet<SandboxId> = crate::control::lock(&e.debt)
        .values()
        .filter_map(|c| c.target.sandbox.id.clone())
        .collect();
    let due: Vec<SandboxRef> = {
        let mut registry = crate::control::lock(&e.registry);
        registry.prune_unnamed(&owed);
        registry
            .unnamed
            .values_mut()
            .filter(|t| !t.replaced && !t.reading && now >= t.next_read)
            .map(|t| {
                t.reading = true;
                t.sandbox.clone()
            })
            .collect()
    };
    for sandbox in due {
        let actor = e.clone();
        e.deps.tasks.spawn(async move {
            let answer = tokio::time::timeout(
                super::READ_BUDGET,
                crate::beat::within(actor.deps.runtime.get_agent(&sandbox)),
            )
            .await;
            let answer = match answer {
                Ok(Ok(found)) => Ok(found),
                _ => Err(()),
            };
            if let Some(id) = &sandbox.id
                && let Some(t) = crate::control::lock(&actor.registry).unnamed.get_mut(id)
            {
                t.observe(answer);
            }
            actor.control.signal();
        });
    }
}

#[cfg(test)]
#[path = "unnamed_tests.rs"]
mod tests;
