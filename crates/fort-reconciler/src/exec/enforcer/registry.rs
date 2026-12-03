//! Target identity and issuance epochs. Readable replacements are never written;
//! discovery is retained independently of a future adopter or notification receiver.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;

use fort_core::runtime::{AdoptedSandbox, OpId, SandboxObservation, SandboxPhase};
use fort_core::{AgentId, SandboxId, StopId};
use tokio::time::Instant;

#[path = "verification.rs"]
mod verification;

#[path = "lifecycle.rs"]
mod lifecycle;
pub(super) use lifecycle::Candidate;

#[path = "probe_run.rs"]
mod probe_run;

use super::discovery::DiscoveryId;
use super::identity::{Identity, Origin, VerifiedIdentity, observed_common};

pub(super) fn up(phase: SandboxPhase) -> bool {
    !matches!(
        phase,
        SandboxPhase::Stopped
            | SandboxPhase::Stopping
            | SandboxPhase::Completed
            | SandboxPhase::Error
            | SandboxPhase::Deleting
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Cause {
    Switch(Option<StopId>),
    Global,
    Ungoverned,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VerificationKey {
    identity: VerifiedIdentity,
    /// The target's registry-unique insertion: a retired and re-registered identity
    /// restarts its epochs and serial, so without this an old owner would match a new one.
    slot: u64,
    pub episode: u64,
    pub observation: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Owner {
    pub key: VerificationKey,
    pub sequence: u64,
}

#[derive(Clone, Debug)]
pub(super) struct StopReceipt {
    pub op: OpId,
    pub owner: Owner,
    pub dispatched: bool,
    /// The exact current actor result was appended durably; never call authority.
    pub reported: bool,
}

/// Whether bootstrap still owes the first observed switch violation.
#[derive(Clone, Copy, Debug, Default)]
pub(super) enum BootSwitch {
    #[default]
    Inactive,
    Pending,
}
impl From<bool> for BootSwitch {
    fn from(pending: bool) -> Self {
        if pending {
            Self::Pending
        } else {
            Self::Inactive
        }
    }
}
impl BootSwitch {
    fn is_pending(self) -> bool {
        matches!(self, Self::Pending)
    }
}

#[allow(
    clippy::struct_excessive_bools,
    reason = "independent facts of one target, each set by its own read or claim"
)]
#[derive(Debug)]
pub(super) struct Target {
    pub identity: Identity,
    /// Registry-unique insertion number: a removed and re-added key never matches.
    pub(super) slot: u64,
    /// Checked change count since insertion; any change invalidates a retirement.
    revision: u64,
    pub episode: u64,
    pub observation: u64,
    serial: u64,
    pub cause: Option<Cause>,
    pub dispatching: Option<Owner>,
    pub reading: Option<Owner>,
    pub covered: bool,
    pub saw_down: bool,
    /// The last answered read of the exact target found nothing: positively absent.
    pub absent: bool,
    /// Fresh reads of the exact verified target that found it Provisioning, Starting or Ready.
    /// Never `Unknown` and never a phase that is merely not down: only these prove it is
    /// running. A non-worker Stop's retry needs one after its own baseline.
    pub up_reads: u64,
    verified_identity: Option<VerifiedIdentity>,
    pub proof: Option<VerificationKey>,
    pub replaced: bool,
    pub violation: Option<SandboxPhase>,
    pub boot_switch: BootSwitch,
    pub receipt: Option<StopReceipt>,
    pub next_stop: Instant,
    pub next_read: Instant,
    pub backoff: Duration,
}

impl Target {
    fn new(identity: Identity) -> Self {
        // A persisted ordinary map is prior bound ownership. A discovery/create
        // or probe run requires an actual matching labelled observation first.
        let verified_identity = (matches!(identity.origin, Origin::Mapped(_))
            && identity.probe.is_none()
            && identity.sandbox.workspace.as_str() != "fort-probe")
            .then(|| identity.proof_identity());
        Self {
            identity,
            slot: 0,
            revision: 0,
            episode: 0,
            observation: 0,
            serial: 0,
            cause: None,
            dispatching: None,
            reading: None,
            covered: false,
            saw_down: false,
            absent: false,
            up_reads: 0,
            verified_identity,
            proof: None,
            replaced: false,
            violation: None,
            boot_switch: BootSwitch::Inactive,
            receipt: None,
            next_stop: Instant::now(),
            next_read: Instant::now(),
            backoff: Duration::ZERO,
        }
    }
    fn refresh_identity(&mut self, identity: Identity) {
        self.touch();
        let prior_identity = self.identity.proof_identity();
        let prior_verified = self.verified();
        let prior_sandbox = self.identity.sandbox.clone();
        let prior_probe = self.identity.probe.clone();
        if identity.common.is_some() && (identity.agent_row || self.identity.common.is_none()) {
            self.identity.common = identity.common;
        }
        self.identity.agent_row |= identity.agent_row;
        self.identity.project = identity.project.or(self.identity.project);
        if identity.sandbox.id.is_some() {
            self.identity.sandbox.id = identity.sandbox.id;
            if !matches!(self.identity.origin, Origin::Mapped(_))
                || matches!(identity.origin, Origin::Mapped(_))
            {
                self.identity.origin = identity.origin;
            }
        }
        if identity.probe.is_some() && self.identity.probe != identity.probe {
            self.identity.probe = identity.probe;
            self.verified_identity = None;
        }
        // Every effective identity change invalidates the old read/task
        // ownership, even a same-id Discovered→Mapped promotion.
        if self.identity.proof_identity() != prior_identity {
            self.rearm();
        }
        // A Creating→Mapped provenance conversion may retain a proof
        // only for the already-verified exact id and unchanged probe.
        // A weaker refresh cannot verify a newly rebound run.
        if prior_verified
            && self.identity.sandbox == prior_sandbox
            && self.identity.probe == prior_probe
        {
            self.verified_identity = Some(self.identity.proof_identity());
        }
    }

    pub fn replace(&mut self) {
        self.touch();
        if !self.replaced {
            self.rearm();
        }
        self.replaced = true;
        self.verified_identity = None;
        self.proof = None;
        self.reading = None;
        self.dispatching = None;
    }

    pub fn rearm(&mut self) {
        self.touch();
        if let Some(next) = self.episode.checked_add(1) {
            self.episode = next;
            self.covered = false;
            self.dispatching = None;
            self.reading = None;
            self.proof = None;
            self.next_read = Instant::now();
            self.next_stop = Instant::now();
            self.backoff = Duration::ZERO;
        } else {
            self.replaced = true;
        }
    }
    pub fn returned(&mut self, receipt: &StopReceipt, ok: bool) {
        if self
            .receipt
            .as_ref()
            .is_none_or(|latest| latest.op != receipt.op || latest.owner != receipt.owner)
            || self.verification_key() != receipt.owner.key
        {
            return;
        }
        self.release_unsent(&receipt.owner);
        if ok {
            self.covered = true;
            self.backoff = Duration::ZERO;
        } else {
            self.covered = false;
            self.back_off();
        }
    }

    /// Only a matching observation or the accepted verified-target timeout grants
    /// this episode's proof. Other errors revoke any earlier authorization.
    pub fn finish_verification(
        &mut self,
        answer: Result<Option<SandboxObservation>, fort_core::runtime::RuntimeError>,
    ) {
        self.proof = None;
        match answer {
            Ok(observed) => {
                self.observe(observed.as_ref());
                if !self.replaced && self.verified() {
                    self.proof = Some(self.verification_key());
                }
            }
            Err(fort_core::runtime::RuntimeError::Timeout) if self.verified() && !self.replaced => {
                self.proof = Some(self.verification_key());
            }
            Err(_) => {}
        }
    }

    pub fn observe(&mut self, o: Option<&SandboxObservation>) {
        self.touch();
        match o {
            Some(o) if !self.identity.proves(o) => {
                self.replace();
            }
            Some(o) => {
                self.absent = false;
                if self.identity.common.is_none() {
                    self.identity.common = observed_common(o, self.identity.generation);
                }
                self.identity.sandbox.id.clone_from(&o.sandbox.id);
                self.verified_identity = Some(self.identity.proof_identity());
                if matches!(
                    o.phase,
                    SandboxPhase::Provisioning | SandboxPhase::Starting | SandboxPhase::Ready
                ) {
                    self.up_reads = self.up_reads.saturating_add(1);
                }
                if self.boot_switch.is_pending() && up(o.phase) {
                    self.violation = Some(o.phase);
                    self.boot_switch = BootSwitch::Inactive;
                }
                if !up(o.phase) {
                    self.saw_down = true;
                    self.covered = true;
                } else if self.saw_down || self.covered {
                    if let Some(next) = self.observation.checked_add(1) {
                        self.observation = next;
                    } else {
                        self.replaced = true;
                        return;
                    }
                    self.saw_down = false;
                    if matches!(self.cause, Some(Cause::Switch(_))) {
                        self.violation = Some(o.phase);
                    }
                    self.rearm();
                }
            }
            None => {
                self.absent = true;
                self.saw_down = true;
                self.covered = true;
            }
        }
    }
}

#[derive(Default, Debug)]
pub(super) struct Registry {
    pub targets: HashMap<String, Target>,
    pub collisions: HashSet<AgentId>,
    pub inbox: BTreeMap<u64, AdoptedSandbox>,
    pub(super) last_discovery: HashMap<SandboxId, AdoptedSandbox>,
    /// Discoveries that were acknowledged: the next listing of the same identity does not hold
    /// them again, but a relabelled one is another identity and is held and classified anew.
    pub(super) classified: HashSet<DiscoveryId>,
    /// Managed sandboxes whose labels name no agent and generation (A6).
    pub(super) unnamed: HashMap<SandboxId, super::unnamed::UnnamedTarget>,
    inbox_id: u64,
    slots: u64,
    pub overflow: bool,
    pub(super) probes: HashMap<AgentId, String>,
    /// Probe runs removed in this process, so a late registration cannot bring one back.
    ended: probe_run::Ended,
    /// Each hold is owned by the exact discovery that put it: a same-named replacement's or a
    /// relabelled identity's hold is never ended by an older discovery's acknowledgement.
    pub(super) unclassified: HashMap<DiscoveryId, AgentId>,
    hard_collisions: HashSet<AgentId>,
}

impl Registry {
    pub fn register(&mut self, mut identity: Identity) {
        if self.ended.refuses_identity(&identity) {
            return;
        }
        if let Some(run) = self.probes.get(&identity.agent) {
            // Repository run ownership is stronger than an old listing/map.
            identity.probe = Some(run.clone());
        }

        let key = identity.key();
        let mapped = matches!(identity.origin, Origin::Mapped(_));
        let matched = self.targets.get(&key).is_none_or(|t| {
            t.identity.agent == identity.agent
                && t.identity.generation == identity.generation
                && (t.identity.sandbox.id.is_none() || t.identity.sandbox.id == identity.sandbox.id)
        });
        if mapped
            && matched
            && let Some(id) = identity.sandbox.id.clone()
        {
            self.unclassified.retain(|d, _| d.key != key || d.id != id);
            self.recollide();
        }
        match self.targets.get_mut(&key) {
            Some(t)
                if t.identity.agent == identity.agent
                    && t.identity.generation == identity.generation =>
            {
                if t.identity.sandbox.id.is_some()
                    && identity.sandbox.id.is_some()
                    && t.identity.sandbox.id != identity.sandbox.id
                {
                    self.collisions.insert(identity.agent);
                    self.hard_collisions.insert(identity.agent);
                    t.replace();
                    return;
                }
                t.refresh_identity(identity);
            }
            Some(t) => {
                self.hard_collisions.insert(t.identity.agent);
                self.hard_collisions.insert(identity.agent);
                self.collisions.insert(t.identity.agent);
                self.collisions.insert(identity.agent);
                t.replace();
            }
            None => self.insert(key, identity),
        }
    }

    fn insert(&mut self, key: String, identity: Identity) {
        let mut target = Target::new(identity);
        target.slot = self.next_slot();
        self.targets.insert(key, target);
    }

    /// A new incarnation number, named or unnamed: a re-inserted target never shares the
    /// counters of the one it replaced. Exhausted, `0`: nothing can be told apart, so nothing
    /// retires (fail closed).
    pub(super) fn next_slot(&mut self) -> u64 {
        if let Some(next) = self.slots.checked_add(1) {
            self.slots = next;
            next
        } else {
            self.overflow = true;
            0
        }
    }

    /// A successful create/list response is an ownership observation only when
    /// all currently bound immutable fields match; metadata alone is not proof.
    pub fn register_observed(&mut self, identity: Identity, observed: &SandboxObservation) {
        let key = identity.key();
        self.register(identity);
        if let Some(target) = self.targets.get_mut(&key)
            && target.identity.proves(observed)
        {
            target.observe(Some(observed));
        }
    }

    #[allow(
        dead_code,
        reason = "the retained inbox acknowledgement seam precedes its M08e2 consumer"
    )]
    pub fn ack(&mut self, id: u64) {
        self.inbox.remove(&id);
    }

    /// Acknowledges `id` and ends the hold its listing put on the agent's creates: the sandbox is
    /// classified and harmless (a probe's, linked, or observed down and dealt with). A newer item
    /// for the same sandbox still in the inbox keeps the hold: that item's own acknowledgement
    /// decides. An orphan's item is acknowledged only once it is down, so a Stop that did not
    /// take effect is still retried.
    pub fn ack_release(&mut self, n: u64) {
        self.ack_item(n, true);
    }

    /// Acknowledges `id` as obsolete: fresh reads found its sandbox relabelled or replaced, and
    /// what is there now was published first. Its items and holds end as for a classification,
    /// but nothing is classified, so the identity is held again should it return.
    pub fn ack_obsolete(&mut self, n: u64) {
        self.ack_item(n, false);
    }

    /// Acknowledges a live probe run's discovery as [`Self::ack_obsolete`] does, and forgets its
    /// listing: the next listing republishes the same sandbox, so it is looked at again and a
    /// run that has ended is seen without waiting for a relist.
    pub fn ack_live(&mut self, n: u64) {
        let id = self
            .inbox
            .get(&n)
            .and_then(|s| s.observation.sandbox.id.clone());
        self.ack_item(n, false);
        if let Some(id) = id {
            self.last_discovery.remove(&id);
        }
    }

    /// Forgets the classification and the last listing of sandbox `id`, so its next listing is
    /// republished and classified again.
    pub fn forget_classification(&mut self, id: &SandboxId) {
        self.classified.retain(|d| d.id != *id);
        self.last_discovery.remove(id);
    }

    fn ack_item(&mut self, n: u64, classify: bool) {
        let Some(item) = self.inbox.remove(&n) else {
            return;
        };
        let Some(acked) = DiscoveryId::of(&item.observation) else {
            return;
        };
        // Handled from fresh reads: the older items of the same sandbox, whatever their labels,
        // are settled with it; only a newer one is still to be decided.
        let older = |m: u64, s: &AdoptedSandbox| {
            m < n && DiscoveryId::of(&s.observation).is_some_and(|d| d.same_sandbox(&acked))
        };
        self.inbox.retain(|m, s| !older(*m, s));
        if classify {
            // One classification per sandbox: its other identities are classified anew (two
            // listings acknowledged one after the other must not both stay classified).
            self.classified.retain(|d| !d.same_sandbox(&acked));
            self.classified.insert(acked.clone());
        }
        // Every hold of this sandbox ends except one a newer item still owns (a relabel or a
        // relist of it). Another sandbox's under the same name, another orphan's, and a hard
        // collision, stay.
        let pending: HashSet<DiscoveryId> = self
            .inbox
            .values()
            .filter_map(|s| DiscoveryId::of(&s.observation))
            .collect();
        self.unclassified
            .retain(|d, _| !d.same_sandbox(&acked) || pending.contains(d));
        self.recollide();
    }

    fn recollide(&mut self) {
        self.collisions = self
            .hard_collisions
            .iter()
            .copied()
            .chain(self.unclassified.values().copied())
            .collect();
    }

    /// The next listing republishes every item: a reconnect needs a fresh adoption pass although
    /// [`Self::discover`] skips a listing that has not changed (A8).
    pub fn request_relist(&mut self) {
        self.last_discovery.clear();
    }

    pub fn discover(&mut self, s: AdoptedSandbox) {
        let key = format!(
            "{}/{}",
            s.observation.sandbox.workspace.as_str(),
            s.observation.sandbox.name.as_str()
        );
        if let Some(target) = self.targets.get_mut(&key)
            && !target.identity.proves(&s.observation)
        {
            // A readable mismatch invalidates an older name proof even when the
            // new listing is unlabelled and cannot be promoted to an identity.
            target.replace();
        }
        let Some(identity) = Identity::discovered(&s) else {
            if super::unnamed::is_unnamed(&s) {
                self.discover_unnamed(&s);
                self.inbox_item(s);
            }
            return;
        };
        let Some(found) = DiscoveryId::of(&s.observation) else {
            return;
        };
        if !self.classified.contains(&found) {
            // Another identity of this sandbox: what was classified before no longer holds.
            self.classified.retain(|d| !d.same_sandbox(&found));
        }
        if !self.classified.contains(&found)
            && self
                .targets
                .get(&identity.key())
                .is_none_or(|t| !t.identity.agent_row)
        {
            self.unclassified.insert(found, identity.agent);
            self.collisions.insert(identity.agent);
        }
        self.register(identity);
        self.shadow_displaced(&s);
        self.inbox_item(s);
    }

    /// Keeps a new or changed listing in the retained inbox until its exact acknowledgement.
    fn inbox_item(&mut self, s: AdoptedSandbox) {
        let Some(id) = s.observation.sandbox.id.clone() else {
            return;
        };
        if self.last_discovery.get(&id) == Some(&s) {
            return;
        }
        let Some(next) = self.inbox_id.checked_add(1) else {
            self.overflow = true;
            return;
        };
        self.inbox_id = next;
        // The newest listing of a sandbox supersedes its older items (only the newest is ever
        // handled), so a discovery that stays unacknowledged holds one item, not one per change.
        // Acknowledging a dropped item then changes nothing: an ack never removes a newer one.
        self.inbox
            .retain(|_, old| old.observation.sandbox.id.as_ref() != Some(&id));
        self.last_discovery.insert(id, s.clone());
        self.inbox.insert(next, s);
    }
}

#[cfg(test)]
#[path = "registry_release_tests.rs"]
mod release_tests;
#[cfg(test)]
#[path = "registry_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "registry_slot_tests.rs"]
mod slot_tests;
