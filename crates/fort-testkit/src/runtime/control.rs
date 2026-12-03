//! The test's controls: scripted faults, latency, phases, inspection, and the out-of-band
//! changes an operator acting outside Fort would make (drift, RTM-009, RTM-010).

use std::collections::BTreeMap;
use std::time::Duration;

use fort_core::provider::ProviderName;
use fort_core::runtime::{
    PolicyLoadStatus, PolicyRevision, RuntimeError, RuntimeInfo, SandboxObservation, SandboxPhase,
    SandboxRef, WorkspaceRef,
};

use super::world::{Phase, Sandbox};
use super::{CallLog, FakeRuntime, RuntimeMethod};

impl FakeRuntime {
    /// The next `n` calls of `method` fail with `err` before changing anything.
    pub fn fail_next(&self, method: RuntimeMethod, err: RuntimeError, n: u32) {
        if n > 0 {
            self.world()
                .faults
                .insert((method, Phase::Before), (err, n));
        }
    }

    /// The next call of `method` fails with `first` and the one after it with `then`, with
    /// no chance for a retry in between to find the second failure missing.
    pub fn fail_then(&self, method: RuntimeMethod, first: RuntimeError, then: RuntimeError) {
        let mut world = self.world();
        world.faults.insert((method, Phase::Before), (first, 1));
        world.follow_ups.insert(method, then);
    }

    /// The next `n` writes of `method` are applied (and their op ids admitted), then fail with
    /// `err`: the answer is lost, as after a timeout or a crash (RTM-006). A replay of the op
    /// then returns the first answer.
    pub fn fail_after_apply(&self, method: RuntimeMethod, err: RuntimeError, n: u32) {
        if n > 0 {
            self.world().faults.insert((method, Phase::After), (err, n));
        }
    }

    /// Replaces the labels of an existing provider (a provider someone else made, say).
    pub fn set_provider_labels(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
        labels: BTreeMap<String, String>,
    ) {
        self.world()
            .provider_labels
            .insert((w.clone(), name.clone()), labels);
    }

    /// Every call waits `d` first (use with a paused tokio clock; never real sleeping).
    pub fn set_latency(&self, d: Duration) {
        self.world().latency = d;
    }

    /// What `info` reports from now on (RTM-007 tests).
    pub fn set_info(&self, info: RuntimeInfo) {
        self.world().info = info;
    }

    /// New sandboxes stay `Provisioning` for `n` ticks.
    pub fn set_ready_after(&self, n: u32) {
        self.world().ready_after = n;
    }

    /// One scripted step: each sandbox's next scripted phase counts down (see
    /// [`FakeRuntime::script_phases`]); without a script, a `Provisioning` sandbox moves one tick
    /// closer to `Ready`. Watchers see every change.
    pub fn tick(&self) {
        let mut w = self.world();
        for s in w.sandboxes.values_mut() {
            if let Some((phase, left)) = s.script.front_mut() {
                *left = left.saturating_sub(1);
                if *left == 0 {
                    let phase = *phase;
                    s.script.pop_front();
                    s.set_phase(phase);
                }
            } else if s.obs.phase == SandboxPhase::Provisioning {
                s.ticks_left = s.ticks_left.saturating_sub(1);
                if s.ticks_left == 0 {
                    s.set_phase(SandboxPhase::Ready);
                }
            }
        }
        w.publish();
    }

    /// Every call so far.
    pub fn calls(&self) -> CallLog {
        CallLog(self.world().calls.clone())
    }

    /// Every sandbox, by workspace and name.
    pub fn sandboxes(&self) -> Vec<SandboxObservation> {
        self.world()
            .sandboxes
            .values()
            .map(|s| s.obs.clone())
            .collect()
    }

    /// The credential variable names a provider was registered or rotated with (values are
    /// never kept, RTM-005).
    pub fn credential_names(&self, w: &WorkspaceRef, name: &ProviderName) -> Vec<String> {
        let key = (w.clone(), name.clone());
        self.world()
            .credential_names
            .get(&key)
            .cloned()
            .unwrap_or_default()
    }

    /// Out of band: someone loads a new policy revision with `hash` (drift, RTM-010).
    pub fn oob_update_policy(
        &self,
        s: &SandboxRef,
        hash: &str,
    ) -> Result<PolicyRevision, RuntimeError> {
        let mut w = self.world();
        let rev = w.sandbox(s)?.load(hash.to_owned());
        w.publish();
        Ok(rev)
    }

    /// Out of band: someone sets a new policy revision with `hash` that stays `Pending`, out of
    /// force, until the sandbox next starts and loads it.
    pub fn oob_queue_policy(
        &self,
        s: &SandboxRef,
        hash: &str,
    ) -> Result<PolicyRevision, RuntimeError> {
        let mut w = self.world();
        let rev = w.sandbox(s)?.queue(hash.to_owned());
        w.publish();
        Ok(rev)
    }

    /// Out of band: someone starts a stopped sandbox (RTM-009).
    pub fn oob_start(&self, s: &SandboxRef) -> Result<(), RuntimeError> {
        let mut w = self.world();
        w.sandbox(s)?.set_phase(SandboxPhase::Ready);
        w.publish();
        Ok(())
    }

    /// Out of band: a global policy is set or cleared (RTM-010).
    pub fn oob_set_global_policy(&self, on: bool) {
        self.world().global_policy = on;
    }

    /// From now on a policy update to a stopped sandbox stays `Pending`, out of force, until a
    /// start loads it (OpenShell: "`PENDING` until the supervisor loads it").
    pub fn defer_loads_while_stopped(&self, on: bool) {
        self.world().defer_stopped_loads = on;
    }

    /// Out of band: the sandbox under `s`'s name is replaced by another with `id` that is like it
    /// in every other way (labels, annotations, phase and policy revisions): a same-named
    /// replacement only its id tells apart.
    pub fn oob_replace_id(
        &self,
        s: &SandboxRef,
        id: fort_core::SandboxId,
    ) -> Result<(), RuntimeError> {
        let mut w = self.world();
        w.sandbox(s)?.obs.sandbox.id = Some(id);
        w.publish();
        Ok(())
    }

    /// Out of band: someone deletes the sandbox.
    pub fn oob_delete(&self, s: &SandboxRef) -> Result<(), RuntimeError> {
        let key = (s.workspace.clone(), s.name.clone());
        let mut w = self.world();
        let gone = w.sandboxes.remove(&key).map(|_| ());
        w.publish();
        gone.ok_or(RuntimeError::NotFound)
    }

    /// Out of band: a sandbox Fort did not create, labelled or not (adoption, RTM-003).
    pub fn oob_add(&self, obs: SandboxObservation) {
        let mut w = self.world();
        w.workspaces.insert(obs.sandbox.workspace.clone());
        let key = (obs.sandbox.workspace.clone(), obs.sandbox.name.clone());
        // Its policy as found: the reported revision, loaded, with a stand-in hash.
        let latest = PolicyRevision {
            version: obs.current_policy_version.max(1),
            policy_hash: "unknown".to_owned(),
            status: PolicyLoadStatus::Loaded,
        };
        let sbx = Sandbox {
            obs,
            revisions: vec![latest],
            ticks_left: 0,
            script: std::collections::VecDeque::new(),
        };
        w.sandboxes.insert(key, sbx);
    }
}
