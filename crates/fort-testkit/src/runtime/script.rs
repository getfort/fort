//! Scripted phases, crashes, error conditions and drift (M08a): what the reconciler's tests
//! need beyond `tick` and the `oob_*` helpers (design/06 §7.1, V24, V33–V35, RTM-010). Every
//! change reaches open watches.

use fort_core::runtime::{
    Condition, PolicyLoadStatus, RuntimeError, RuntimeEvent, SandboxPhase, SandboxRef,
};

use super::FakeRuntime;
use super::world::Sandbox;

impl FakeRuntime {
    fn change(&self, s: &SandboxRef, f: impl FnOnce(&mut Sandbox)) -> Result<(), RuntimeError> {
        let mut w = self.world();
        f(w.sandbox(s)?);
        w.publish();
        Ok(())
    }

    fn event(&self, s: &SandboxRef, event: &RuntimeEvent) -> Result<(), RuntimeError> {
        let mut w = self.world();
        w.sandbox(s)?;
        w.watchers
            .send(&(s.workspace.clone(), s.name.clone()), event);
        Ok(())
    }

    /// From the next `tick` on, the sandbox moves through `steps`: each `(phase, n)` is
    /// reached `n` ticks after the previous one (`n = 0` counts as 1).
    pub fn script_phases(
        &self,
        s: &SandboxRef,
        steps: Vec<(SandboxPhase, u32)>,
    ) -> Result<(), RuntimeError> {
        self.change(s, |sbx| {
            sbx.script = steps.into_iter().map(|(p, n)| (p, n.max(1))).collect();
        })
    }

    /// Out of band: the main process crashed and OpenShell restarts it in place:
    /// `restart_count + 1`, `exit_code`, phase `Starting`, then `Ready` on the next tick
    /// (M0 L-G2; R11). The generation does not change.
    pub fn oob_crash(&self, s: &SandboxRef, exit_code: i32) -> Result<(), RuntimeError> {
        self.change(s, |sbx| {
            sbx.obs.restart_count = sbx.obs.restart_count.saturating_add(1);
            sbx.obs.exit_code = Some(exit_code);
            sbx.set_phase(SandboxPhase::Starting);
            sbx.script = [(SandboxPhase::Ready, 1)].into();
        })
    }

    /// Out of band: the runtime reports `count` restarts for the sandbox; its phase, policy
    /// revisions and script stay as they are (a test resetting a crash loop's input alone).
    pub fn oob_set_restart_count(&self, s: &SandboxRef, count: u32) -> Result<(), RuntimeError> {
        self.change(s, |sbx| sbx.obs.restart_count = count)
    }

    /// Out of band: the sandbox fails with `condition`, e.g. `ConfigurationReady` = `False`,
    /// reason `ConfigurationPending` (V33).
    pub fn oob_error(&self, s: &SandboxRef, condition: Condition) -> Result<(), RuntimeError> {
        self.change(s, |sbx| {
            sbx.obs.conditions = vec![condition];
            sbx.script.clear();
            sbx.set_phase(SandboxPhase::Error);
        })
    }

    /// The sandbox was created under another OpenShell version (`None`: before Fort labelled
    /// the version at all, as on an install upgraded from v0.0.0; M26a).
    pub fn oob_set_openshell_version(
        &self,
        s: &SandboxRef,
        version: Option<&str>,
    ) -> Result<(), RuntimeError> {
        let key = fort_core::runtime::OPENSHELL_VERSION_LABEL;
        self.change(s, |sbx| match version {
            Some(v) => {
                sbx.obs.labels.insert(key.to_owned(), v.to_owned());
            }
            None => {
                sbx.obs.labels.remove(key);
            }
        })
    }

    /// Out of band: the sandbox runs another image (drift).
    pub fn oob_set_image(&self, s: &SandboxRef, image: &str) -> Result<(), RuntimeError> {
        self.change(s, |sbx| {
            image.clone_into(&mut sbx.obs.image);
            sbx.obs.resource_version = sbx.obs.resource_version.saturating_add(1);
        })
    }

    /// Out of band: other providers are attached (drift).
    pub fn oob_set_providers(&self, s: &SandboxRef, names: &[&str]) -> Result<(), RuntimeError> {
        self.change(s, |sbx| {
            sbx.obs.providers = names.iter().map(|n| (*n).to_owned()).collect();
            sbx.obs.resource_version = sbx.obs.resource_version.saturating_add(1);
        })
    }

    /// The latest policy revision's status, e.g. `Failed` for row 12. The newest `Loaded`
    /// revision is the one in force, so a pending or failed update keeps the previous one.
    pub fn set_policy_status(
        &self,
        s: &SandboxRef,
        status: PolicyLoadStatus,
    ) -> Result<(), RuntimeError> {
        self.change(s, |sbx| {
            if let Some(rev) = sbx.revisions.last_mut() {
                rev.status = status;
            }
            // The revision in force is the newest loaded one: a pending or rejected update
            // leaves the last known good policy active (design/06 §4).
            sbx.obs.current_policy_version = sbx
                .revisions
                .iter()
                .rev()
                .find(|r| r.status == PolicyLoadStatus::Loaded)
                .map_or(0, |r| r.version);
            sbx.obs.resource_version = sbx.obs.resource_version.saturating_add(1);
        })
    }

    /// A platform event to the sandbox's watchers.
    pub fn emit_platform(
        &self,
        s: &SandboxRef,
        reason: &str,
        message: &str,
    ) -> Result<(), RuntimeError> {
        let at = self.clock.now();
        let event = RuntimeEvent::Platform {
            reason: reason.to_owned(),
            message: message.to_owned(),
            at,
        };
        self.event(s, &event)
    }

    /// Tells the sandbox's watchers they missed events.
    pub fn inject_lagged(&self, s: &SandboxRef) -> Result<(), RuntimeError> {
        self.event(s, &RuntimeEvent::Lagged)
    }

    /// Ends the sandbox's watches with `error` (a dropped gateway connection, for example).
    pub fn end_watch(
        &self,
        s: &SandboxRef,
        error: Option<RuntimeError>,
    ) -> Result<(), RuntimeError> {
        self.event(s, &RuntimeEvent::Ended { error })
    }
}
