//! [`Labeled`] (M08e2c): two test controls over the fake runtime, which already labels the
//! sandboxes it creates for a probe run with `fort.io/probe` (as the adapter does): a forced
//! probe label (a lowercase, foreign or unparseable value on every probe sandbox it reports), and
//! a one-shot [`Hook`] that runs a test closure after the n-th `get_agent` from when it was set
//! (a same-name replacement landing at an exact point of a flow), and a one-shot hold on a
//! create's answer: the sandbox exists, but the call returns only once the test releases it (an
//! OpenShell create that is slow to answer, SPA-684).

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_core::provider::{
    ProviderName, ProviderRef, ProviderRegistration, ProviderRotation, ProviderRuntimeStatus,
    RotationReport,
};
use fort_core::runtime::{
    AdoptedSandbox, AgentDeployment, BoxStream, DeleteOutcome, OpId, PolicyObservation,
    PolicyRevision, ProjectRuntimeSpec, Runtime, RuntimeError, RuntimeEvent, RuntimeInfo,
    SandboxObservation, SandboxRef, WorkspaceRef,
};

const PROBE: &str = "fort-probe";

/// Runs `run` once, after the `after`-th `get_agent` from when it was set has returned.
pub struct Hook {
    pub after: usize,
    pub run: Box<dyn FnOnce() + Send>,
}

/// The next create's answer waits for this, when set; taken by that create alone.
pub type AnswerHold = Arc<Mutex<Option<tokio::sync::oneshot::Receiver<()>>>>;

/// The runtime with `forced` as the probe label of every probe sandbox it reports, when a test
/// sets one, the hook and the create-answer hold.
pub struct Labeled {
    inner: Arc<dyn Runtime>,
    forced: Arc<Mutex<Option<String>>>,
    hook: Arc<Mutex<Option<Hook>>>,
    hold: AnswerHold,
}

impl Labeled {
    pub fn new(
        inner: Arc<dyn Runtime>,
        forced: Arc<Mutex<Option<String>>>,
        hook: Arc<Mutex<Option<Hook>>>,
    ) -> Self {
        Self {
            inner,
            forced,
            hook,
            hold: AnswerHold::default(),
        }
    }

    /// With `hold` as the create-answer hold.
    pub fn holding(mut self, hold: AnswerHold) -> Self {
        self.hold = hold;
        self
    }

    /// One `get_agent` has returned: counts down the hook and runs it when its turn comes.
    fn fire(&self) {
        let ready = {
            let mut slot = self.hook.lock().unwrap();
            match slot.as_mut() {
                Some(h) if h.after > 1 => {
                    h.after -= 1;
                    None
                }
                Some(_) => slot.take(),
                None => None,
            }
        };
        if let Some(h) = ready {
            (h.run)();
        }
    }

    fn label(&self, mut obs: SandboxObservation) -> SandboxObservation {
        if obs.sandbox.workspace.as_str() == PROBE {
            let forced = self.forced.lock().unwrap().clone();
            if let Some(v) = forced {
                obs.labels.insert("fort.io/probe".to_owned(), v);
            }
        }
        obs
    }
}

#[async_trait]
impl Runtime for Labeled {
    async fn info(&self) -> Result<RuntimeInfo, RuntimeError> {
        self.inner.info().await
    }
    async fn global_policy_active(&self) -> Result<bool, RuntimeError> {
        self.inner.global_policy_active().await
    }
    async fn ensure_project(
        &self,
        p: &ProjectRuntimeSpec,
        op: OpId,
    ) -> Result<WorkspaceRef, RuntimeError> {
        self.inner.ensure_project(p, op).await
    }
    async fn delete_project(
        &self,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError> {
        self.inner.delete_project(w, op).await
    }
    async fn create_agent(
        &self,
        d: &AgentDeployment,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<SandboxObservation, RuntimeError> {
        let created = self.inner.create_agent(d, w, op).await;
        let held = self.hold.lock().unwrap().take();
        if let Some(release) = held {
            let _ = release.await;
        }
        created.map(|o| self.label(o))
    }
    async fn get_agent(&self, s: &SandboxRef) -> Result<Option<SandboxObservation>, RuntimeError> {
        let seen = self.inner.get_agent(s).await?.map(|o| self.label(o));
        self.fire();
        Ok(seen)
    }
    async fn update_policy(
        &self,
        s: &SandboxRef,
        d: &AgentDeployment,
        rv: u64,
        op: OpId,
    ) -> Result<PolicyRevision, RuntimeError> {
        self.inner.update_policy(s, d, rv, op).await
    }
    async fn policy_status(&self, s: &SandboxRef) -> Result<PolicyObservation, RuntimeError> {
        self.inner.policy_status(s).await
    }
    async fn stop(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError> {
        self.inner.stop(s, op).await
    }
    async fn start(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError> {
        self.inner.start(s, op).await
    }
    async fn delete(&self, s: &SandboxRef, op: OpId) -> Result<DeleteOutcome, RuntimeError> {
        self.inner.delete(s, op).await
    }
    async fn register_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRegistration,
        op: OpId,
    ) -> Result<ProviderRef, RuntimeError> {
        self.inner.register_provider(w, p, op).await
    }
    async fn rotate_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRotation,
        op: OpId,
    ) -> Result<RotationReport, RuntimeError> {
        self.inner.rotate_provider(w, p, op).await
    }
    async fn delete_provider(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError> {
        self.inner.delete_provider(w, name, op).await
    }
    async fn provider_labels(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<Option<std::collections::BTreeMap<String, String>>, RuntimeError> {
        self.inner.provider_labels(w, name).await
    }
    async fn provider_status(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<ProviderRuntimeStatus, RuntimeError> {
        self.inner.provider_status(w, name).await
    }
    fn watch(&self, s: &SandboxRef) -> BoxStream<'static, RuntimeEvent> {
        self.inner.watch(s)
    }
    async fn adopt(&self) -> Result<Vec<AdoptedSandbox>, RuntimeError> {
        let mut found = self.inner.adopt().await?;
        for a in &mut found {
            a.observation = self.label(a.observation.clone());
        }
        Ok(found)
    }
}
