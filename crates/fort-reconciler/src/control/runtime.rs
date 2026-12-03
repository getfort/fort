//! One runtime for every caller; restrictive observations publish before returning.
use super::RestrictionControl;
use crate::runtime_status::Seen;
use async_trait::async_trait;
use fort_core::AgentId;
use fort_core::provider::{
    ProviderName, ProviderRef, ProviderRegistration, ProviderRotation, ProviderRuntimeStatus,
    RotationReport,
};
use fort_core::runtime::{
    AdoptedSandbox, AgentDeployment, BoxStream, DeleteOutcome, OpId, PolicyObservation,
    PolicyRevision, ProjectRuntimeSpec, Runtime, RuntimeError, RuntimeEvent, RuntimeInfo,
    SandboxObservation, SandboxRef, WorkspaceRef,
};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

pub(super) struct ControlledRuntime {
    pub inner: Arc<super::stop_call::StopInvoker>,
    pub control: Arc<RestrictionControl>,
}
impl ControlledRuntime {
    fn admission(&self, agent: AgentId) -> Result<(), RuntimeError> {
        if self.control.held(Some(agent)) {
            return Err(RuntimeError::Unavailable {
                retry_after: Duration::ZERO,
            });
        }
        Ok(())
    }

    fn target_admission(
        &self,
        sandbox: &SandboxRef,
        expected: Option<AgentId>,
    ) -> Result<(), RuntimeError> {
        let actor = self.control.enforcer().ok_or(RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        })?;
        let agent = actor
            .target_agent(sandbox)
            .ok_or(RuntimeError::Unavailable {
                retry_after: Duration::ZERO,
            })?;
        if expected.is_some_and(|expected| expected != agent) {
            return Err(RuntimeError::Unavailable {
                retry_after: Duration::ZERO,
            });
        }
        self.admission(agent)?;
        if actor.stop_debt(sandbox) {
            return Err(RuntimeError::Unavailable {
                retry_after: Duration::ZERO,
            });
        }
        // No await separates the final current hold check and issuance. This also
        // covers replay callers which did not pass through the fresh planner.
        actor.permissive_call(sandbox);
        Ok(())
    }

    /// The result of one of the six interceptor-bound writes (`create_agent`, `update_policy`,
    /// `delete`, `register_provider`, `rotate_provider`, `delete_provider`): the status reads it
    /// for the `gateway_extension_auth` state, and what it decides is queued behind the
    /// restriction edges. Start, Stop and the project calls never reach the interceptor, so they
    /// use [`Self::seen`] alone (design/06 §3.16).
    fn seen_write<T>(&self, answer: Result<T, RuntimeError>) -> Result<T, RuntimeError> {
        if let Some(status) = self.control.status()
            && let Some(entry) = status.observe_write(Seen::of(answer.as_ref().err()))
        {
            self.control.push_status(entry);
        }
        self.seen(answer)
    }

    fn seen<T>(&self, answer: Result<T, RuntimeError>) -> Result<T, RuntimeError> {
        if matches!(
            &answer,
            Err(RuntimeError::Denied { .. } | RuntimeError::Unavailable { .. })
        ) {
            self.control.unknown();
        }
        answer
    }
}
#[async_trait]
impl Runtime for ControlledRuntime {
    async fn info(&self) -> Result<RuntimeInfo, RuntimeError> {
        let answer = self.inner.info().await;
        self.control.observe_info(&answer);
        answer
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
        self.admission(d.agent.id)?;
        if self.control.enforcer().is_none_or(|e| e.create_debt(d, w)) {
            return Err(RuntimeError::Unavailable {
                retry_after: Duration::ZERO,
            });
        }
        self.seen_write(self.inner.create_agent(d, w, op).await)
    }
    async fn get_agent(&self, s: &SandboxRef) -> Result<Option<SandboxObservation>, RuntimeError> {
        self.inner.get_agent(s).await
    }
    async fn update_policy(
        &self,
        s: &SandboxRef,
        d: &AgentDeployment,
        expected_resource_version: u64,
        op: OpId,
    ) -> Result<PolicyRevision, RuntimeError> {
        self.target_admission(s, Some(d.agent.id))?;
        let r = self
            .inner
            .update_policy(s, d, expected_resource_version, op)
            .await;
        self.seen_write(r)
    }
    /// A read that sees a global policy publishes it here, for every caller, before the caller's
    /// next await (sweep #3).
    async fn policy_status(&self, s: &SandboxRef) -> Result<PolicyObservation, RuntimeError> {
        let r = self.inner.policy_status(s).await;
        if r.as_ref().is_ok_and(|p| p.source_global) {
            self.control.sight_global();
        }
        r
    }
    async fn global_policy_active(&self) -> Result<bool, RuntimeError> {
        let answer = self.inner.global_policy_active().await;
        if answer == Ok(true) {
            self.control.sight_global();
        } else if answer.is_err() {
            self.control.unknown();
        }
        answer
    }
    async fn stop(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError> {
        self.inner.stop(s, op).await
    }
    async fn start(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError> {
        self.target_admission(s, None)?;
        self.seen(Runtime::start(self.inner.as_ref(), s, op).await)
    }
    async fn delete(&self, s: &SandboxRef, op: OpId) -> Result<DeleteOutcome, RuntimeError> {
        self.seen_write(self.inner.delete(s, op).await)
    }
    async fn register_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRegistration,
        op: OpId,
    ) -> Result<ProviderRef, RuntimeError> {
        self.seen_write(self.inner.register_provider(w, p, op).await)
    }
    async fn rotate_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRotation,
        op: OpId,
    ) -> Result<RotationReport, RuntimeError> {
        self.seen_write(self.inner.rotate_provider(w, p, op).await)
    }
    async fn delete_provider(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError> {
        self.seen_write(self.inner.delete_provider(w, name, op).await)
    }
    async fn provider_labels(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<Option<BTreeMap<String, String>>, RuntimeError> {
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
        self.inner.adopt().await
    }
}
