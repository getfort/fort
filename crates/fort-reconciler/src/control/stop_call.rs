//! The sole raw Stop route. Public `Runtime::stop` never accesses its authority.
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
use std::collections::BTreeMap;
use std::sync::{Arc, Weak};
use std::time::Duration;

use crate::exec::enforcer::authority::{PreparedStop, StopRequest};
use fort_store::types::StopNotIssued;
use tokio::task::JoinHandle;

pub(crate) enum StopCallCompletion {
    NotIssued(StopNotIssued),
    Returned(Result<(), RuntimeError>),
    Interrupted,
}

// No Clone/Copy/serde or constructor outside this private module.
struct StopAuthority {
    prepared: PreparedStop,
}

pub(crate) struct StopInvoker {
    inner: Arc<dyn Runtime>,
    control: Weak<super::RestrictionControl>,
}
impl StopInvoker {
    pub(super) fn new(
        inner: Arc<dyn Runtime>,
        control: Weak<super::RestrictionControl>,
    ) -> Arc<Self> {
        Arc::new(Self { inner, control })
    }

    pub(crate) fn start(self: &Arc<Self>, request: StopRequest) -> JoinHandle<StopCallCompletion> {
        let invoker = self.clone();
        let tasks = request.tasks();
        tasks.spawn(async move {
            let finalizer = request.finalizer();
            let cancel = request.cancellation();
            let result = if request.control_matches(&invoker.control) {
                let prepared = tokio::select! {
                    biased;
                    () = cancel.cancelled() => Err(StopNotIssued::ObsoletePurpose),
                    result = request.prepare() => result,
                };
                match prepared {
                    Ok(prepared) => invoker.invoke(StopAuthority { prepared }).await,
                    Err(reason) => StopCallCompletion::NotIssued(reason),
                }
            } else {
                StopCallCompletion::NotIssued(StopNotIssued::ObsoletePurpose)
            };
            if matches!(result, StopCallCompletion::NotIssued(_)) {
                // This exact invoker knows it never polled the raw future. Accounting
                // may already be nonzero; it is not a returned Runtime answer.
                finalizer.complete(&result).await;
            }
            result
        })
    }

    async fn invoke(&self, authority: StopAuthority) -> StopCallCompletion {
        #[cfg(test)]
        authority.prepared.review_claim_boundary().await;
        let mut issued = match authority.prepared.consume() {
            Ok(issued) => issued,
            Err(reason) => return StopCallCompletion::NotIssued(reason),
        };
        let result = tokio::select! {
            biased;
            () = issued.cancel.cancelled() => StopCallCompletion::Interrupted,
            result = self.inner.stop(&issued.sandbox, issued.op) => StopCallCompletion::Returned(result),
        };
        // The raw route bypasses `ControlledRuntime::seen`: publish an actual negative
        // answer the same way, synchronously, before any result-persistence await.
        if matches!(
            &result,
            StopCallCompletion::Returned(Err(
                RuntimeError::Denied { .. } | RuntimeError::Unavailable { .. }
            ))
        ) && let Some(control) = self.control.upgrade()
        {
            control.unknown();
        }
        issued.complete(&result).await;
        result
    }
}

#[async_trait]
impl Runtime for StopInvoker {
    async fn info(&self) -> Result<RuntimeInfo, RuntimeError> {
        self.inner.info().await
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
        self.inner.create_agent(d, w, op).await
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
        self.inner
            .update_policy(s, d, expected_resource_version, op)
            .await
    }
    async fn policy_status(&self, s: &SandboxRef) -> Result<PolicyObservation, RuntimeError> {
        self.inner.policy_status(s).await
    }
    async fn global_policy_active(&self) -> Result<bool, RuntimeError> {
        self.inner.global_policy_active().await
    }
    async fn stop(&self, _s: &SandboxRef, _op: OpId) -> Result<(), RuntimeError> {
        // Public request identifiers never reveal or consume a private capability.
        Err(RuntimeError::Unavailable {
            retry_after: Duration::ZERO,
        })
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
