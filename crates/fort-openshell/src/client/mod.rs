//! The gateway client: [`OpenShellRuntime`] implements the neutral [`Runtime`] trait over
//! `openshell.v1.OpenShell` with the generated client and a hand-built operator mTLS channel
//! (design/06 §3.12, D1).
//!
//! Every write carries its op's id as OpenShell's `request_id` (RTM-006), and every
//! interceptable write registers its intent before each attempt (ICP-004). Gateway errors map to
//! typed errors and fail closed (§3.12.6): nothing is reported created, running, loaded or
//! deleted unless the gateway said so.

mod adopt;
mod channel;
mod config;
mod errors;
mod metrics;
mod observe;
mod policy;
mod profile_lint;
mod provider_waits;
mod providers;
mod retry;
mod sandbox;
mod watch;
mod workspace;

#[cfg(test)]
mod errors_tests;
#[cfg(test)]
mod info_tests;
#[cfg(test)]
mod observe_tests;
#[cfg(test)]
#[cfg(feature = "fake-server")]
mod tests;
#[cfg(test)]
mod watch_tests;

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use fort_core::provider::{
    ProviderName, ProviderRef, ProviderRegistration, ProviderRotation, ProviderRuntimeStatus,
    RotationReport,
};
use fort_core::runtime::{
    AdoptedSandbox, AgentDeployment, BoxStream, DeleteOutcome, DeployInputs, OpId,
    PolicyObservation, PolicyRevision, ProjectRuntimeSpec, Runtime, RuntimeError, RuntimeEvent,
    RuntimeInfo, SandboxObservation, SandboxRef, WorkspaceRef,
};
use fort_core::write_intent::WriteIntents;
use tonic::transport::Channel;

pub use config::ClientConfig;
pub use metrics::RuntimeCounters;
pub use profile_lint::{FORT_PROFILE_SOURCE, LintFinding, ProfileLint};

use crate::pb::openshell::v1::open_shell_client::OpenShellClient;

/// Building the client failed.
#[derive(thiserror::Error, Debug)]
pub enum ClientError {
    /// A certificate or key file could not be read or parsed.
    #[error("gateway TLS material: {detail}")]
    Tls {
        /// Which file and why, without key material.
        detail: String,
    },
    /// A config value does not parse.
    #[error("invalid config value {key}")]
    Config {
        /// The config key.
        key: &'static str,
    },
    /// Called outside a Tokio runtime (the lazy channel spawns a task).
    #[error("the gateway client needs a Tokio runtime")]
    NoRuntime,
}

/// The `Runtime` implementation over the OpenShell gateway (design/06 §3.12).
pub struct OpenShellRuntime {
    cfg: ClientConfig,
    client: OpenShellClient<Channel>,
    inputs: Arc<dyn DeployInputs>,
    intents: Arc<WriteIntents>,
    counters: Arc<RuntimeCounters>,
    /// Called after each completed page of `adopt`'s listing (see [`Self::with_page_progress`]).
    page_progress: Option<PageProgress>,
}

/// A hook with no arguments and no result: no OpenShell type reaches its owner (ARC-001).
type PageProgress = Arc<dyn Fn() + Send + Sync>;

impl std::fmt::Debug for OpenShellRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpenShellRuntime")
            .field("endpoint", &self.cfg.endpoint)
            .finish_non_exhaustive()
    }
}

impl OpenShellRuntime {
    /// A runtime over `cfg`; `inputs` and `intents` are injected by fortd (R78, design/07).
    /// Connects lazily; unreadable or invalid TLS material fails here.
    pub fn new(
        cfg: ClientConfig,
        inputs: Arc<dyn DeployInputs>,
        intents: Arc<WriteIntents>,
    ) -> Result<Self, ClientError> {
        tokio::runtime::Handle::try_current().map_err(|_| ClientError::NoRuntime)?;
        let client = channel::connect(&cfg)?;
        Ok(Self {
            cfg,
            client,
            inputs,
            intents,
            counters: Arc::new(RuntimeCounters::default()),
            page_progress: None,
        })
    }

    /// Calls `hook` after each completed page of [`Runtime::adopt`]'s listing, and nowhere else.
    /// `adopt` returns the whole list with the paging inside this client, so this is how a
    /// caller that must show progress (fortd's start-up cleanup, for the watchdog) sees it:
    /// a listing of any number of pages keeps ticking, and one page that never answers does not.
    /// The default is no hook, which changes nothing.
    #[must_use]
    pub fn with_page_progress(mut self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
        self.page_progress = Some(hook);
        self
    }

    /// The denied-write counters, for fortd's `/metrics`.
    pub fn counters(&self) -> Arc<RuntimeCounters> {
        Arc::clone(&self.counters)
    }
}

#[async_trait]
impl Runtime for OpenShellRuntime {
    async fn info(&self) -> Result<RuntimeInfo, RuntimeError> {
        adopt::info(self).await
    }
    async fn ensure_project(
        &self,
        p: &ProjectRuntimeSpec,
        op: OpId,
    ) -> Result<WorkspaceRef, RuntimeError> {
        workspace::ensure_project(self, p, op).await
    }
    async fn delete_project(
        &self,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError> {
        workspace::delete_project(self, w, op).await
    }
    async fn create_agent(
        &self,
        d: &AgentDeployment,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<SandboxObservation, RuntimeError> {
        sandbox::create_agent(self, d, w, op).await
    }
    async fn get_agent(&self, s: &SandboxRef) -> Result<Option<SandboxObservation>, RuntimeError> {
        sandbox::get_agent(self, s).await
    }
    async fn update_policy(
        &self,
        s: &SandboxRef,
        d: &AgentDeployment,
        expected_resource_version: u64,
        op: OpId,
    ) -> Result<PolicyRevision, RuntimeError> {
        policy::update_policy(self, s, d, expected_resource_version, op).await
    }
    async fn policy_status(&self, s: &SandboxRef) -> Result<PolicyObservation, RuntimeError> {
        policy::policy_status(self, s).await
    }
    async fn global_policy_active(&self) -> Result<bool, RuntimeError> {
        policy::global_policy_active(self).await
    }
    async fn stop(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError> {
        sandbox::stop_or_start(self, s, op, true).await
    }
    async fn start(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError> {
        sandbox::stop_or_start(self, s, op, false).await
    }
    async fn delete(&self, s: &SandboxRef, op: OpId) -> Result<DeleteOutcome, RuntimeError> {
        sandbox::delete(self, s, op).await
    }
    async fn register_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRegistration,
        op: OpId,
    ) -> Result<ProviderRef, RuntimeError> {
        providers::register_provider(self, w, p, op).await
    }
    async fn rotate_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRotation,
        op: OpId,
    ) -> Result<RotationReport, RuntimeError> {
        providers::rotate_provider(self, w, p, op).await
    }
    async fn delete_provider(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError> {
        providers::delete_provider(self, w, name, op).await
    }
    async fn provider_labels(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<Option<BTreeMap<String, String>>, RuntimeError> {
        providers::provider_labels(self, w, name).await
    }
    async fn provider_status(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<ProviderRuntimeStatus, RuntimeError> {
        providers::provider_status(self, w, name).await
    }
    fn watch(&self, s: &SandboxRef) -> BoxStream<'static, RuntimeEvent> {
        watch::watch(self, s)
    }
    async fn adopt(&self) -> Result<Vec<AdoptedSandbox>, RuntimeError> {
        adopt::adopt(self).await
    }
}
