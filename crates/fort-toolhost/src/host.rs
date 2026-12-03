//! The only `ToolHost` definition (design/10 §2.2; design/06 §2.10 points here).

use std::net::SocketAddr;

use async_trait::async_trait;
use fort_core::ProjectId;
use fort_core::runtime::ApplyId;
use fort_core::toolhost::{SecretName, ToolServerId, ToolServerName, ToolServerStatus};
use tokio::sync::broadcast;

use crate::spec::ToolServerSpec;

/// Where the relay sends a call for one tool server, read on the hot path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EndpointLookup {
    /// Healthy, at this address on `fort-tools`.
    Healthy(SocketAddr),
    /// Known but not serving yet (`relay_tool_not_ready`).
    NotReady,
    /// No such tool server.
    Unknown,
}

/// Runs tool-server containers (design/10 §3.2–§3.6). Implemented over bollard in M12b.
#[async_trait]
pub trait ToolHost: Send + Sync {
    /// Idempotent: converge the container for `spec` (create, replace, or no-op).
    async fn ensure(&self, spec: &ToolServerSpec) -> Result<ToolServerStatus, ToolHostError>;
    /// Graceful stop (`stop_grace`) then remove. Idempotent.
    async fn remove(&self, id: &ToolServerId) -> Result<(), ToolHostError>;
    /// The last known status, `None` if unknown.
    async fn status(&self, id: &ToolServerId) -> Option<ToolServerStatus>;
    /// Finds containers labelled `fort.io/tool-server`; re-links or removes orphans (§3.6).
    async fn adopt(
        &self,
        desired: &[ToolServerSpec],
    ) -> Result<Vec<ToolServerStatus>, ToolHostError>;
    /// Hot path (relay): the current healthy endpoint, lock-free read.
    fn endpoint(&self, project: &ProjectId, name: &ToolServerName) -> EndpointLookup;
    /// Every status change: the reconciler's "toolhost events" queue trigger (design/06 §3.8).
    fn subscribe(&self) -> broadcast::Receiver<ToolServerStatus>;
    /// Removes every container labelled `fort.io/probe = probe_id`, found by listing, so it works
    /// after a restart (the probe cleanup, R89, R101); returns how many it removed. The default
    /// refuses, which keeps the run's rows until a host can do it (M08e2 decision 5).
    async fn remove_probe(&self, probe_id: &ApplyId) -> Result<u32, ToolHostError> {
        let _ = probe_id;
        Err(ToolHostError::NotImplemented {
            what: "ToolHost::remove_probe",
        })
    }
}

/// A tool-host operation failed. Messages are fixed text: no Docker output, no secret value.
#[derive(thiserror::Error, Debug)]
pub enum ToolHostError {
    /// Docker is not reachable.
    #[error("docker unavailable")]
    DockerUnavailable,
    /// A Docker call timed out.
    #[error("docker call timed out")]
    DockerTimeout,
    /// The image pull failed.
    #[error("image pull failed")]
    PullFailed,
    /// The pulled image's digest differs from the pinned one (TLH-004).
    #[error("image digest mismatch")]
    DigestMismatch,
    /// Registry credentials are missing or invalid.
    #[error("registry auth missing or invalid")]
    RegistryAuth,
    /// The image runs as root and the spec does not allow it (TLH-011).
    #[error("image runs as root")]
    RootImage,
    /// A referenced secret does not exist.
    #[error("secret not found: {0}")]
    SecretMissing(SecretName),
    /// The secret store failed.
    #[error("secret store error")]
    SecretStore,
    /// The container never passed its health check.
    #[error("container failed health check")]
    HealthTimeout,
    /// The `fort-tools` network is missing or misconfigured.
    #[error("network fort-tools missing or misconfigured")]
    Network,
    /// A resource request is above the configured maximum.
    #[error("resource request above maximum")]
    ResourceLimit,
    /// The state store failed.
    #[error("store error")]
    Store,
    /// The server is no longer in the active bundle with this spec: a later apply changed or
    /// removed it and queued its own step. Never recorded or retried (design/10 §3).
    #[error("tool server no longer wanted with this spec")]
    NotWanted,
    /// The operation has no implementation yet (build-plan §1.5 rule 4); callers treat it as a
    /// failure, never as success.
    #[error("not implemented: {what}")]
    NotImplemented {
        /// The operation, e.g. `ToolHost::ensure`.
        what: &'static str,
    },
}
