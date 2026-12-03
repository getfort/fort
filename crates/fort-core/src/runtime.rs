//! The `Runtime` trait and its neutral domain types (design/06 §2.7; R6, R62, R78, R80).
//!
//! `fort-openshell` implements [`Runtime`]; the reconciler depends only on this module, so a
//! second runtime is a new adapter crate. Nothing here names an OpenShell type (ARC-001).

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use ulid::Ulid;

use crate::actor::ActorRef;
use crate::error::InvalidValue;
use crate::ids::{
    AgentId, BundleHash, Generation, ProjectId, SandboxId, ascii_name, lower_digit, ulid_id,
    validated_string,
};
use crate::policy_ir::{ProjectName, RuntimeIntent};
use crate::provider::{
    ProviderName, ProviderRecord, ProviderRef, ProviderRegistration, ProviderRotation,
    ProviderRuntimeStatus, RotationReport,
};
use crate::time::TimestampMs;
use crate::toolhost::ForbiddenDestinations;

pub use crate::ids::AgentRef;

/// A boxed, sendable stream (the shape of `futures::stream::BoxStream`).
pub type BoxStream<'a, T> = Pin<Box<dyn futures_core::Stream<Item = T> + Send + 'a>>;

/// One runtime write: a version-4 UUID, sent to OpenShell as its `request_id` (RTM-006). Text form is
/// the canonical lowercase hyphenated UUID; only version 4 is accepted.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OpId([u8; 16]);

impl OpId {
    /// A version-4 id from 16 random bytes (the version and variant bits are set here).
    pub fn from_random(mut bytes: [u8; 16]) -> Self {
        if let Some(b) = bytes.get_mut(6) {
            *b = (*b & 0x0f) | 0x40;
        }
        if let Some(b) = bytes.get_mut(8) {
            *b = (*b & 0x3f) | 0x80;
        }
        Self(bytes)
    }

    /// The raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Display for OpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hex = crate::ids::hex_lower(&self.0);
        let parts = [(0, 8), (8, 12), (12, 16), (16, 20), (20, 32)];
        for (i, (from, to)) in parts.into_iter().enumerate() {
            if i > 0 {
                f.write_str("-")?;
            }
            f.write_str(hex.get(from..to).unwrap_or_default())?;
        }
        Ok(())
    }
}

impl fmt::Debug for OpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OpId({self})")
    }
}

impl FromStr for OpId {
    type Err = InvalidValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = InvalidValue::new("OpId", "must be a lowercase hyphenated version-4 UUID");
        if s.len() != 36 {
            return Err(bad);
        }
        let mut bytes = [0u8; 16];
        let mut nibble = 0usize;
        for (i, c) in s.bytes().enumerate() {
            if matches!(i, 8 | 13 | 18 | 23) {
                if c != b'-' {
                    return Err(bad);
                }
                continue;
            }
            let v = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'f' => c - b'a' + 10,
                _ => return Err(bad),
            };
            let slot = bytes.get_mut(nibble / 2).ok_or(bad)?;
            *slot = (*slot << 4) | v;
            nibble += 1;
        }
        // Only ids we could have generated: version 4, RFC 9562 variant.
        let id = Self(bytes);
        if Self::from_random(bytes) == id {
            Ok(id)
        } else {
            Err(bad)
        }
    }
}

impl TryFrom<String> for OpId {
    type Error = InvalidValue;

    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<OpId> for String {
    fn from(id: OpId) -> String {
        id.to_string()
    }
}

validated_string!(
    /// An OpenShell workspace name; the workspace of a project has the project's name (§3.12.1).
    WorkspaceRef,
    "must match ^[a-z][a-z0-9-]{0,62}$",
    |s| ascii_name(s, 63, |c| c.is_ascii_lowercase(), crate::ids::lower_digit_dash)
);
validated_string!(
    /// A sandbox name: `^[a-z][a-z0-9]{0,18}$`, derived from the agent and generation (D19).
    SandboxName,
    "must match ^[a-z][a-z0-9]{0,18}$",
    |s| ascii_name(s, 19, |c| c.is_ascii_lowercase(), lower_digit)
);

ulid_id!(
    /// One apply (design/15 `applies.id`); for `fort-probe` agents, the probe run's id.
    ApplyId
);

/// A sandbox, by workspace and name, with its OpenShell id once known.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SandboxRef {
    /// The workspace.
    pub workspace: WorkspaceRef,
    /// The sandbox name.
    pub name: SandboxName,
    /// OpenShell's id, once created.
    pub id: Option<SandboxId>,
}

/// What `ensure_project` needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectRuntimeSpec {
    /// The project.
    pub id: ProjectId,
    /// Its name (= the workspace name).
    pub name: ProjectName,
}

/// A project's lifecycle (`projects.state`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProjectState {
    /// Desired, workspace not yet created.
    Pending,
    /// Workspace exists.
    Ready,
    /// Being removed.
    Deleting,
    /// Removed.
    Deleted,
}

/// The intent hashes recorded at apply (design/06 §3.4); the adapter annotates, never recomputes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IntentHashes {
    /// Fields that need a new sandbox, plus the Landlock mode.
    pub static_hash: [u8; 32],
    /// Egress, tool endpoints and the middleware entry (without `bundle_hash`).
    pub network_hash: [u8; 32],
    /// `sha256(static_hash ‖ network_hash)`, displayed and annotated.
    pub intent_hash: [u8; 32],
}

/// `[openshell] landlock_compatibility` (D17).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LandlockCompatibility {
    /// Refuse to run without Landlock (default).
    #[default]
    HardRequirement,
    /// Run without Landlock where the kernel lacks it.
    BestEffort,
}

/// Everything the adapter needs to create or update one agent's sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentDeployment {
    /// The agent.
    pub agent: AgentRef,
    /// The generation being deployed.
    pub generation: Generation,
    /// The bundle that last changed this agent's runtime.
    pub bundle_hash: BundleHash,
    /// What to run (design/01 §2.8, R62).
    pub intent: RuntimeIntent,
    /// Recorded at apply.
    pub hashes: IntentHashes,
    /// Who applied it (`system` for probe sandboxes).
    pub applied_by: ActorRef,
    /// The apply that last changed it (the probe id for `fort-probe` agents).
    pub apply_id: ApplyId,
}

/// The compile inputs besides the intent, injected into the adapter by fortd (R78, R88).
#[async_trait]
pub trait DeployInputs: Send + Sync {
    /// The project's `active` providers, read from the store on every call (no cache).
    async fn providers(
        &self,
        project: &ProjectId,
    ) -> Result<BTreeMap<ProviderName, ProviderRecord>, RuntimeError>;
    /// The current forbidden set (`ForbiddenCache::current().set`, design/10 §3.10).
    fn forbidden(&self) -> Arc<ForbiddenDestinations>;
}

/// Enqueues an agent for reconciliation; implemented by `fort_reconciler::Handle` so the stop
/// switch need not depend on the reconciler (R78).
pub trait ReconcileTrigger: Send + Sync {
    /// Reconcile `agent` soon.
    fn enqueue(&self, agent: AgentId);
}

/// An OpenShell sandbox phase.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxPhase {
    /// Being provisioned.
    Provisioning,
    /// Starting.
    Starting,
    /// Running.
    Ready,
    /// Stopping.
    Stopping,
    /// Stopped.
    Stopped,
    /// The main process exited normally.
    Completed,
    /// Failed.
    Error,
    /// Being deleted.
    Deleting,
    /// A phase this adapter does not know.
    Unknown,
}

/// One sandbox condition (texts safe-truncated to 256 characters).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Condition {
    /// Condition type.
    pub kind: String,
    /// Condition status.
    pub status: String,
    /// Machine reason.
    pub reason: String,
    /// Human message.
    pub message: String,
}

/// The sandbox label naming the OpenShell version a sandbox was created under (M26a, R122's
/// upgrade rule): set on every create; a sandbox without it, or with another version, predates
/// the pinned OpenShell and is recreated, never started again (design/11 §3.15.2).
pub const OPENSHELL_VERSION_LABEL: &str = "fort.io/openshell";

/// What the runtime reports about one sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxObservation {
    /// The sandbox; `id` always set.
    pub sandbox: SandboxRef,
    /// Its phase.
    pub phase: SandboxPhase,
    /// Its labels.
    pub labels: BTreeMap<String, String>,
    /// Its annotations.
    pub annotations: BTreeMap<String, String>,
    /// Its image reference.
    pub image: String,
    /// Attached provider names.
    pub providers: Vec<String>,
    /// The policy revision in force.
    pub current_policy_version: u32,
    /// In-place restarts so far.
    pub restart_count: u32,
    /// The main process's exit code, once exited.
    pub exit_code: Option<i32>,
    /// Conditions.
    pub conditions: Vec<Condition>,
    /// For optimistic updates.
    pub resource_version: u64,
}

/// One policy revision of a sandbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRevision {
    /// Revision number.
    pub version: u32,
    /// OpenShell's policy hash.
    pub policy_hash: String,
    /// Load status.
    pub status: PolicyLoadStatus,
}

/// Whether the supervisor loaded a policy revision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyLoadStatus {
    /// Not yet loaded.
    Pending,
    /// Loaded.
    Loaded,
    /// Rejected.
    Failed {
        /// The runtime's reason, safe-truncated.
        error: String,
    },
    /// Replaced before it loaded.
    Superseded,
}

/// A sandbox's policy state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyObservation {
    /// The latest revision.
    pub latest: PolicyRevision,
    /// The revision in force.
    pub active_version: u32,
    /// A global policy overrides the sandbox's own.
    pub source_global: bool,
    /// Revision provenance (our annotations).
    pub provenance: BTreeMap<String, String>,
}

/// How a delete ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeleteOutcome {
    /// Deleted.
    Completed,
    /// Accepted; deletion continues in the runtime.
    Accepted,
    /// Was already gone.
    AlreadyAbsent,
}

/// One event of `Runtime::watch`.
#[derive(Debug)]
pub enum RuntimeEvent {
    /// The sandbox's current state.
    Snapshot(SandboxObservation),
    /// A platform event.
    Platform {
        /// Machine reason.
        reason: String,
        /// Human message, safe-truncated.
        message: String,
        /// When it happened.
        at: TimestampMs,
    },
    /// Events were skipped; resynchronise.
    Lagged,
    /// The stream closed; the watcher reconnects, except after `NotImplemented` (permanent).
    Ended {
        /// Why, if it failed.
        error: Option<RuntimeError>,
    },
}

/// A negotiated runtime extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeExtension {
    /// Its name.
    pub name: String,
    /// Its version.
    pub version: String,
}

/// What `Runtime::info` reports (RTM-007).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeInfo {
    /// `"openshell"`.
    pub runtime: &'static str,
    /// Its version.
    pub version: String,
    /// Its compute driver.
    pub compute_driver: String,
    /// Negotiated extensions.
    pub extensions: Vec<RuntimeExtension>,
    /// Every extension and registration Fort needs is present.
    pub governed: bool,
    /// What is missing when not governed.
    pub missing: Vec<String>,
}

/// A labelled sandbox found at adoption (RTM-003).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdoptedSandbox {
    /// What the runtime reports.
    pub observation: SandboxObservation,
    /// The agent from its labels, if they parse.
    pub agent: Option<AgentId>,
    /// The generation from its labels, if they parse.
    pub generation: Option<Generation>,
}

/// Why the runtime rejected a request (`INVALID_ARGUMENT` / `FAILED_PRECONDITION`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RejectReason {
    /// The gRPC code name.
    pub code: String,
    /// The status message, safe-truncated to 256 characters.
    pub message: String,
}

/// A runtime call failed.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum RuntimeError {
    /// The runtime is unreachable.
    #[error("runtime unavailable")]
    Unavailable {
        /// When to retry.
        retry_after: Duration,
    },
    /// The request was invalid or its precondition failed.
    #[error("runtime rejected the request")]
    Rejected {
        /// Why.
        reason: RejectReason,
    },
    /// `PERMISSION_DENIED` (interceptor or role).
    #[error("runtime denied the request")]
    Denied {
        /// Why, safe-truncated.
        reason: String,
    },
    /// Not found.
    #[error("not found")]
    NotFound,
    /// Already exists.
    #[error("already exists")]
    AlreadyExists,
    /// `ABORTED`: the resource version moved.
    #[error("conflict")]
    Conflict,
    /// Deadline exceeded.
    #[error("deadline exceeded")]
    Timeout,
    /// Extensions or registrations are missing (RTM-007).
    #[error("runtime not governed")]
    NotGoverned {
        /// What is missing.
        missing: Vec<String>,
    },
    /// The runtime answered something unexpected.
    #[error("protocol error")]
    Protocol {
        /// What, without secrets.
        detail: String,
    },
    /// The adapter does not implement this call yet (build-plan §1.3 rule 4); the caller
    /// treats it as a failed call, never as success.
    #[error("not implemented: {what}")]
    NotImplemented {
        /// The call, e.g. `Runtime::create_agent`.
        what: &'static str,
    },
}

/// The agent runtime (design/06 §2.7). Every write carries an [`OpId`] for at-most-once
/// admission; secrets in provider payloads are moved in, never cloned (RTM-005).
#[async_trait]
pub trait Runtime: Send + Sync {
    /// Version and negotiated extensions (RTM-007).
    async fn info(&self) -> Result<RuntimeInfo, RuntimeError>;
    /// Creates the project's workspace if missing.
    async fn ensure_project(
        &self,
        p: &ProjectRuntimeSpec,
        op: OpId,
    ) -> Result<WorkspaceRef, RuntimeError>;
    /// Deletes a workspace.
    async fn delete_project(
        &self,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError>;
    /// Creates the sandbox of one agent generation.
    async fn create_agent(
        &self,
        d: &AgentDeployment,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<SandboxObservation, RuntimeError>;
    /// The sandbox's current state, `None` if absent.
    async fn get_agent(&self, s: &SandboxRef) -> Result<Option<SandboxObservation>, RuntimeError>;
    /// Updates the sandbox's network policy in place.
    async fn update_policy(
        &self,
        s: &SandboxRef,
        d: &AgentDeployment,
        expected_resource_version: u64,
        op: OpId,
    ) -> Result<PolicyRevision, RuntimeError>;
    /// The sandbox's policy state.
    async fn policy_status(&self, s: &SandboxRef) -> Result<PolicyObservation, RuntimeError>;
    /// Whether a gateway-global policy is active (RTM-010). Only the two documented
    /// no-global-policy answers permit `false` (never set, or set and then deleted: latest
    /// revision superseded with `active_version` 0; live v0.1.5, owner decision on #419); every
    /// other answer is `true` or an error, and unsupported/unknown callers must stay held.
    async fn global_policy_active(&self) -> Result<bool, RuntimeError> {
        Err(RuntimeError::NotImplemented {
            what: "Runtime::global_policy_active",
        })
    }
    /// Stops the sandbox.
    async fn stop(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError>;
    /// Starts a stopped sandbox.
    async fn start(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError>;
    /// Deletes the sandbox.
    async fn delete(&self, s: &SandboxRef, op: OpId) -> Result<DeleteOutcome, RuntimeError>;
    /// Registers a provider in the workspace (design/08 §2.4, R48).
    async fn register_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRegistration,
        op: OpId,
    ) -> Result<ProviderRef, RuntimeError>;
    /// Rotates a provider's credential.
    async fn rotate_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRotation,
        op: OpId,
    ) -> Result<RotationReport, RuntimeError>;
    /// Deletes a provider.
    async fn delete_provider(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError>;
    /// A provider's labels, `None` when the workspace holds no provider of that name. Recovery
    /// reads `fort.io/provider-id` to tell a provider this Fort created from one it did not
    /// (design/08 §3.1).
    async fn provider_labels(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<Option<BTreeMap<String, String>>, RuntimeError>;
    /// A provider's refresh state.
    async fn provider_status(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<ProviderRuntimeStatus, RuntimeError>;
    /// The sandbox's events, until the stream ends.
    fn watch(&self, s: &SandboxRef) -> BoxStream<'static, RuntimeEvent>;
    /// Every Fort-labelled sandbox (RTM-003).
    async fn adopt(&self) -> Result<Vec<AdoptedSandbox>, RuntimeError>;
}

/// Sandbox → agent routing for evidence ingest (design/04 §3.6), written by the reconciler before
/// it records `deployed` and read by the ledger; created by fortd and shared (R78). Ended
/// sandboxes stay so late events still route.
#[derive(Debug, Default)]
pub struct SandboxIndex {
    inner: RwLock<IndexMaps>,
}

#[derive(Debug, Default)]
struct IndexMaps {
    by_id: HashMap<SandboxId, IndexEntry>,
    by_name: HashMap<SandboxName, (AgentId, Generation)>,
}

#[derive(Debug, Clone, Copy)]
struct IndexEntry {
    agent: AgentId,
    generation: Generation,
    ended: bool,
}

impl SandboxIndex {
    /// An empty index.
    pub fn new() -> Self {
        Self::default()
    }

    /// The agent generation of a sandbox id.
    pub fn get(&self, id: &SandboxId) -> Option<(AgentId, Generation)> {
        let maps = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        maps.by_id.get(id).map(|e| (e.agent, e.generation))
    }

    /// The agent generation of a sandbox name.
    pub fn by_name(&self, name: &SandboxName) -> Option<(AgentId, Generation)> {
        let maps = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        maps.by_name.get(name).copied()
    }

    /// Records a sandbox of `agent` at `generation`. A known id is replaced (a fresh record,
    /// not ended): the reconciler inserts once per sandbox it creates or adopts.
    pub fn insert(&self, id: SandboxId, name: SandboxName, agent: AgentId, generation: Generation) {
        let mut maps = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let entry = IndexEntry {
            agent,
            generation,
            ended: false,
        };
        maps.by_id.insert(id, entry);
        maps.by_name.insert(name, (agent, generation));
    }

    /// Marks a sandbox ended; it keeps routing.
    pub fn end(&self, id: &SandboxId) {
        let mut maps = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = maps.by_id.get_mut(id) {
            e.ended = true;
        }
    }

    /// True only if the sandbox is known and not ended; an unknown sandbox is not active.
    pub fn is_active(&self, id: &SandboxId) -> bool {
        let maps = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        maps.by_id.get(id).is_some_and(|e| !e.ended)
    }
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
