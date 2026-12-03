//! Neutral gate types and traits (design/02 §2.3, §4.1): what the supervisor-middleware shell
//! hands the gate, what the gate answers, and how the reconciler, the API and the interceptor
//! shell keep the gate's state current. Implemented by `fort-warden-gate`; called through these
//! traits so neither the adapter nor the reconciler depends on it (architecture §B).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;

use crate::error::InvalidValue;
use crate::ids::{
    AgentId, AgentRef, ApprovalId, BundleHash, DecisionId, Generation, ProjectId, SandboxId,
};
use crate::limiter::Reservation;
use crate::policy_ir::{AgentKey, PolicyIr};
use crate::reason::{ReasonClass, ReasonCode, codes};
use crate::runtime::ApplyId;
use crate::time::MonotonicInstant;

/// One `EvaluateHttpRequest` from a sandbox supervisor, mapped from OpenShell's types by the
/// adapter (design/02 §3.1).
#[derive(Clone)]
pub struct EgressRequest {
    /// `RequestContext.sandbox_id` (authoritative; cross-checked with the JWT).
    pub sandbox_id: SandboxId,
    /// OpenShell's `UUIDv4` request id; correlation only.
    pub request_id: String,
    /// The middleware entry config of the sandbox's policy.
    pub entry: EntryConfig,
    /// Where the request goes.
    pub target: Target,
    /// Lowercase names, wire order, repeats preserved.
    pub headers: Vec<(String, String)>,
    /// The exact request body.
    pub body: Vec<u8>,
    /// Logging only, never authorisation.
    pub display: SandboxDisplay,
    /// Start of the internal decision deadline (design/02 §6.3).
    pub received_at: MonotonicInstant,
}

/// Header values and the body may carry tool arguments or credentials, so `Debug` shows only
/// their shape (SEC-002).
impl fmt::Debug for EgressRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(n, _)| n.as_str()).collect();
        f.debug_struct("EgressRequest")
            .field("sandbox_id", &self.sandbox_id)
            .field("request_id", &self.request_id)
            .field("entry", &self.entry)
            .field("target", &self.target)
            .field("header_names", &header_names)
            .field("body_len", &self.body.len())
            .field("display", &self.display)
            .field("received_at", &self.received_at)
            .finish()
    }
}

/// The middleware entry config: exactly these four keys on the wire (design/02 §2.3, R34).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryConfig {
    /// The agent the sandbox runs.
    pub agent_id: AgentId,
    /// Its generation.
    pub generation: Generation,
    /// Deployment identity, checked and recorded, never used to pick rules (POL-006, R58).
    pub bundle_hash: BundleHash,
    /// What the entry governs.
    pub kind: EntryKind,
}

/// The kind of a Fort middleware entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntryKind {
    /// `"mcp"`: the tool-call gate.
    Mcp,
    /// `"model"`: reserved for the model gate; rejected in v0.
    Model,
}

impl EntryKind {
    /// The entry-config wire text (design/02 §2.3): `"mcp"` or `"model"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mcp => "mcp",
            Self::Model => "model",
        }
    }
}

impl std::str::FromStr for EntryKind {
    type Err = InvalidValue;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "mcp" => Ok(Self::Mcp),
            "model" => Ok(Self::Model),
            _ => Err(InvalidValue::new("EntryKind", "must be mcp or model")),
        }
    }
}

/// The request target as admitted by OpenShell. `Debug` shows the query's length only: a
/// query string can carry credentials (SEC-002).
#[derive(Clone, PartialEq, Eq)]
pub struct Target {
    /// `http` or `https`.
    pub scheme: Scheme,
    /// Lowercase, no trailing dot.
    pub host: String,
    /// The port.
    pub port: u16,
    /// The HTTP method.
    pub method: HttpMethod,
    /// Already canonicalised by OpenShell's path module.
    pub path: String,
    /// Raw, without `?`.
    pub query: String,
}

impl fmt::Debug for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Target")
            .field("scheme", &self.scheme)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("method", &self.method)
            .field("path", &self.path)
            .field("query_len", &self.query.len())
            .finish()
    }
}

/// A target scheme (`ws`/`wss` are rejected before this type).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// `http`.
    Http,
    /// `https`.
    Https,
}

/// The HTTP method of a gated request.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum HttpMethod {
    /// `GET` (MCP receive stream).
    Get,
    /// `POST` (MCP messages).
    Post,
    /// `DELETE` (MCP session termination).
    Delete,
    /// Anything else, uppercase.
    Other(String),
}

impl HttpMethod {
    /// Maps a wire method, uppercasing it first, so `Other` is always uppercase.
    pub fn from_wire(method: &str) -> Self {
        let upper = method.to_ascii_uppercase();
        match upper.as_str() {
            "GET" => Self::Get,
            "POST" => Self::Post,
            "DELETE" => Self::Delete,
            _ => Self::Other(upper),
        }
    }

    /// The uppercase method text.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Delete => "DELETE",
            Self::Other(m) => m,
        }
    }
}

/// Display names of the sandbox; logging only, never authorisation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxDisplay {
    /// OpenShell sandbox name.
    pub sandbox_name: String,
    /// OpenShell workspace name.
    pub workspace: String,
}

/// The gate's answer. Anything but `Allow` reaches the agent as an HTTP 403 with the reason code
/// ([`GateDecision::code`]). `Ask` has no code field: its code is derived from the approval, and a
/// `Deny` code is a [`DenyCode`], which is never `arc_ask_*`, so the two cannot be confused.
///
/// ```compile_fail
/// # use fort_core::gate::GateDecision;
/// # let id: fort_core::ids::ApprovalId = "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap();
/// let _ = GateDecision::Deny { code: fort_core::reason::ReasonCode::ask(id) };
/// ```
///
/// The same call through [`DenyCode`] compiles, so the failure above is the type:
///
/// ```
/// # use fort_core::gate::{DenyCode, GateDecision};
/// # let id: fort_core::ids::ApprovalId = "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap();
/// let _ = GateDecision::Deny { code: DenyCode::new(fort_core::reason::ReasonCode::ask(id)) };
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub enum GateDecision {
    /// Forward the request; on the relay host `stamp` is always `Some` (ENF-005).
    Allow {
        /// The relay attestation.
        stamp: Option<Attestation>,
    },
    /// Refuse.
    Deny {
        /// Why.
        code: DenyCode,
    },
    /// Refuse until a human approves; the agent sees `arc_ask_<approval>`.
    Ask {
        /// The approval opened or reused.
        approval: ApprovalId,
    },
}

impl GateDecision {
    /// `Ask` for `approval`.
    pub fn ask(approval: ApprovalId) -> Self {
        Self::Ask { approval }
    }

    /// `Deny` with `code` ([`DenyCode::new`]: an `arc_ask_*` code becomes `arc_fail_internal`).
    pub fn deny(code: ReasonCode) -> Self {
        Self::Deny {
            code: DenyCode::new(code),
        }
    }

    /// The reason code the agent sees: `None` for `Allow`, `arc_ask_<approval>` for `Ask`.
    pub fn code(&self) -> Option<ReasonCode> {
        match self {
            Self::Allow { .. } => None,
            Self::Deny { code } => Some(code.as_code().clone()),
            Self::Ask { approval } => Some(ReasonCode::ask(*approval)),
        }
    }
}

/// The code of a `Deny`: any reason code but `arc_ask_*`, which only an `Ask` carries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DenyCode(ReasonCode);

impl DenyCode {
    /// Wraps `code`. An `arc_ask_*` code is not a denial, so it becomes `arc_fail_internal`.
    pub fn new(code: ReasonCode) -> Self {
        if code.class() == ReasonClass::Ask {
            Self(codes::FAIL_INTERNAL)
        } else {
            Self(code)
        }
    }

    /// The reason code.
    pub fn as_code(&self) -> &ReasonCode {
        &self.0
    }
}

impl From<DenyCode> for ReasonCode {
    fn from(c: DenyCode) -> Self {
        c.0
    }
}

/// The full `x-fort-attest` header value (design/02 §7).
#[derive(Clone, PartialEq, Eq)]
pub struct Attestation {
    /// `v1.<claims_b64>.<mac_b64>`.
    pub header_value: String,
}

/// A valid attestation is a single-use credential for the relay; `Debug` hides it.
impl fmt::Debug for Attestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Attestation([redacted])")
    }
}

/// The tool-call gate (design/02 §4). Never fails: every error is a `Deny` (ENF-011).
#[async_trait]
pub trait ToolCallGate: Send + Sync {
    /// Decides one request.
    async fn evaluate(&self, r: EgressRequest) -> GateDecision;
}

/// Reserved: the model-call gate (design/02 §11). Not implemented in v0.
#[async_trait]
pub trait ModelCallGate: Send + Sync {
    /// Decides one provider request.
    async fn evaluate(&self, r: EgressRequest) -> GateDecision;
}

/// IR names → daemon identities of one bundle (R80): from `BundleRepo::commit_apply` (apply),
/// `ProbeRepo::create_rows` (probe) or `AgentRepo` (start-up). [`check_agent_ids`] states what a
/// valid map is.
pub type AgentIds = BTreeMap<AgentKey, AgentRef>;

/// A gate-registry call failed.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum GateError {
    /// The engine could not load the IR.
    #[error("policy load failed")]
    Load {
        /// Engine diagnostics (no secrets: the IR holds none).
        detail: String,
    },
    /// Agents of the IR missing from the `AgentIds` map, entries whose names differ from their
    /// key, or entries sharing an id ([`check_agent_ids`]).
    #[error("agent ids missing")]
    IdsMismatch {
        /// The missing, inconsistent or id-sharing keys, in key order.
        missing: Vec<AgentKey>,
    },
    /// The agent is not known to the gate.
    #[error("unknown agent")]
    UnknownAgent,
    /// An invariant failed.
    #[error("internal")]
    Internal,
}

/// Checks an `AgentIds` map against the IR it is loaded with (R80): every agent of `ir` has an
/// entry, every entry's project and agent names equal its key, and no two entries share an
/// `AgentId`, so one agent's rules can never be bound to another agent's id. Used by
/// `load_bundle` and `load_probe_bundle`. The error lists each bad key once, in key order.
pub fn check_agent_ids(ir: &PolicyIr, ids: &AgentIds) -> Result<(), GateError> {
    let missing = ir
        .projects
        .values()
        .flat_map(|p| p.agents.values())
        .map(|a| &a.key)
        .filter(|k| !ids.contains_key(*k));
    let inconsistent = ids.iter().filter(|(k, r)| r.key() != **k).map(|(k, _)| k);
    let mut by_id: BTreeMap<AgentId, Vec<&AgentKey>> = BTreeMap::new();
    for (k, r) in ids {
        by_id.entry(r.id).or_default().push(k);
    }
    let shared = by_id.into_values().filter(|ks| ks.len() > 1).flatten();
    let bad: BTreeSet<&AgentKey> = missing.chain(inconsistent).chain(shared).collect();
    if bad.is_empty() {
        Ok(())
    } else {
        Err(GateError::IdsMismatch {
            missing: bad.into_iter().cloned().collect(),
        })
    }
}

/// How the reconciler, the API and the interceptor shell update the gate (design/02 §4.1). The
/// executor's call points are design/06 §3.11 "Gate registry calls".
#[async_trait]
pub trait GateRegistry: Send + Sync {
    /// Replaces the single active bundle (R58), refreshes the `AgentView` of every id, then runs
    /// `ApprovalBook::rebase` against it and returns only after that (R72). `apply_id` is the
    /// apply that made `hash` active: every approval opened under this bundle records it as its
    /// `opening_apply` (APR-003 rule b; owner decision on #136).
    async fn load_bundle(
        &self,
        hash: BundleHash,
        apply_id: ApplyId,
        ir: Arc<PolicyIr>,
        ids: Arc<AgentIds>,
    ) -> Result<(), GateError>;

    /// Loads the `doctor --probe` bundle into the probe-only slot, consulted only for agents of
    /// `project` (R60, R70, R74); also tells the approval book the probe project (R84).
    async fn load_probe_bundle(
        &self,
        project: ProjectId,
        hash: BundleHash,
        ir: Arc<PolicyIr>,
        ids: Arc<AgentIds>,
        tap: Arc<dyn ProbeTap>,
    ) -> Result<(), GateError>;

    /// Empties the probe slot.
    async fn unload_probe_bundle(&self);

    /// The active bundle's hash and IR, exactly what decisions evaluate; `None` before the first
    /// apply. Never the probe slot. Serves `ExplainAgent` (TRU-001).
    fn active(&self) -> Option<(BundleHash, Arc<PolicyIr>)>;

    /// A deployment of `agent` at `generation` is starting; creates its `AgentView` (R80).
    async fn stage_deployment(
        &self,
        agent: &AgentRef,
        generation: Generation,
        bundle: BundleHash,
        sandbox: Option<SandboxId>,
    ) -> Result<(), GateError>;

    /// Binds a sandbox to an agent generation (idempotent).
    async fn bind_sandbox(
        &self,
        sandbox: SandboxId,
        agent: AgentId,
        generation: Generation,
        bundle: BundleHash,
    ) -> Result<(), GateError>;

    /// The staged deployment is live.
    async fn commit_deployment(&self, agent: AgentId, generation: Generation, bundle: BundleHash);

    /// The sandbox is gone.
    async fn end_sandbox(&self, sandbox: SandboxId);

    /// The agent left the bundle.
    async fn remove_agent(&self, agent: AgentId);

    /// Whether `(agent, generation, bundle)` is a staged or live deployment, for the middleware's
    /// `ValidateConfig` (design/02 §2.1 steps 4–6, ENF-019). The default answers `NotStaged`, so
    /// validation refuses until the gate's registry answers (fail closed; owner decision on
    /// #119, M04a implements it).
    fn deployment(
        &self,
        agent: AgentId,
        generation: Generation,
        bundle: BundleHash,
    ) -> DeploymentState {
        let _ = (agent, generation, bundle);
        DeploymentState::NotStaged
    }
}

/// What the gate knows of one `(agent, generation, bundle)` (design/02 §2.1 `ValidateConfig`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DeploymentState {
    /// A deployment being created.
    Staged,
    /// A running sandbox is bound to it.
    Live,
    /// The bundle and agent are known, but this generation is neither staged nor live.
    NotStaged,
    /// The bundle is known and does not contain the agent.
    AgentNotInBundle,
    /// No stored bundle has this hash.
    BundleUnknown,
}

/// Receives the `report` calls of `doctor --probe` agents (design/16 §3.2, R70). Implemented by
/// the probe runner's collector.
pub trait ProbeTap: Send + Sync {
    /// Non-blocking (called on the hot path after the decision is final): keeps the first report
    /// per agent in a bounded buffer and drops the rest. Never fails, never awaits.
    fn deliver(&self, agent: AgentId, report: serde_json::Value);
}

/// Reserved agent-to-agent seam (design/13 §2.4; built after v0): an A2A call as the gate sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A2aCall {
    /// The calling agent.
    pub caller: AgentId,
    /// Its generation.
    pub caller_gen: Generation,
    /// The called agent.
    pub callee: AgentId,
    /// Its generation.
    pub callee_gen: Generation,
    /// 1 = not made while the caller serves an inbound A2A call.
    pub depth: u8,
    /// Root decisions of the in-flight chains attributed to this call.
    pub roots: Vec<DecisionId>,
    /// Agents on those chains (cycle checks).
    pub chain: Vec<AgentId>,
}

/// Reserved (design/13): the in-flight chains in which an agent is currently a callee.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attribution {
    /// The deepest chain depth.
    pub depth: u8,
    /// Root decision ids.
    pub roots: Vec<DecisionId>,
    /// Agents on the chains.
    pub chain: Vec<AgentId>,
}

/// Reserved (design/13): why an A2A call was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum A2aRefusal {
    /// Chain too deep.
    Depth,
    /// The callee is already on the chain.
    Cycle,
    /// The caller has too many calls in flight.
    CallerBusy,
    /// The callee has too many calls in flight.
    CalleeBusy,
    /// The callee is not running.
    CalleeUnavailable,
    /// A chain member is stopped.
    TreeStopped,
}

/// Reserved (design/13 §2.4): the in-flight A2A registry the gate, the relay and the stop switch
/// share; implemented by `fort-toolhost::a2a::InflightRegistry`. No implementation in v0.
pub trait Inflight: Send + Sync {
    /// The chains in which `caller` is currently a callee.
    fn attribute(&self, caller: AgentId) -> Attribution;
    /// Checks caps and cycles and reserves a slot for decision `did`.
    fn reserve(&self, call: &A2aCall, did: DecisionId) -> Result<Reservation, A2aRefusal>;
    /// The relay verified the attestation and is forwarding.
    fn start(&self, did: DecisionId) -> Result<(), A2aRefusal>;
    /// The response ended or failed.
    fn finish(&self, did: DecisionId);
    /// Cancels in-flight calls of or through `agent` (stop switch).
    fn abort_for(&self, agent: AgentId) -> Vec<DecisionId>;
}

#[cfg(test)]
#[path = "gate_tests.rs"]
mod tests;
