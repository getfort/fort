//! `PolicyEngine`, `Verdict` and `ToolCallContext` (design/01 §2.9, the one definition, R91).
//!
//! Implemented by `fort-warden-cedar::CedarEngine` and by [`crate::eval::ReferenceEngine`].

use std::any::Any;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use fort_core::policy_ir::{
    AgentKey, AskOptions, IrHash, PolicyIr, ReasonSlug, RuleId, ServerName,
};
use fort_core::{AgentId, BundleHash, EngineId};

use crate::authz_ir::{AuthzIr, AuthzRequest, AuthzVerdict};

/// A policy engine: loads a compiled IR and decides tool calls and human requests. Decisions
/// never fail: every engine error is [`VerdictOutcome::Error`], which the gate denies (ENF-011).
pub trait PolicyEngine: Send + Sync {
    /// The engine and its version, e.g. `"cedar@4.14.0"` (POL-010).
    fn id(&self) -> EngineId;
    /// Loads an IR; a bundle that cannot load is rejected before commit (design/01 §3.7).
    fn load(&self, ir: &PolicyIr) -> Result<LoadedPolicy, PolicyError>;
    /// Decides one tool call in the order of design/01 §2.9.
    fn decide_tool_call(&self, p: &LoadedPolicy, c: &ToolCallContext<'_>) -> Verdict;
    /// Reserved (design/02 §11); v0 returns `Error { Unsupported }`.
    fn decide_model_call(&self, p: &LoadedPolicy, c: &ModelCallContext) -> Verdict;
    /// Loads the human authorization IR (design/05).
    fn load_authz(&self, ir: &AuthzIr) -> Result<LoadedAuthz, PolicyError>;
    /// Decides one human or service-account request (design/05).
    fn authorize(&self, p: &LoadedAuthz, r: &AuthzRequest) -> AuthzVerdict;
    /// The generated engine artefacts, for `fort policy compile --emit`.
    fn export(&self, p: &LoadedPolicy) -> EngineArtifacts;
}

/// The output of [`PolicyEngine::load`]: identity fields plus engine-private state.
#[derive(Clone)]
pub struct LoadedPolicy {
    /// The engine that loaded it.
    pub engine: EngineId,
    /// The bundle it came from (LED-006).
    pub bundle_hash: BundleHash,
    /// The IR's semantic hash.
    pub ir_hash: IrHash,
    /// The IR version.
    pub ir_version: u32,
    inner: Arc<dyn Any + Send + Sync>,
}

impl LoadedPolicy {
    /// Wraps an engine's private state (Cedar: per-agent policy sets, schema, entities).
    pub fn new(
        engine: EngineId,
        bundle_hash: BundleHash,
        ir_hash: IrHash,
        ir_version: u32,
        inner: Arc<dyn Any + Send + Sync>,
    ) -> Self {
        Self {
            engine,
            bundle_hash,
            ir_hash,
            ir_version,
            inner,
        }
    }

    /// The engine-private state, for the engine to downcast.
    pub fn inner(&self) -> &(dyn Any + Send + Sync) {
        self.inner.as_ref()
    }
}

impl fmt::Debug for LoadedPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedPolicy")
            .field("engine", &self.engine)
            .field("bundle_hash", &self.bundle_hash)
            .field("ir_version", &self.ir_version)
            .finish_non_exhaustive()
    }
}

/// The output of [`PolicyEngine::load_authz`] (design/05): engine-private state.
#[derive(Clone)]
pub struct LoadedAuthz {
    /// The engine that loaded it.
    pub engine: EngineId,
    /// The `AuthzIr::revision` it was built from.
    pub revision: u64,
    inner: Arc<dyn Any + Send + Sync>,
}

impl LoadedAuthz {
    /// Wraps an engine's private state.
    pub fn new(engine: EngineId, revision: u64, inner: Arc<dyn Any + Send + Sync>) -> Self {
        Self {
            engine,
            revision,
            inner,
        }
    }

    /// The engine-private state, for the engine to downcast.
    pub fn inner(&self) -> &(dyn Any + Send + Sync) {
        self.inner.as_ref()
    }
}

impl fmt::Debug for LoadedAuthz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoadedAuthz")
            .field("engine", &self.engine)
            .field("revision", &self.revision)
            .finish_non_exhaustive()
    }
}

/// One tool call as the engine sees it. The ONE definition (R91); design/02 §4.3 maps the gate's
/// state onto it.
#[derive(Clone, Copy)]
pub struct ToolCallContext<'a> {
    /// The calling agent.
    pub agent: &'a AgentKey,
    /// The tool server.
    pub server: &'a ServerName,
    /// The tool name.
    pub tool: &'a str,
    /// The call's arguments. The gate always passes `Some(v)` (R94); `None` is for direct engine
    /// callers and evaluates as `{}`; a `Some` non-object is denied `arguments_not_object`.
    pub arguments: Option<&'a serde_json::Value>,
    /// A2A seam (design/13 §1.3): the calling agents, outermost first. Always empty in v0.
    pub caller_chain: &'a [AgentId],
}

/// Never prints the arguments (SEC-002).
impl fmt::Debug for ToolCallContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ToolCallContext")
            .field("agent", self.agent)
            .field("server", self.server)
            .field("tool", &self.tool)
            .finish_non_exhaustive()
    }
}

/// Reserved: a model call as the engine will see it (design/02 §11). Empty in v0.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct ModelCallContext {}

/// An engine decision, carrying what POL-010 and LED-006 record.
#[derive(Clone, Debug, PartialEq, Eq)]
#[must_use]
pub struct Verdict {
    /// The outcome.
    pub outcome: VerdictOutcome,
    /// The deciding engine (POL-010).
    pub engine: EngineId,
    /// The bundle the decision evaluated (LED-006).
    pub bundle_hash: BundleHash,
    /// The IR version.
    pub ir_version: u32,
}

impl Verdict {
    /// A verdict over `p`, carrying its engine, bundle hash and IR version (POL-010).
    pub fn new(p: &LoadedPolicy, outcome: VerdictOutcome) -> Self {
        Self {
            outcome,
            engine: p.engine.clone(),
            bundle_hash: p.bundle_hash,
            ir_version: p.ir_version,
        }
    }

    /// An `Error` verdict over `p`: the gate denies it `arc_fail_policy_<failure>`.
    pub fn error(p: &LoadedPolicy, failure: EngineFailure) -> Self {
        Self::new(p, VerdictOutcome::Error { failure })
    }
}

/// What the engine decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerdictOutcome {
    /// Allowed by these rules (sorted).
    Allow {
        /// The matching allow rules.
        rules: Vec<RuleId>,
    },
    /// Needs a human approval.
    Ask {
        /// The matching ask rules.
        rules: Vec<RuleId>,
        /// The rule's reason.
        reason: ReasonSlug,
        /// The combined ask options.
        options: AskOptions,
    },
    /// Denied; `rules` empty means default deny.
    Deny {
        /// The matching deny rules.
        rules: Vec<RuleId>,
        /// The reason.
        reason: ReasonSlug,
    },
    /// The engine failed; the gate denies `arc_fail_policy_<failure>` (ENF-011).
    Error {
        /// What failed.
        failure: EngineFailure,
    },
}

/// Why an engine could not decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EngineFailure {
    /// Evaluation error (POL-018).
    Eval,
    /// The request failed validation (POL-018).
    Request,
    /// An invariant failed.
    Internal,
    /// Not supported by this engine or build (reserved paths, skeleton bodies).
    Unsupported,
}

/// Why [`PolicyEngine::load`] or [`PolicyEngine::load_authz`] failed.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum PolicyError {
    /// The IR version is not supported.
    #[error("IR version {0} not supported")]
    IrVersion(u32),
    /// Generated engine artefacts failed validation: a compiler bug (E0901).
    #[error("generated engine artefacts failed validation: {0}")]
    Validation(String),
    /// An invariant failed.
    #[error("internal: {0}")]
    Internal(String),
    /// The body lands in a later task (M1 skeleton).
    #[error("not implemented")]
    NotImplemented,
}

/// The engine's generated artefacts, file name → content (`schema.cedarschema`,
/// `policies.cedar`), as `fort policy compile --emit` writes them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EngineArtifacts {
    /// File name → content.
    pub files: BTreeMap<String, String>,
}
