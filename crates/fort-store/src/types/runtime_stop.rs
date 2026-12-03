//! Version-one durable Stop ownership; a stored purpose is never live permission.
use fort_core::ledger::Hash32;
use fort_core::runtime::{ApplyId, OpId, SandboxRef};
use fort_core::{AgentId, BundleHash, Generation, StopId};

use super::{OpOutcome, RuntimeOp, TimestampMs};

/// Exact original target, including rowless identities without invented foreign keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopTargetIdentity {
    /// The validated agent label or mapped agent.
    pub agent: AgentId,
    /// Original generation.
    pub generation: Generation,
    /// Workspace/name and a mandatory original sandbox ID.
    pub sandbox: SandboxRef,
    /// The provenance whose labels must still match.
    pub origin: StopOrigin,
    /// Exact probe run, when applicable.
    pub probe: Option<ApplyId>,
    /// An agent stream/FK exists for this operation.
    pub agent_row: bool,
}

impl StopTargetIdentity {
    /// The `runtime_ops.payload_digest` every Stop of this target carries: SHA-256 over the
    /// fields `fort/runtime-op/v1`, `stop_sandbox`, workspace and name, each length-prefixed
    /// (u64, big-endian), exactly as the reconciler's `PayloadDigest` writes them. A Stop
    /// row and its context must agree on it, so one target's context never settles another's.
    #[must_use]
    pub fn stop_payload_digest(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        let mut hash = Sha256::new();
        for field in [
            "fort/runtime-op/v1",
            "stop_sandbox",
            self.sandbox.workspace.as_str(),
            self.sandbox.name.as_str(),
        ] {
            let len = u64::try_from(field.len()).unwrap_or(u64::MAX);
            hash.update(len.to_be_bytes());
            hash.update(field.as_bytes());
        }
        hash.finalize().into()
    }
}

/// Registration origin, retained across restart rather than inferred from today's name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopOrigin {
    /// An immutable sandbox mapping.
    Mapped,
    /// Managed runtime discovery, without a mapped agent row.
    Discovered,
    /// A proven create operation and its returned identity.
    Creating {
        /// The original create request.
        create_op: OpId,
    },
}

/// Immutable metadata for the existing agent-stream evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopEvidenceIdentity {
    /// Bundle that owns the target generation.
    pub bundle_hash: BundleHash,
    /// Original runtime intent.
    pub intent_hash: Hash32,
}

/// A restriction episode's cause; these values do not themselves grant authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RestrictionStopCause {
    /// Current switch, with a cached persisted ID when available.
    Switch {
        /// Unknown persisted ID uses the existing generic intent.
        stop: Option<StopId>,
    },
    /// Gateway-wide policy.
    GlobalPolicy,
    /// Known loss of negotiated governance.
    GovernanceLoss,
}

/// Existing legitimate worker purposes, separately revalidated before dispatch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkerStopPurpose {
    /// A restrictive planner row, including crash-loop handling.
    PlannerStop,
    /// An in-place restart or gateway-recovery Stop/Start.
    StopBeforeStart,
    /// Removal or recreate's Stop before deletion.
    Removal,
    /// Cleanup of a failed gate-registry bind.
    BindCleanup,
    /// Existing confirmation of an already stopped agent.
    ConfirmStopped,
    /// The `drift_action = stop` hold: a sandbox kept stopped under another's policy.
    DriftHold,
    /// A sandbox created under another OpenShell version than the pinned one (M26a): it may
    /// not run again, whatever the agent's status. Revalidated by a fresh read of that exact
    /// sandbox's version label, never by status.
    RuntimeUpgrade,
}

/// Why a Stop with no agent row and no restriction cause was issued: each purpose is
/// revalidated against live facts before the call, never taken from the stored value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NonWorkerStopPurpose {
    /// Quarantine of a managed sandbox that no agent owns.
    OrphanQuarantine,
    /// A probe sandbox of a run that no longer has rows.
    ProbeAbsentRun {
        /// The exact probe run.
        run: ApplyId,
    },
}

/// Durable recovery ownership, never a reconstructed executable capability.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopOwner {
    /// Independent restriction actor.
    Restriction {
        /// Original target restriction episode.
        episode: u64,
        /// Original observation epoch.
        observation: u64,
        /// Cause bound before issuance.
        cause: RestrictionStopCause,
    },
    /// Existing worker workflow.
    Worker {
        /// Current authority must be rederived from live worker facts.
        purpose: WorkerStopPurpose,
        /// Prior operation, for a fresh retry; not permission to replay it.
        predecessor: Option<OpId>,
    },
    /// A Stop for a sandbox that has no agent row, outside any restriction cause.
    NonWorker {
        /// Current authority must be rederived from live facts.
        purpose: NonWorkerStopPurpose,
        /// Prior operation, for a fresh retry; not permission to replay it.
        predecessor: Option<OpId>,
    },
}

/// The strict version-one context envelope, atomically inserted with its Stop op.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopContextV1 {
    /// Explicit random service lifetime, not a convention encoded in op-ID text.
    pub lifetime: OpId,
    /// Complete original verification identity.
    pub target: StopTargetIdentity,
    /// Purpose and episode ownership.
    pub owner: StopOwner,
    /// Mandatory for an existing agent stream; optional only for system intent.
    pub evidence: Option<StopEvidenceIdentity>,
}

/// The exact target of a Stop for a managed sandbox whose labels cannot name an agent and a
/// generation: no agent, no generation, only the sandbox and a digest of what labels it had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnnamedStopTarget {
    /// Workspace, name and a mandatory original sandbox id.
    pub sandbox: SandboxRef,
    /// SHA-256 over the sorted `fort.io/*` label pairs: a changed label set is another identity.
    pub labels_digest: [u8; 32],
    /// Exact probe run, when it carried one.
    pub probe: Option<ApplyId>,
}

/// The strict version-two context envelope, for an unnamed target only. Written by
/// `issue_unnamed_stop`; every other Stop row stays version one, byte for byte. Its owner is always
/// a non-worker orphan quarantine, and it has no agent row, no generation and no evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopContextV2 {
    /// Explicit random service lifetime, as in version one.
    pub lifetime: OpId,
    /// The exact target.
    pub target: UnnamedStopTarget,
    /// Must be `NonWorker { OrphanQuarantine, .. }`.
    pub owner: StopOwner,
}

/// Positive private no-call outcomes; restart counters alone never prove these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopNotIssued {
    /// The exact live purpose ceased to authorize the write.
    ObsoletePurpose,
    /// Final exact identity/proof no longer matched.
    IdentityMismatch,
}

/// Why the operation's outcome is known; observation does not invent a call answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StopSettlementBasis {
    /// An actual returned Runtime call outcome.
    RpcReturned,
    /// The original exact target was observed stopped.
    ObservedStopped {
        /// Frozen observation time, retained verbatim across storage retries.
        at: TimestampMs,
    },
    /// An authoritative lookup proved the original target absent.
    ObservedAbsent {
        /// Frozen observation time.
        at: TimestampMs,
    },
    /// The call owner drained without an answer; not a fabricated Runtime failure.
    CallInterrupted,
    /// The private invoker positively proved that it never polled the raw call.
    NotIssued {
        /// Exact no-call reason.
        reason: StopNotIssued,
    },
}

/// Monotonic returned/observed evidence, stored atomically with the operation state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopSettlementV1 {
    /// Journal outcome, which may be established by an exact observed postcondition.
    pub outcome: OpOutcome,
    /// Evidence basis for that outcome.
    pub basis: StopSettlementBasis,
    /// A genuinely retained answer, preserved even if observation settles first.
    pub returned: Option<OpOutcome>,
    /// The current local call can still provide an answer; retention must wait.
    pub return_pending: bool,
}

/// One Stop's journal, optional genuine legacy context and retained settlement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopJournal {
    /// Existing operation fields/request identity are unchanged.
    pub op: RuntimeOp,
    /// None means an actual legacy row, never an implicit permission.
    pub context: Option<StopContextV1>,
    /// The version-two context of an unnamed target. At most one of `context` and `unnamed`.
    pub unnamed: Option<StopContextV2>,
    /// The stored context text exactly as written: the compare-and-swap value of a settlement,
    /// whichever version it is.
    pub context_raw: Option<String>,
    /// A final-looking row may still owe uncertain or pending-return recovery.
    pub settlement: Option<StopSettlementV1>,
    /// Recovery-only evidence; never an owned context or executable purpose.
    pub legacy_observation: Option<LegacyStopObservationV1>,
}

/// A legacy postcondition, not a recovered answer from the original Runtime call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LegacyStopPostcondition {
    /// The independently bound original target was observed stopped.
    ObservedStopped {
        /// Frozen observation time.
        at: TimestampMs,
    },
    /// Authoritative absence of the independently bound original target.
    ObservedAbsent {
        /// Frozen observation time.
        at: TimestampMs,
    },
}
/// Strict version-one recovery proof with no owner, lifetime or dispatch authority.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LegacyStopObservationV1 {
    /// Complete pre-recovery row, preserving original error, state and counters.
    pub original: RuntimeOp,
    /// Exact original mapped ordinary target; probe/rowless ambiguity refuses.
    pub target: StopTargetIdentity,
    /// Creation time of the retained unique agent/generation mapping.
    pub mapping_created_at: TimestampMs,
    /// Metadata of the bound observed generation, not an invented call context.
    pub evidence: StopEvidenceIdentity,
    /// Frozen postcondition evidence; never an RPC success claim.
    pub postcondition: LegacyStopPostcondition,
}
