//! Agents, sandboxes and the runtime op journal (design/06).

use async_trait::async_trait;
use fort_core::runtime::{IntentHashes, OpId, SandboxName, WorkspaceRef};
use fort_core::{AgentId, SandboxId};

use crate::error::StoreError;
use crate::types::{
    AgentQuery, AgentRecord, AgentStatus, AgentTransition, BeginGeneration, LinkSandbox,
    NewRuntimeOp, OpOutcome, PageOf, RecordPolicy, RestartWrite, RuntimeOp, SandboxRecord,
    TimestampMs,
};

/// `agents` (design/06).
#[async_trait]
pub trait AgentRepo: Send + Sync {
    /// Agents of one org, by project and name.
    async fn list(&self, q: AgentQuery) -> Result<PageOf<AgentRecord>, StoreError>;
    /// One agent, live or soft-deleted.
    async fn get(&self, id: AgentId) -> Result<Option<AgentRecord>, StoreError>;
    /// Every live agent the reconciler converges, excluding project `fort-probe` (design/06
    /// §3.5.1).
    async fn desired_all(&self) -> Result<Vec<AgentRecord>, StoreError>;
    /// Compare-and-swap on `(status, generation)` (see [`AgentTransition`]).
    async fn transition(&self, t: AgentTransition) -> Result<AgentRecord, StoreError>;
    /// CAS, then `generation += 1`, `status = creating` and a `create_sandbox` op `issued`.
    async fn begin_generation(
        &self,
        b: BeginGeneration,
    ) -> Result<(AgentRecord, RuntimeOp), StoreError>;
    /// Sets the intent hashes of each listed live, non-probe agent; rows whose hashes already
    /// match are skipped and not counted. Only the start-up re-hash calls it (design/06
    /// §3.13, R90).
    async fn refresh_intent_hashes(
        &self,
        updates: &[(AgentId, IntentHashes)],
    ) -> Result<u32, StoreError>;
    /// In one transaction, sets the agent's `restart_request` only (never its counters, status
    /// or generation) and, with `r.key`, inserts the request's record with `r.result_json`. An
    /// unknown or removed agent is `NotFound`; an unexpired record of the id is
    /// `Constraint("api_requests")`; either way nothing is written. A pending `Recreate` is
    /// never replaced by an in-place request (the recreate subsumes it); the record is still
    /// inserted.
    async fn request_restart(&self, r: RestartWrite) -> Result<(), StoreError>;
}

/// `sandboxes` (design/06).
#[async_trait]
pub trait SandboxMapRepo: Send + Sync {
    /// The agent's live sandbox (at most one, RTM-008).
    async fn live_for_agent(&self, a: AgentId) -> Result<Option<SandboxRecord>, StoreError>;
    /// A sandbox by OpenShell id, live or ended.
    async fn by_sandbox_id(&self, id: &SandboxId) -> Result<Option<SandboxRecord>, StoreError>;
    /// A sandbox by workspace and name.
    async fn by_name(
        &self,
        ws: &WorkspaceRef,
        n: &SandboxName,
    ) -> Result<Option<SandboxRecord>, StoreError>;
    /// Every live sandbox (gate and relay index at start).
    async fn live_all(&self) -> Result<Vec<SandboxRecord>, StoreError>;
    /// Inserts the sandbox, `op → succeeded` and the agent's status (see [`LinkSandbox`]).
    async fn link(&self, l: LinkSandbox) -> Result<SandboxRecord, StoreError>;
    /// [`Self::link`], only while the agent's status is still `expected`: one changed since it
    /// was read (an apply in between) is `Conflict`, and nothing is written. A store that does
    /// not implement it answers `NotImplemented`: nothing is linked, never a `Conflict` a caller
    /// could read as "not linkable" (fail closed).
    async fn link_expecting(
        &self,
        l: LinkSandbox,
        expected: AgentStatus,
    ) -> Result<SandboxRecord, StoreError> {
        let _ = (l, expected);
        Err(StoreError::NotImplemented)
    }
    /// Records a successful policy load on a live sandbox.
    async fn record_policy(&self, p: RecordPolicy) -> Result<(), StoreError>;
    /// Ends a live sandbox (else `Conflict`).
    async fn end(&self, id: &SandboxId, at: TimestampMs) -> Result<(), StoreError>;
}

/// `runtime_ops`: the op journal (RTM-002, RTM-006).
#[async_trait]
pub trait RuntimeOpRepo: Send + Sync {
    /// A new `issued` op; an existing id is `Constraint`.
    async fn issue(&self, op: NewRuntimeOp) -> Result<RuntimeOp, StoreError>;
    /// Atomically records an exact original legacy postcondition without ownership.
    async fn observe_legacy_stop(
        &self,
        _expected: RuntimeOp,
        _observation: crate::types::LegacyStopObservationV1,
        _now: TimestampMs,
    ) -> Result<crate::types::StopJournal, StoreError> {
        Err(StoreError::NotImplemented)
    }
    /// Atomically inserts a Stop and its strict versioned target/owner context.
    async fn issue_stop(
        &self,
        _op: NewRuntimeOp,
        _context: crate::types::StopContextV1,
    ) -> Result<RuntimeOp, StoreError> {
        Err(StoreError::NotImplemented)
    }
    /// Atomically inserts a Stop for an unnamed target and its version-two context.
    async fn issue_unnamed_stop(
        &self,
        _op: NewRuntimeOp,
        _context: crate::types::StopContextV2,
    ) -> Result<RuntimeOp, StoreError> {
        Err(StoreError::NotImplemented)
    }
    /// Reads exact Stop context; malformed data never becomes an empty legacy row.
    async fn stop_journal(
        &self,
        _id: OpId,
    ) -> Result<Option<crate::types::StopJournal>, StoreError> {
        Err(StoreError::NotImplemented)
    }
    /// Atomic expected-value settlement; identical committed retries succeed.
    async fn finish_stop(
        &self,
        _id: OpId,
        _expected: Option<crate::types::StopSettlementV1>,
        _settlement: crate::types::StopSettlementV1,
        _now: TimestampMs,
    ) -> Result<crate::types::StopJournal, StoreError> {
        Err(StoreError::NotImplemented)
    }
    /// Strict legacy-only CAS; never infer no-call from an attempted unknown row.
    async fn abandon_unsent_stop(
        &self,
        _expected: RuntimeOp,
        _now: TimestampMs,
    ) -> Result<RuntimeOp, StoreError> {
        Err(StoreError::NotImplemented)
    }
    /// Every `issued` op, oldest first; owned Stop recovery never grants same-ID replay.
    async fn open_ops(&self) -> Result<Vec<RuntimeOp>, StoreError>;
    /// Recovery obligations since (inclusive), ordered by `(updated_at, id)`.
    /// Sent abandoned/uncertain failed writes, plus sent Stop failures except `denied`/`not_found`.
    /// Owned Stops instead follow settlement debt: includes Issued with attempts=0,
    /// interrupted/uncertain returned calls and pending-return observations; excludes
    /// terminal owned settlements and legacy-observed rows (docs/plans/M08s1/stop-protocol.md §6.5).
    /// Unsupported repositories must keep admission held rather than return empty.
    async fn unsettled_writes(&self, _since: TimestampMs) -> Result<Vec<RuntimeOp>, StoreError> {
        Err(StoreError::NotImplemented)
    }
    /// The op `id` in any state, or `None` (the interceptor's attribution check, design/07
    /// §3.6).
    async fn get(&self, id: OpId) -> Result<Option<RuntimeOp>, StoreError>;
    /// Counts one more attempt of an `issued` op (`NotFound` for an unknown id).
    async fn attempt(&self, id: OpId) -> Result<RuntimeOp, StoreError>;
    /// Ends an `issued` op (else `Conflict`).
    async fn finish(&self, id: OpId, o: OpOutcome, now: TimestampMs) -> Result<(), StoreError>;
    /// Deletes up to `limit` final ops last changed before `before` (30-day retention).
    async fn purge_final_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError>;
}
