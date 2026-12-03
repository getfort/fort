//! The outbox facts the store itself adds to a unit of work (design/04 §2.3): `agent_desired`
//! at commit and probe-row creation, and the refusal, revocation and expiry entries of the rows
//! a unit changes. Every one is on the agent's stream with actor `system`.

use fort_core::approval::{Approval, Grant, RefusalReason};
use fort_core::ledger::payload::{
    AgentChange, AgentDesired, AgentSection, ApprovalExpired, ApprovalRefused, EntryBody,
    GrantExpired, GrantRevoked,
};
use fort_core::ledger::{Actor, Hash32, LedgerDraft, StreamRef};
use fort_core::runtime::ApplyId;
use fort_core::{AgentId, Generation};
use fort_store::StoreError;
use fort_store::types::{AgentRecord, TimestampMs};

fn on_agent(agent: AgentId, ts: TimestampMs, body: EntryBody) -> Result<LedgerDraft, StoreError> {
    LedgerDraft::new(
        StreamRef::Agent(agent).id(),
        ts,
        Actor::System {},
        None,
        body,
    )
    .map_err(|_| StoreError::Corrupt)
}

/// `agent_desired {apply_id, change, sections}` for `a`. An agent with no sandbox yet reports
/// generation 1, the one its first deploy creates.
pub(crate) fn agent_desired(
    a: &AgentRecord,
    apply_id: ApplyId,
    change: AgentChange,
    sections: &[AgentSection],
    ts: TimestampMs,
) -> Result<LedgerDraft, StoreError> {
    let body = EntryBody::AgentDesired(AgentDesired {
        generation: a.generation.unwrap_or(Generation::FIRST),
        bundle_hash: a.bundle_hash,
        intent_hash: Hash32::from_bytes(a.hashes.intent_hash),
        apply_id,
        change,
        sections: sections.to_vec(),
    });
    on_agent(a.agent.id, ts, body)
}

/// `approval_refused`.
pub(crate) fn approval_refused(
    a: &Approval,
    cause: RefusalReason,
    ts: TimestampMs,
) -> Result<LedgerDraft, StoreError> {
    let body = EntryBody::ApprovalRefused(ApprovalRefused {
        approval_id: a.id,
        cause,
    });
    on_agent(a.agent_id, ts, body)
}

/// `approval_expired`.
pub(crate) fn approval_expired(a: &Approval, ts: TimestampMs) -> Result<LedgerDraft, StoreError> {
    let body = EntryBody::ApprovalExpired(ApprovalExpired {
        approval_id: a.id,
        expired_at: ts,
    });
    on_agent(a.agent_id, ts, body)
}

/// `grant_revoked`.
pub(crate) fn grant_revoked(
    g: &Grant,
    cause: RefusalReason,
    ts: TimestampMs,
) -> Result<LedgerDraft, StoreError> {
    let body = EntryBody::GrantRevoked(GrantRevoked {
        grant_id: g.id,
        approval_id: g.approval_id,
        cause,
    });
    on_agent(g.agent_id, ts, body)
}

/// `grant_expired`.
pub(crate) fn grant_expired(g: &Grant, ts: TimestampMs) -> Result<LedgerDraft, StoreError> {
    let body = EntryBody::GrantExpired(GrantExpired {
        grant_id: g.id,
        approval_id: g.approval_id,
    });
    on_agent(g.agent_id, ts, body)
}
