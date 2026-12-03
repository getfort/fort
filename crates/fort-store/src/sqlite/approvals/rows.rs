//! Rows of `approvals`, `approval_decisions`, `grants` and `step_up_challenges` and the column
//! conversions every approval-side module shares. A stored value that fails its `fort-core`
//! validation is `StoreError::Corrupt`.

use std::str::FromStr;

use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalOrigin, BindingDigest, Grant, SlackRef,
    StepUpChallenge, StepUpMethod,
};
use fort_core::identity::IssuerName;
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::policy_ir::RuleId;
use fort_core::{
    ActorRef, AgentId, ApprovalId, BundleHash, DecisionId, Generation, OrgId, SandboxId,
};
use sqlx::{Sqlite, Transaction};

use super::super::pool::{SqliteDb, driver_error};
use crate::error::StoreError;
use crate::types::TimestampMs;

/// A write transaction on the single writer connection.
pub(in crate::sqlite) type Tx = Transaction<'static, Sqlite>;

/// Begins a transaction on `db`'s writer.
pub(in crate::sqlite) async fn begin(db: &SqliteDb) -> Result<Tx, StoreError> {
    db.writer().begin().await.map_err(db_error)
}

/// Commits `tx`.
pub(in crate::sqlite) async fn commit(tx: Tx) -> Result<(), StoreError> {
    tx.commit().await.map_err(db_error)
}

/// A driver failure, logged without the statement's values (SEC-002).
#[allow(
    clippy::needless_pass_by_value,
    reason = "the `map_err` adapter of every statement"
)]
pub(in crate::sqlite) fn db_error(err: sqlx::Error) -> StoreError {
    let mapped = driver_error(&err);
    tracing::warn!(error = ?mapped, "state.db statement failed");
    mapped
}

/// A write that a key, FK or CHECK rejected is `Constraint(name)`; every other failure maps
/// as [`db_error`]. The repositories check the named rules first, so `name` is the fallback.
pub(in crate::sqlite) fn constraint(name: &'static str) -> impl Fn(sqlx::Error) -> StoreError {
    move |err| match &err {
        sqlx::Error::Database(e) if e.code().as_deref().is_some_and(is_constraint) => {
            StoreError::Constraint(name)
        }
        _ => db_error(err),
    }
}

/// `SQLITE_CONSTRAINT` and its extended codes.
fn is_constraint(code: &str) -> bool {
    code.parse::<i32>().is_ok_and(|c| c & 0xff == 19)
}

/// A stored text parsed with its `fort-core` type.
pub(in crate::sqlite) fn parse<T: FromStr>(s: &str) -> Result<T, StoreError> {
    s.parse().map_err(|_| StoreError::Corrupt)
}

/// An optional stored text parsed with its `fort-core` type.
pub(in crate::sqlite) fn parse_opt<T: FromStr>(s: Option<&str>) -> Result<Option<T>, StoreError> {
    s.map(parse).transpose()
}

pub(in crate::sqlite) const fn ts(ms: i64) -> TimestampMs {
    TimestampMs::from_millis(ms)
}

pub(in crate::sqlite) fn ts_opt(ms: Option<i64>) -> Option<TimestampMs> {
    ms.map(TimestampMs::from_millis)
}

pub(in crate::sqlite) fn generation(g: i64) -> Result<Generation, StoreError> {
    u64::try_from(g)
        .ok()
        .and_then(|g| Generation::new(g).ok())
        .ok_or(StoreError::Corrupt)
}

/// A generation as stored (`INTEGER`; at most 2^53 − 1, so it always fits).
pub(in crate::sqlite) fn gen_col(g: Generation) -> i64 {
    i64::try_from(g.get()).unwrap_or(i64::MAX)
}

pub(in crate::sqlite) fn uint(n: i64) -> Result<u32, StoreError> {
    u32::try_from(n).map_err(|_| StoreError::Corrupt)
}

pub(in crate::sqlite) fn bytes32(b: &[u8]) -> Result<[u8; 32], StoreError> {
    b.try_into().map_err(|_| StoreError::Corrupt)
}

/// One `approvals` row, every column (the `SELECT` lists in `approvals.rs` name them in order).
pub(in crate::sqlite) struct ApprovalRow {
    pub id: String,
    pub org_id: String,
    pub project_id: String,
    pub agent_id: String,
    pub generation: i64,
    pub bundle_hash: Vec<u8>,
    pub grant_hash: Vec<u8>,
    pub server_json: String,
    pub tool: String,
    pub call_jcs: String,
    pub rule_ids_json: String,
    pub required_approvals: i64,
    pub widen_allowed: i64,
    pub step_up: String,
    pub state: String,
    pub refusal_reason: Option<String>,
    pub requested_at: i64,
    pub expires_at: i64,
    pub decided_at: Option<i64>,
    pub origin_sandbox_id: String,
    pub origin_decision_id: String,
    pub origin_request_id: String,
    pub slack_channel_id: Option<String>,
    pub slack_message_ts: Option<String>,
    pub slack_card_nonce: Option<Vec<u8>>,
    pub caller_chain_json: Option<String>,
    pub opening_apply: Option<String>,
}

impl TryFrom<ApprovalRow> for Approval {
    type Error = StoreError;

    fn try_from(r: ApprovalRow) -> Result<Self, StoreError> {
        let slack = match (r.slack_channel_id, r.slack_message_ts, r.slack_card_nonce) {
            (Some(channel_id), Some(message_ts), Some(nonce)) => Some(SlackRef {
                channel_id,
                message_ts,
                card_nonce: nonce.try_into().map_err(|_| StoreError::Corrupt)?,
            }),
            (None, None, None) => None,
            _ => return Err(StoreError::Corrupt),
        };
        let caller_chain: Vec<AgentId> = match r.caller_chain_json {
            Some(s) => serde_json::from_str(&s).map_err(|_| StoreError::Corrupt)?,
            None => Vec::new(),
        };
        let rule_ids: Vec<RuleId> =
            serde_json::from_str(&r.rule_ids_json).map_err(|_| StoreError::Corrupt)?;
        let server: ServerRef =
            serde_json::from_str(&r.server_json).map_err(|_| StoreError::Corrupt)?;
        Ok(Self {
            id: parse(&r.id)?,
            org_id: OrgId::new(r.org_id).map_err(|_| StoreError::Corrupt)?,
            project_id: parse(&r.project_id)?,
            agent_id: parse(&r.agent_id)?,
            generation: generation(r.generation)?,
            bundle_hash: BundleHash::from_bytes(bytes32(&r.bundle_hash)?),
            opening_apply: parse_opt(r.opening_apply.as_deref())?,
            grant_hash: GrantHash::from_bytes(bytes32(&r.grant_hash)?),
            server,
            tool: r.tool,
            canonical_call: CanonicalCall::from_jcs(r.call_jcs.into_bytes())
                .map_err(|_| StoreError::Corrupt)?,
            rule_ids,
            required_approvals: u8::try_from(r.required_approvals)
                .map_err(|_| StoreError::Corrupt)?,
            widen_allowed: r.widen_allowed != 0,
            step_up: parse(&r.step_up)?,
            state: parse(&r.state)?,
            refusal_reason: parse_opt(r.refusal_reason.as_deref())?,
            requested_at: ts(r.requested_at),
            expires_at: ts(r.expires_at),
            decided_at: ts_opt(r.decided_at),
            origin: ApprovalOrigin {
                sandbox_id: SandboxId::new(r.origin_sandbox_id).map_err(|_| StoreError::Corrupt)?,
                decision_id: parse::<DecisionId>(&r.origin_decision_id)?,
                request_id: r.origin_request_id,
            },
            slack,
            caller_chain,
        })
    }
}

/// One `approval_decisions` row.
pub(in crate::sqlite) struct DecisionRow {
    pub local_credential_epoch: Option<i64>,
    pub approval_id: String,
    pub decided_by: String,
    pub principal_id: Option<String>,
    pub via: String,
    pub step_up_ref: String,
    pub decision: String,
    pub grant_scope: String,
    pub comment: Option<String>,
    pub decided_at: i64,
    pub voided_at: Option<i64>,
    pub void_reason: Option<String>,
    /// The recording order (migration 0006); a NULL is corrupt.
    pub seq: Option<i64>,
}

impl TryFrom<DecisionRow> for ApprovalDecisionRecord {
    type Error = StoreError;

    fn try_from(r: DecisionRow) -> Result<Self, StoreError> {
        if r.seq.is_none() {
            return Err(StoreError::Corrupt);
        }
        Ok(Self {
            approval_id: parse::<ApprovalId>(&r.approval_id)?,
            decided_by: ActorRef::new(r.decided_by).map_err(|_| StoreError::Corrupt)?,
            principal_id: parse_opt(r.principal_id.as_deref())?,
            local_credential_epoch: local_epoch(
                r.local_credential_epoch,
                r.via == "local_password",
            )?,
            via: parse(&r.via)?,
            step_up_ref: r.step_up_ref,
            decision: parse(&r.decision)?,
            scope: parse(&r.grant_scope)?,
            comment: r.comment,
            at: ts(r.decided_at),
            // Set together or not at all (migration 0005); anything else is corrupt.
            voided: match (r.voided_at, r.void_reason.as_deref()) {
                (None, None) => None,
                (Some(at), Some(reason)) => Some((ts(at), parse(reason)?)),
                _ => return Err(StoreError::Corrupt),
            },
        })
    }
}

/// One `grants` row (without `org_id` and `last_decision_id`, which `Grant` does not carry).
pub(in crate::sqlite) struct GrantRow {
    pub id: String,
    pub approval_id: String,
    pub agent_id: String,
    pub generation: i64,
    pub grant_hash: Vec<u8>,
    pub scope: String,
    pub max_uses: i64,
    pub remaining_uses: i64,
    pub state: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_used_at: Option<i64>,
    pub revoked_reason: Option<String>,
}

impl TryFrom<GrantRow> for Grant {
    type Error = StoreError;

    fn try_from(r: GrantRow) -> Result<Self, StoreError> {
        Ok(Self {
            id: parse(&r.id)?,
            approval_id: parse(&r.approval_id)?,
            agent_id: parse(&r.agent_id)?,
            generation: generation(r.generation)?,
            grant_hash: GrantHash::from_bytes(bytes32(&r.grant_hash)?),
            scope: parse(&r.scope)?,
            max_uses: uint(r.max_uses)?,
            remaining_uses: uint(r.remaining_uses)?,
            state: parse(&r.state)?,
            created_at: ts(r.created_at),
            expires_at: ts(r.expires_at),
            last_used_at: ts_opt(r.last_used_at),
            revoked_reason: parse_opt(r.revoked_reason.as_deref())?,
        })
    }
}

/// One `step_up_challenges` row (without `org_id`).
pub(in crate::sqlite) struct ChallengeRow {
    pub local_credential_epoch: Option<i64>,
    pub id: String,
    pub approval_id: String,
    pub principal_id: String,
    pub decision: String,
    pub grant_scope: String,
    pub grant_hash: Vec<u8>,
    pub binding_digest: Vec<u8>,
    pub method: String,
    pub issuer: Option<String>,
    pub nonce: String,
    pub state: String,
    pub failure: Option<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub consumed_at: Option<i64>,
}

impl TryFrom<ChallengeRow> for StepUpChallenge {
    type Error = StoreError;

    fn try_from(r: ChallengeRow) -> Result<Self, StoreError> {
        let issuer = r
            .issuer
            .map(IssuerName::new)
            .transpose()
            .map_err(|_| StoreError::Corrupt)?;
        Ok(Self {
            id: parse(&r.id)?,
            approval_id: parse(&r.approval_id)?,
            principal_id: parse(&r.principal_id)?,
            decision: parse(&r.decision)?,
            scope: parse(&r.grant_scope)?,
            grant_hash: GrantHash::from_bytes(bytes32(&r.grant_hash)?),
            nonce: r.nonce,
            local_credential_epoch: local_epoch(
                r.local_credential_epoch,
                r.method == "local_password",
            )?,
            method: StepUpMethod::from_parts(&r.method, issuer).map_err(|_| StoreError::Corrupt)?,
            binding_digest: BindingDigest::from_bytes(bytes32(&r.binding_digest)?),
            state: parse(&r.state)?,
            failure: parse_opt(r.failure.as_deref())?,
            created_at: ts(r.created_at),
            expires_at: ts(r.expires_at),
            consumed_at: ts_opt(r.consumed_at),
        })
    }
}

/// Native local records carry an epoch; every legacy method must omit it.
fn local_epoch(
    n: Option<i64>,
    local: bool,
) -> Result<Option<fort_core::local_auth::CredentialEpoch>, StoreError> {
    if local != n.is_some() {
        return Err(StoreError::Corrupt);
    }
    n.map(|v| fort_core::local_auth::CredentialEpoch::new(v).map_err(|_| StoreError::Corrupt))
        .transpose()
}
