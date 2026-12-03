//! The quorum part of `decide_and_grant` (design/03 §3.15, APR-021 to APR-024, R111, R116): the
//! one-scope rule, the count of approves that still count, and voiding earlier approves when a
//! later approve would reach the quorum. Runs inside the decision's transaction.

use fort_core::approval::{GrantScope, VoidReason};
use fort_core::ledger::payload::{ApprovalDecisionVoided, EntryBody};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
use fort_core::{AgentId, ApprovalId, PrincipalId};

use super::rows::{Tx, db_error, parse};
use crate::error::StoreError;
use crate::types::{DecisionUnit, TimestampMs};

/// True when an earlier approve of this approval, void or not, has the other scope: the first
/// approve fixes the scope (R111), and a void removes an approve from the count only.
pub(super) async fn scope_mismatch(
    tx: &mut Tx,
    approval: &str,
    scope: GrantScope,
) -> Result<bool, StoreError> {
    let scope = scope.as_str();
    let n = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!: i64" FROM approval_decisions
           WHERE approval_id = ?1 AND decision = 'approve' AND grant_scope <> ?2"#,
        approval,
        scope,
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    Ok(n > 0)
}

/// Approves of this approval that still count (APR-021: one per principal by the unique index).
pub(super) async fn counting(tx: &mut Tx, approval: &str) -> Result<i64, StoreError> {
    sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!: i64" FROM approval_decisions
           WHERE approval_id = ?1 AND decision = 'approve' AND voided_at IS NULL"#,
        approval,
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)
}

/// Voids, as of `u.now`, every approve the book listed in `u.void` and every other counting
/// approve whose stored `policy_apply_id` is not `current` (R116: apply identities, never
/// timestamps), except the one this unit just wrote. Returns one `approval_decision_voided`
/// draft per voided approve, on the agent's stream, actor System.
pub(super) async fn void_earlier(
    tx: &mut Tx,
    u: &DecisionUnit,
    agent: AgentId,
    current: Option<&str>,
) -> Result<Vec<LedgerDraft>, StoreError> {
    let approval = u.approval_id.to_string();
    let now = u.now.as_millis();
    let mut voided: Vec<(PrincipalId, VoidReason)> = Vec::new();
    for (principal, reason) in &u.void {
        let (p, r) = (principal.to_string(), reason.as_str());
        let done = sqlx::query!(
            "UPDATE approval_decisions SET voided_at = ?1, void_reason = ?2
             WHERE approval_id = ?3 AND principal_id = ?4 AND decision = 'approve'
             AND voided_at IS NULL",
            now,
            r,
            approval,
            p,
        )
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
        if done.rows_affected() == 1 {
            voided.push((*principal, *reason));
        } else if !voided_already(tx, &approval, &p).await? {
            // The book lists only principals it read as approvers of this approval.
            return Err(StoreError::Constraint("decision_void"));
        }
    }
    let moved = sqlx::query_scalar!(
        r#"SELECT principal_id AS "principal_id!" FROM approval_decisions
           WHERE approval_id = ?1 AND decision = 'approve' AND voided_at IS NULL
           AND principal_id IS NOT NULL AND step_up_ref <> ?2 AND policy_apply_id IS NOT ?3"#,
        approval,
        u.step_up_ref,
        current,
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(db_error)?;
    let reason = VoidReason::PolicyChanged.as_str();
    for p in moved {
        sqlx::query!(
            "UPDATE approval_decisions SET voided_at = ?1, void_reason = ?2
             WHERE approval_id = ?3 AND principal_id = ?4 AND voided_at IS NULL",
            now,
            reason,
            approval,
            p,
        )
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
        voided.push((parse(&p)?, VoidReason::PolicyChanged));
    }
    voided.extend(void_local(tx, &approval, now).await?);
    voided
        .into_iter()
        .map(|(principal_id, reason)| draft(agent, u.approval_id, principal_id, reason, u.now))
        .collect()
}

/// True when `principal` has an approve on `approval` that is already void.
async fn voided_already(tx: &mut Tx, approval: &str, principal: &str) -> Result<bool, StoreError> {
    let n = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!: i64" FROM approval_decisions
           WHERE approval_id = ?1 AND principal_id = ?2 AND decision = 'approve'
           AND voided_at IS NOT NULL"#,
        approval,
        principal,
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    Ok(n > 0)
}

fn draft(
    agent: AgentId,
    approval_id: ApprovalId,
    principal_id: PrincipalId,
    reason: VoidReason,
    ts: TimestampMs,
) -> Result<LedgerDraft, StoreError> {
    let body = EntryBody::ApprovalDecisionVoided(ApprovalDecisionVoided {
        approval_id,
        principal_id,
        reason,
    });
    LedgerDraft::new(
        StreamRef::Agent(agent).id(),
        ts,
        Actor::System {},
        None,
        body,
    )
    .map_err(|_| StoreError::Corrupt)
}

/// Local credential invalidation is checked inside the final decision transaction. An earlier
/// local approve whose account has no person recorded is void too (SPA-636): a vote cast before
/// the upgrade never counts toward a quorum that another account of the same person completes.
async fn void_local(
    tx: &mut Tx,
    approval: &str,
    now: i64,
) -> Result<Vec<(PrincipalId, VoidReason)>, StoreError> {
    let mut voided = Vec::new();
    let stale=sqlx::query!("SELECT d.principal_id AS \"principal_id!\",p.disabled_at FROM approval_decisions d LEFT JOIN local_accounts l ON l.principal_id=d.principal_id AND l.org_id=d.org_id LEFT JOIN principals p ON p.id=d.principal_id WHERE d.approval_id=?1 AND d.via='local_password' AND d.decision='approve' AND d.voided_at IS NULL AND (l.principal_id IS NULL OR l.state<>'active' OR l.person IS NULL OR p.kind<>'local_user' OR p.disabled_at IS NOT NULL OR d.local_credential_epoch IS NOT l.credential_epoch)",approval).fetch_all(&mut **tx).await.map_err(db_error)?;
    for row in stale {
        let reason = if row.disabled_at.is_some() {
            VoidReason::Disabled
        } else {
            VoidReason::CredentialChanged
        };
        let r = reason.as_str();
        sqlx::query!("UPDATE approval_decisions SET voided_at=?1,void_reason=?2 WHERE approval_id=?3 AND principal_id=?4 AND voided_at IS NULL",now,r,approval,row.principal_id).execute(&mut **tx).await.map_err(db_error)?;
        voided.push((parse(&row.principal_id)?, reason));
    }
    Ok(voided)
}
