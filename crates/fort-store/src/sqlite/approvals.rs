//! `ApprovalRepo` over `approvals` and `approval_decisions` (design/03 §2.3, design/15 §2.5.4);
//! `decide_and_grant` is in `decide`, the refusals in `refuse`.

mod decide;
pub(in crate::sqlite) mod local_guard;
mod purge;
mod quorum;
pub(super) mod refuse;
pub(super) mod rows;

use async_trait::async_trait;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalState, GrantKey, RefusalReason, SlackRef,
};
use fort_core::ledger::LedgerDraft;
use fort_core::mcp::GrantHash;
use fort_core::{AgentId, ApprovalId, Generation, GrantId};

use self::rows::{ApprovalRow, DecisionRow, begin, bytes32, commit, constraint, db_error};
use self::rows::{gen_col, generation, parse, ts};
use super::outbox;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::ApprovalRepo;
use crate::types::{
    ApprovalFilter, DecideRow, DecisionUnit, OpenRow, Page, PageOf, PageToken, TimestampMs,
};

/// The column values of a new approval row.
fn new_row(a: &Approval) -> Result<ApprovalRow, StoreError> {
    let call = String::from_utf8(a.canonical_call.as_bytes().to_vec())
        .map_err(|_| StoreError::Constraint("approvals_call"))?;
    let caller_chain = if a.caller_chain.is_empty() {
        None
    } else {
        Some(serde_jcs::to_string(&a.caller_chain).map_err(|_| StoreError::Corrupt)?)
    };
    let slack = a.slack.as_ref();
    Ok(ApprovalRow {
        id: a.id.to_string(),
        org_id: a.org_id.as_str().to_owned(),
        project_id: a.project_id.to_string(),
        agent_id: a.agent_id.to_string(),
        generation: gen_col(a.generation),
        bundle_hash: a.bundle_hash.as_bytes().to_vec(),
        grant_hash: a.grant_hash.as_bytes().to_vec(),
        server_json: serde_jcs::to_string(&a.server).map_err(|_| StoreError::Corrupt)?,
        tool: a.tool.clone(),
        call_jcs: call,
        rule_ids_json: serde_jcs::to_string(&a.rule_ids).map_err(|_| StoreError::Corrupt)?,
        required_approvals: i64::from(a.required_approvals),
        widen_allowed: i64::from(a.widen_allowed),
        step_up: a.step_up.as_str().to_owned(),
        state: a.state.as_str().to_owned(),
        refusal_reason: a.refusal_reason.map(|r| r.as_str().to_owned()),
        requested_at: a.requested_at.as_millis(),
        expires_at: a.expires_at.as_millis(),
        decided_at: a.decided_at.map(TimestampMs::as_millis),
        origin_sandbox_id: a.origin.sandbox_id.as_str().to_owned(),
        origin_decision_id: a.origin.decision_id.to_string(),
        origin_request_id: a.origin.request_id.clone(),
        slack_channel_id: slack.map(|s| s.channel_id.clone()),
        slack_message_ts: slack.map(|s| s.message_ts.clone()),
        slack_card_nonce: slack.map(|s| s.card_nonce.to_vec()),
        caller_chain_json: caller_chain,
        opening_apply: a.opening_apply.map(|id| id.to_string()),
    })
}

impl SqliteStore {
    /// The `approvals` row's keys and CHECKs, each by name (the testkit fake's order), then what
    /// the schema cannot check: the row is pending, and its project and org are its agent's (the
    /// probe rules of `decide_and_grant` read the agent's project, R71).
    async fn check_approval_row(
        &self,
        tx: &mut rows::Tx,
        r: &ApprovalRow,
    ) -> Result<(), StoreError> {
        let c = sqlx::query!(
            r#"SELECT
                 (SELECT count(*) FROM approvals WHERE id = ?1) AS "taken!: i64",
                 (SELECT count(*) FROM projects WHERE id = ?2) AS "project!: i64",
                 (SELECT count(*) FROM agents WHERE id = ?3) AS "agent!: i64",
                 (SELECT count(*) FROM bundles WHERE hash = ?4) AS "bundle!: i64",
                 (SELECT count(*) FROM sandboxes WHERE sandbox_id = ?5) AS "sandbox!: i64",
                 (SELECT project_id FROM agents WHERE id = ?3) AS "agent_project: String",
                 (SELECT org_id FROM agents WHERE id = ?3) AS "agent_org: String",
                 (SELECT count(*) FROM applies WHERE id = ?6) AS "apply!: i64""#,
            r.id,
            r.project_id,
            r.agent_id,
            r.bundle_hash,
            r.origin_sandbox_id,
            r.opening_apply,
        )
        .fetch_one(&mut **tx)
        .await
        .map_err(db_error)?;
        let pending = r.state == ApprovalState::Pending.as_str()
            && r.refusal_reason.is_none()
            && r.decided_at.is_none();
        let checks: [(bool, &'static str); 11] = [
            (c.taken == 0, "approvals_pkey"),
            (c.project > 0, "approvals_project"),
            (c.agent > 0, "approvals_agent"),
            (c.bundle > 0, "approvals_bundle"),
            (c.sandbox > 0, "approvals_origin_sandbox"),
            (
                r.opening_apply.is_none() || c.apply > 0,
                "approvals_opening_apply",
            ),
            (r.expires_at > r.requested_at, "approvals_expiry"),
            (
                (1..=16).contains(&r.required_approvals),
                "approvals_required",
            ),
            (pending, "approvals_state"),
            (
                c.agent_project.as_ref() == Some(&r.project_id),
                "approvals_project",
            ),
            (c.agent_org.as_ref() == Some(&r.org_id), "approvals_org"),
        ];
        match checks.into_iter().find(|(ok, _)| !ok) {
            Some((_, name)) => Err(StoreError::Constraint(name)),
            None => Ok(()),
        }
    }

    async fn open_in(
        &self,
        tx: &mut rows::Tx,
        a: &Approval,
        outbox: &[LedgerDraft],
    ) -> Result<OpenRow, StoreError> {
        let r = new_row(a)?;
        // ENF-008, `approvals_one_pending`.
        let pending = sqlx::query_scalar!(
            "SELECT id FROM approvals WHERE agent_id = ?1 AND generation = ?2 AND grant_hash = ?3
             AND state = 'pending'",
            r.agent_id,
            r.generation,
            r.grant_hash,
        )
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)?;
        if let Some(id) = pending {
            return Ok(OpenRow::Existing(parse(&id)?));
        }
        self.check_approval_row(tx, &r).await?;
        sqlx::query!(
            "INSERT INTO approvals (id, org_id, project_id, agent_id, generation, bundle_hash,
               grant_hash, server_json, tool, call_jcs, rule_ids_json, required_approvals,
               widen_allowed, step_up, state, refusal_reason, requested_at, expires_at, decided_at,
               origin_sandbox_id, origin_decision_id, origin_request_id, slack_channel_id,
               slack_message_ts, slack_card_nonce, caller_chain_json, opening_apply)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17,
               ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27)",
            r.id,
            r.org_id,
            r.project_id,
            r.agent_id,
            r.generation,
            r.bundle_hash,
            r.grant_hash,
            r.server_json,
            r.tool,
            r.call_jcs,
            r.rule_ids_json,
            r.required_approvals,
            r.widen_allowed,
            r.step_up,
            r.state,
            r.refusal_reason,
            r.requested_at,
            r.expires_at,
            r.decided_at,
            r.origin_sandbox_id,
            r.origin_decision_id,
            r.origin_request_id,
            r.slack_channel_id,
            r.slack_message_ts,
            r.slack_card_nonce,
            r.caller_chain_json,
            r.opening_apply,
        )
        .execute(&mut **tx)
        .await
        .map_err(constraint("approvals"))?;
        outbox::insert(tx, outbox).await?;
        Ok(OpenRow::Created)
    }
}

/// `requested_at` and id of the last row of a page: `<ms>.<id>`.
fn token(a: &Approval) -> PageToken {
    PageToken::from_wire(format!("{}.{}", a.requested_at.as_millis(), a.id))
}

fn untoken(t: &PageToken) -> Result<(i64, String), StoreError> {
    let bad = StoreError::Constraint("page_token");
    let (ms, id) = t.as_str().split_once('.').ok_or(bad.clone())?;
    let id: ApprovalId = id.parse().map_err(|_| bad.clone())?;
    Ok((ms.parse().map_err(|_| bad)?, id.to_string()))
}

#[async_trait]
impl ApprovalRepo for SqliteStore {
    async fn open(&self, a: &Approval, outbox: &[LedgerDraft]) -> Result<OpenRow, StoreError> {
        let mut tx = begin(&self.state).await?;
        let row = self.open_in(&mut tx, a, outbox).await?;
        commit(tx).await?;
        Ok(row)
    }

    async fn decide_and_grant(&self, u: &DecisionUnit) -> Result<DecideRow, StoreError> {
        decide::decide(&self.state, u).await
    }

    async fn expire_due(
        &self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        let mut tx = begin(&self.state).await?;
        let due = refuse::expire_approvals(&mut tx, now, limit).await?;
        commit(tx).await?;
        Ok(due)
    }

    async fn refuse_for_agent(
        &self,
        a: AgentId,
        before_gen: Option<Generation>,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        let mut tx = begin(&self.state).await?;
        let out = refuse::refuse_agent(&mut tx, a, before_gen, r, now).await?;
        commit(tx).await?;
        Ok(out.refused)
    }

    async fn refuse_and_revoke(
        &self,
        approvals: &[ApprovalId],
        grants: &[GrantId],
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<(Vec<ApprovalId>, Vec<GrantId>), StoreError> {
        let mut tx = begin(&self.state).await?;
        let mut refused = vec![];
        for id in approvals {
            if !refused.contains(id) && refuse::refuse_approval(&mut tx, *id, r, now).await? {
                refused.push(*id);
            }
        }
        // R72: the grants of the listed approvals too, in case one was approved meanwhile.
        let mut targets = grants.to_vec();
        for id in approvals {
            let key = id.to_string();
            let of = sqlx::query_scalar!("SELECT id FROM grants WHERE approval_id = ?1", key)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_error)?;
            if let Some(g) = of {
                targets.push(parse(&g)?);
            }
        }
        let mut revoked = vec![];
        for id in targets {
            if !revoked.contains(&id) && refuse::revoke_grant(&mut tx, id, r, now).await? {
                revoked.push(id);
            }
        }
        commit(tx).await?;
        Ok((refused, revoked))
    }

    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), StoreError> {
        let (key, nonce) = (id.to_string(), r.card_nonce.as_slice());
        let done = sqlx::query!(
            "UPDATE approvals SET slack_channel_id = ?1, slack_message_ts = ?2,
               slack_card_nonce = ?3 WHERE id = ?4",
            r.channel_id,
            r.message_ts,
            nonce,
            key,
        )
        .execute(self.state.writer())
        .await
        .map_err(constraint("approvals_slack"))?;
        if done.rows_affected() == 0 {
            return Err(StoreError::NotFound);
        }
        Ok(())
    }

    async fn load_pending(&self) -> Result<Vec<Approval>, StoreError> {
        sqlx::query_as!(
            ApprovalRow,
            "SELECT id, org_id, project_id, agent_id, generation, bundle_hash, grant_hash,
               server_json, tool, call_jcs, rule_ids_json, required_approvals, widen_allowed,
               step_up, state, refusal_reason, requested_at, expires_at, decided_at,
               origin_sandbox_id, origin_decision_id, origin_request_id, slack_channel_id,
               slack_message_ts, slack_card_nonce, caller_chain_json, opening_apply
             FROM approvals WHERE state = 'pending' ORDER BY id",
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?
        .into_iter()
        .map(Approval::try_from)
        .collect()
    }

    async fn load_declined_since(
        &self,
        since: TimestampMs,
    ) -> Result<Vec<(GrantKey, ApprovalId, TimestampMs)>, StoreError> {
        let since = since.as_millis();
        let rows = sqlx::query!(
            r#"SELECT id, agent_id, generation, grant_hash, decided_at AS "decided_at!: i64"
               FROM approvals WHERE state = 'denied' AND decided_at >= ?1 ORDER BY id"#,
            since,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        rows.into_iter()
            .map(|r| {
                let key = GrantKey {
                    agent_id: parse(&r.agent_id)?,
                    generation: generation(r.generation)?,
                    grant_hash: GrantHash::from_bytes(bytes32(&r.grant_hash)?),
                };
                Ok((key, parse(&r.id)?, ts(r.decided_at)))
            })
            .collect()
    }

    async fn get(
        &self,
        id: ApprovalId,
    ) -> Result<Option<(Approval, Vec<ApprovalDecisionRecord>)>, StoreError> {
        let key = id.to_string();
        // One read transaction, so the approval and its decisions are one snapshot.
        let mut reader = self.state.reader().begin().await.map_err(db_error)?;
        let Some(row) = sqlx::query_as!(
            ApprovalRow,
            "SELECT id, org_id, project_id, agent_id, generation, bundle_hash, grant_hash,
               server_json, tool, call_jcs, rule_ids_json, required_approvals, widen_allowed,
               step_up, state, refusal_reason, requested_at, expires_at, decided_at,
               origin_sandbox_id, origin_decision_id, origin_request_id, slack_channel_id,
               slack_message_ts, slack_card_nonce, caller_chain_json, opening_apply
             FROM approvals WHERE id = ?1",
            key,
        )
        .fetch_optional(&mut *reader)
        .await
        .map_err(db_error)?
        else {
            return Ok(None);
        };
        let decisions = sqlx::query_as!(
            DecisionRow,
            "SELECT approval_id, decided_by, principal_id, via, step_up_ref, decision, grant_scope,
               comment, decided_at, voided_at, void_reason, seq, local_credential_epoch
             FROM approval_decisions WHERE approval_id = ?1 ORDER BY seq",
            key,
        )
        .fetch_all(&mut *reader)
        .await
        .map_err(db_error)?
        .into_iter()
        .map(ApprovalDecisionRecord::try_from)
        .collect::<Result<_, _>>()?;
        Ok(Some((Approval::try_from(row)?, decisions)))
    }

    async fn list(&self, f: &ApprovalFilter, page: Page) -> Result<PageOf<Approval>, StoreError> {
        let after = page.after.as_ref().map(untoken).transpose()?;
        let (after_ms, after_id) = after.unzip();
        let limit = page.effective_limit();
        let (org, project) = (f.org.as_str(), f.project.map(|p| p.to_string()));
        let (agent, state) = (
            f.agent.map(|a| a.to_string()),
            f.state.map(ApprovalState::as_str),
        );
        let fetch = i64::from(limit) + 1;
        let rows = sqlx::query_as!(
            ApprovalRow,
            "SELECT id, org_id, project_id, agent_id, generation, bundle_hash, grant_hash,
               server_json, tool, call_jcs, rule_ids_json, required_approvals, widen_allowed,
               step_up, state, refusal_reason, requested_at, expires_at, decided_at,
               origin_sandbox_id, origin_decision_id, origin_request_id, slack_channel_id,
               slack_message_ts, slack_card_nonce, caller_chain_json, opening_apply
             FROM approvals
             WHERE org_id = ?1 AND (?2 IS NULL OR project_id = ?2)
               AND (?3 IS NULL OR agent_id = ?3) AND (?4 IS NULL OR state = ?4)
               AND (?5 IS NULL OR requested_at < ?5 OR (requested_at = ?5 AND id < ?6))
             ORDER BY requested_at DESC, id DESC LIMIT ?7",
            org,
            project,
            agent,
            state,
            after_ms,
            after_id,
            fetch,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        let mut items = rows
            .into_iter()
            .map(Approval::try_from)
            .collect::<Result<Vec<_>, _>>()?;
        let more = items.len() > usize::try_from(limit).unwrap_or(usize::MAX);
        items.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
        let next = if more { items.last().map(token) } else { None };
        Ok(PageOf { items, next })
    }

    async fn purge_terminal_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError> {
        purge::terminal_before(&self.state, before, limit).await
    }

    async fn project_of(&self, id: ApprovalId) -> Result<Option<fort_core::ProjectId>, StoreError> {
        let key = id.to_string();
        let found = sqlx::query_scalar!("SELECT project_id FROM approvals WHERE id = ?1", key)
            .fetch_optional(self.state.reader())
            .await
            .map_err(db_error)?;
        found
            .map(|p| p.parse().map_err(|_| StoreError::Corrupt))
            .transpose()
    }
}
