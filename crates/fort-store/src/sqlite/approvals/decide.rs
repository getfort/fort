//! `ApprovalRepo::decide_and_grant` (APR-006): one transaction that checks the trait doc's rules
//! in order and then writes the decision, the approval's state, the grant, the challenge's
//! consumption and the outbox rows, or writes nothing. The quorum rules of multi-person approvals
//! (design/03 §3.15) are in `quorum`.

use fort_core::ActorRef;
use fort_core::approval::{Decision, Grant, GrantScope, GrantState, MAX_COMMENT_CHARS, StepUpVia};
use fort_core::ledger::LedgerDraft;
use fort_core::ledger::payload::EntryKind;
use fort_core::policy_ir::ProjectName;
use sqlx::SqliteConnection;
use ulid::Ulid;

use super::super::outbox;
use super::quorum;
use super::rows::{Tx, begin, commit, constraint, db_error, generation, parse};
use crate::error::StoreError;
use crate::sqlite::pool::SqliteDb;
use crate::types::{DecideRow, DecisionUnit};

/// What the checks read from the approval, its agent and the agent's project.
struct Target {
    state: String,
    expires_at: i64,
    agent_id: String,
    generation: i64,
    grant_hash: Vec<u8>,
    required: i64,
    widen_allowed: i64,
    step_up: String,
    org_id: String,
    project: String,
    policy_apply_id: Option<String>,
}

/// Commits a written decision; rolls back every refusal, so a consumed challenge is restored.
pub(in crate::sqlite) async fn decide(
    db: &SqliteDb,
    u: &DecisionUnit,
) -> Result<DecideRow, StoreError> {
    let mut tx = begin(db).await?;
    let row = decide_in(&mut tx, u).await?;
    if matches!(
        row,
        DecideRow::Approved { .. } | DecideRow::Recorded { .. } | DecideRow::Denied
    ) {
        commit(tx).await?;
    } else {
        tx.rollback().await.map_err(db_error)?;
    }
    Ok(row)
}

async fn decide_in(tx: &mut Tx, u: &DecisionUnit) -> Result<DecideRow, StoreError> {
    let id = u.approval_id.to_string();
    let t = sqlx::query_as!(
        Target,
        "SELECT a.state, a.expires_at, a.agent_id, a.generation, a.grant_hash,
                a.required_approvals AS required, a.widen_allowed, a.step_up, a.org_id,
                p.name AS project, g.policy_apply_id
         FROM approvals a
         JOIN agents g ON g.id = a.agent_id
         JOIN projects p ON p.id = g.project_id
         WHERE a.id = ?1",
        id,
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?
    .ok_or(StoreError::NotFound)?;
    check_unit(&t, u)?;
    if !super::local_guard::decision(tx, u, &t.step_up).await? {
        return Ok(DecideRow::CredentialChanged);
    }
    if let Some(row) = refusal(tx, &t, u).await? {
        return Ok(row);
    }
    // R111: the first approve fixes the scope; refused before anything is written.
    if u.decision == Decision::Approve && quorum::scope_mismatch(tx, &id, u.scope).await? {
        return Ok(DecideRow::ScopeMismatch);
    }
    check_row_rules(tx, u).await?;
    insert_decision(tx, u, &t.org_id, t.policy_apply_id.as_deref()).await?;
    let (row, voided) = match u.decision {
        Decision::Deny => {
            // APR-024: one deny ends the approval, whatever approves came before.
            close(tx, u, "denied").await?;
            (DecideRow::Denied, Vec::new())
        }
        Decision::Approve => approve(tx, u, &t).await?,
    };
    let mut drafts = written(u, row);
    drafts.extend(voided);
    outbox::insert(tx, &drafts).await?;
    Ok(row)
}

/// An approve: counts the approves that still count, and at the quorum first voids earlier
/// approves that no longer count (R116) and counts again; then the grant or `Recorded`.
async fn approve(
    tx: &mut Tx,
    u: &DecisionUnit,
    t: &Target,
) -> Result<(DecideRow, Vec<LedgerDraft>), StoreError> {
    let id = u.approval_id.to_string();
    let mut have = quorum::counting(tx, &id).await?;
    let mut voided = Vec::new();
    if have >= t.required {
        let agent = parse(&t.agent_id)?;
        voided = quorum::void_earlier(tx, u, agent, t.policy_apply_id.as_deref()).await?;
        have = quorum::counting(tx, &id).await?;
    }
    let row = match &u.grant {
        Some(g) if have >= t.required => {
            insert_grant(tx, g, &t.org_id).await?;
            close(tx, u, "approved").await?;
            DecideRow::Approved { grant: g.id }
        }
        _ => DecideRow::Recorded {
            have: u8::try_from(have).map_err(|_| StoreError::Corrupt)?,
            need: u8::try_from(t.required).map_err(|_| StoreError::Corrupt)?,
        },
    };
    Ok((row, voided))
}

/// R112, LED-006: an approve below the quorum writes only `approval_decision_recorded`, never
/// an `approval_decided` allow; the decision that ends the approval writes `approval_decided`,
/// and `grant_created` only with its grant, so the ledger never holds a grant that does not
/// exist. The store's own `approval_decision_voided` facts follow; one the unit supplies is
/// never written, since only the store decides a void (R116).
fn written(u: &DecisionUnit, row: DecideRow) -> Vec<LedgerDraft> {
    let granted = matches!(row, DecideRow::Approved { .. });
    let recorded = matches!(row, DecideRow::Recorded { .. });
    u.outbox
        .iter()
        .filter(|d| match d.kind() {
            EntryKind::ApprovalDecisionRecorded => recorded,
            EntryKind::GrantCreated => granted,
            EntryKind::ApprovalDecisionVoided => false,
            _ => !recorded,
        })
        .cloned()
        .collect()
}

/// Rule 1: the unit agrees with itself and with the approval row. Also refuses what the schema
/// accepts but no decision may carry: an empty `step_up_ref` and a deny of scope `run`.
fn check_unit(t: &Target, u: &DecisionUnit) -> Result<(), StoreError> {
    let row_generation = generation(t.generation)?;
    if u.challenge_id.is_some() != u.binding_digest.is_some() {
        return Err(StoreError::Constraint("decision_binding_digest"));
    }
    if matches!(u.via, StepUpVia::Oidc | StepUpVia::LocalPassword) != u.challenge_id.is_some() {
        return Err(StoreError::Constraint("decision_via_challenge"));
    }
    let actor_ok = match (u.via, u.principal_id) {
        (StepUpVia::Probe, None) => u.decided_by == ActorRef::system(),
        (StepUpVia::Probe, Some(_)) | (_, None) => false,
        (_, Some(p)) => u.decided_by == ActorRef::principal(p),
    };
    if !actor_ok {
        return Err(StoreError::Constraint("decision_actor"));
    }
    let grant_ok = match (u.decision, &u.grant) {
        (Decision::Approve, Some(g)) => {
            g.approval_id == u.approval_id
                && g.agent_id.to_string() == t.agent_id
                && g.generation == row_generation
                && g.grant_hash.as_bytes().as_slice() == t.grant_hash.as_slice()
                && g.scope == u.scope
        }
        (Decision::Deny, None) => u.scope == GrantScope::Once,
        _ => false,
    };
    if !grant_ok {
        return Err(StoreError::Constraint("decision_grant"));
    }
    if u.step_up_ref.is_empty() {
        return Err(StoreError::Constraint("approval_decisions_step_up"));
    }
    // `void` lists earlier approvers of an approve: never the decider, never twice.
    let mut listed: Vec<_> = u.void.iter().map(|(p, _)| *p).collect();
    listed.sort_unstable();
    listed.dedup();
    let void_ok = u.void.is_empty()
        || (u.decision == Decision::Approve
            && listed.len() == u.void.len()
            && u.principal_id.is_none_or(|me| !listed.contains(&me)));
    if !void_ok {
        return Err(StoreError::Constraint("decision_void"));
    }
    Ok(())
}

/// An approve the approval does not allow: a `run` grant without `widen_allowed`, or a non-OIDC
/// confirmation of an OIDC-only ask. The book checks both first (design/03 checks 5–6); the
/// store re-checks them once the approval is known to be live, so a stale unit still reads as
/// `NotPending`, `Expired` or `Stopped`.
fn check_allowed(t: &Target, u: &DecisionUnit) -> Result<(), StoreError> {
    if u.decision == Decision::Approve {
        if u.scope == GrantScope::Run && t.widen_allowed == 0 {
            return Err(StoreError::Constraint("decision_scope"));
        }
        if t.step_up == "oidc" && !matches!(u.via, StepUpVia::Oidc | StepUpVia::Probe) {
            return Err(StoreError::Constraint("decision_via"));
        }
    }
    Ok(())
}

/// Rules 2 to 5; `Some(row)` is a refusal (the caller rolls back).
async fn refusal(
    tx: &mut Tx,
    t: &Target,
    u: &DecisionUnit,
) -> Result<Option<DecideRow>, StoreError> {
    let probe_project = t.project == ProjectName::PROBE;
    if u.via == StepUpVia::Probe {
        // R113: the probe's one decision can only meet a quorum of one.
        let probe_unit = u.decision == Decision::Approve
            && u.scope == GrantScope::Run
            && u.challenge_id.is_none()
            && t.required == 1;
        if !probe_project || !probe_unit {
            return Ok(Some(DecideRow::NotProbe));
        }
    } else if probe_project {
        return Ok(Some(DecideRow::ProbeOnly));
    }
    if t.state != "pending" {
        return Ok(Some(DecideRow::NotPending(
            t.state.parse().map_err(|_| StoreError::Corrupt)?,
        )));
    }
    let now = u.now.as_millis();
    if now >= t.expires_at {
        return Ok(Some(DecideRow::Expired));
    }
    if stopped(tx, &t.org_id, &t.agent_id).await? {
        return Ok(Some(DecideRow::Stopped));
    }
    check_allowed(t, u)?;
    let expected = u.expected_policy_apply.map(|a| a.to_string());
    if t.policy_apply_id != expected {
        return Ok(Some(DecideRow::PolicyApplyMoved));
    }
    if !consume_challenge(tx, u).await? {
        return Ok(Some(DecideRow::ChallengeMismatch));
    }
    let decided_by = u.decided_by.as_str();
    let id = u.approval_id.to_string();
    let decided = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!: i64" FROM approval_decisions
           WHERE approval_id = ?1 AND decided_by = ?2"#,
        id,
        decided_by,
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    Ok((decided > 0).then_some(DecideRow::AlreadyDecided))
}

/// True when an active stop of the agent's org covers it.
async fn stopped(conn: &mut SqliteConnection, org: &str, agent: &str) -> Result<bool, StoreError> {
    let n = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!: i64" FROM stops
           WHERE released_at IS NULL
           AND ((scope = 'agent' AND target = ?2) OR (scope = 'all' AND org_id = ?1))"#,
        org,
        agent,
    )
    .fetch_one(conn)
    .await
    .map_err(db_error)?;
    Ok(n > 0)
}

/// Check 4 (APR-011, R103): the challenge → completed only if it is this decision's, waiting,
/// unconsumed, bound to `u.binding_digest` and in time. `true` on the non-OIDC paths.
async fn consume_challenge(tx: &mut Tx, u: &DecisionUnit) -> Result<bool, StoreError> {
    let (Some(challenge), Some(digest), Some(principal)) =
        (u.challenge_id, u.binding_digest, u.principal_id)
    else {
        return Ok(u.challenge_id.is_none());
    };
    let (challenge, approval, principal) = (
        challenge.to_string(),
        u.approval_id.to_string(),
        principal.to_string(),
    );
    let (decision, scope, digest) = (
        u.decision.as_str(),
        u.scope.as_str(),
        digest.as_bytes().as_slice(),
    );
    let now = u.now.as_millis();
    let method = if u.via == StepUpVia::LocalPassword {
        "local_password"
    } else {
        "oidc_device"
    };
    let epoch = u
        .local_credential_epoch
        .map(fort_core::local_auth::CredentialEpoch::get);
    let done = sqlx::query!(
        "UPDATE step_up_challenges SET state = 'completed', consumed_at = ?1
         WHERE id = ?2 AND approval_id = ?3 AND principal_id = ?4 AND decision = ?5
         AND grant_scope = ?6 AND state = 'waiting' AND consumed_at IS NULL
         AND binding_digest = ?7 AND expires_at > ?1 AND method=?8 AND local_credential_epoch IS ?9",
        now,
        challenge,
        approval,
        principal,
        decision,
        scope,
        digest,
        method,
        epoch,
    )
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    Ok(done.rows_affected() == 1)
}

/// The decision row's own rules, checked before the insert so each has its name.
async fn check_row_rules(tx: &mut Tx, u: &DecisionUnit) -> Result<(), StoreError> {
    let step_up = u.step_up_ref.as_str();
    let principal = u.principal_id.map(|p| p.to_string());
    let row = sqlx::query!(
        r#"SELECT
             (SELECT count(*) FROM approval_decisions WHERE step_up_ref = ?1) AS "replayed!: i64",
             (SELECT count(*) FROM principals WHERE id = ?2) AS "principal!: i64""#,
        step_up,
        principal,
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    if row.replayed > 0 {
        return Err(StoreError::Constraint("approval_decisions_step_up"));
    }
    if u.comment
        .as_ref()
        .is_some_and(|c| c.chars().count() > MAX_COMMENT_CHARS)
    {
        return Err(StoreError::Constraint("approval_decisions_comment"));
    }
    if principal.is_some() && row.principal == 0 {
        return Err(StoreError::Constraint("approval_decisions_principal"));
    }
    Ok(())
}

/// Writes the decision with the `policy_apply_id` this transaction verified (R116), in the next
/// place of its approval's recording order (`seq`, M23d).
async fn insert_decision(
    tx: &mut Tx,
    u: &DecisionUnit,
    org: &str,
    policy_apply: Option<&str>,
) -> Result<(), StoreError> {
    let now = u.now.as_millis();
    let id =
        Ulid::from_parts(u64::try_from(now).unwrap_or(0), Ulid::generate().random()).to_string();
    let approval = u.approval_id.to_string();
    let principal = u.principal_id.map(|p| p.to_string());
    let (decided_by, via, decision, scope) = (
        u.decided_by.as_str(),
        u.via.as_str(),
        u.decision.as_str(),
        u.scope.as_str(),
    );
    let epoch = u
        .local_credential_epoch
        .map(fort_core::local_auth::CredentialEpoch::get);
    sqlx::query!(
        "INSERT INTO approval_decisions (id, org_id, approval_id, decided_by, principal_id, via,
           step_up_ref, decision, grant_scope, comment, decided_at, policy_apply_id, local_credential_epoch, seq)
         VALUES (?1, ?11, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?12, ?13,
           (SELECT 1 + COALESCE(MAX(seq), 0) FROM approval_decisions WHERE approval_id = ?2))",
        id,
        approval,
        decided_by,
        principal,
        via,
        u.step_up_ref,
        decision,
        scope,
        u.comment,
        now,
        org,
        policy_apply,
        epoch,
    )
    .execute(&mut **tx)
    .await
    .map_err(|e| {
        // A taken place fails the decision rather than reorder it (fail closed).
        let seq = e.to_string().contains("approval_decisions.seq");
        constraint(if seq {
            "approval_decisions_seq"
        } else {
            "approval_decisions"
        })(e)
    })?;
    Ok(())
}

/// A grant as a decision creates it: active, every use left, a `once` grant used at most once
/// (APR-004, APR-015), expiring after it was created.
fn fresh(g: &Grant) -> bool {
    g.state == GrantState::Active
        && g.max_uses >= 1
        && g.remaining_uses == g.max_uses
        && (g.scope != GrantScope::Once || g.max_uses == 1)
        && g.expires_at > g.created_at
        && g.last_used_at.is_none()
        && g.revoked_reason.is_none()
}

async fn insert_grant(tx: &mut Tx, g: &Grant, org: &str) -> Result<(), StoreError> {
    let (id, approval) = (g.id.to_string(), g.approval_id.to_string());
    let taken = sqlx::query_scalar!(
        r#"SELECT count(*) AS "n!: i64" FROM grants WHERE id = ?1 OR approval_id = ?2"#,
        id,
        approval,
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    if taken > 0 {
        return Err(StoreError::Constraint("grants_approval"));
    }
    if !fresh(g) {
        return Err(StoreError::Constraint("grants_check"));
    }
    let agent = g.agent_id.to_string();
    let generation = super::rows::gen_col(g.generation);
    let hash = g.grant_hash.as_bytes().as_slice();
    let (scope, max, left) = (
        g.scope.as_str(),
        i64::from(g.max_uses),
        i64::from(g.remaining_uses),
    );
    let (created, expires) = (g.created_at.as_millis(), g.expires_at.as_millis());
    sqlx::query!(
        "INSERT INTO grants (id, org_id, approval_id, agent_id, generation, grant_hash, scope,
           max_uses, remaining_uses, state, created_at, expires_at)
         VALUES (?1, ?11, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'active', ?9, ?10)",
        id,
        approval,
        agent,
        generation,
        hash,
        scope,
        max,
        left,
        created,
        expires,
        org,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("grants_check"))?;
    Ok(())
}

async fn close(tx: &mut Tx, u: &DecisionUnit, state: &str) -> Result<(), StoreError> {
    let (id, now) = (u.approval_id.to_string(), u.now.as_millis());
    let done = sqlx::query!(
        "UPDATE approvals SET state = ?1, decided_at = ?2 WHERE id = ?3 AND state = 'pending'",
        state,
        now,
        id,
    )
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    // Checked pending in this transaction; anything else means the row moved under the writer.
    if done.rows_affected() == 1 {
        Ok(())
    } else {
        Err(StoreError::Conflict)
    }
}
