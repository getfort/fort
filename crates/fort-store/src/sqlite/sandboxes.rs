//! `SandboxMapRepo` (design/06 §3.11, design/15 §2.2): at most one live sandbox per agent
//! (RTM-008, the `sandboxes_one_live` index). `link` writes the sandbox, its op's result and the
//! agent's status in one transaction.

use async_trait::async_trait;
use fort_core::runtime::{IntentHashes, SandboxName, WorkspaceRef};
use fort_core::{AgentId, BundleHash, OrgId, SandboxId};
use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;

use super::approvals::rows::{
    Tx, begin, bytes32, commit, constraint, db_error, gen_col, generation, parse, ts, ts_opt,
};
use super::projects::Res;
use super::runtime_ops::missing_or_final;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::SandboxMapRepo;
use crate::types::{AgentStatus, LinkSandbox, OpKind, RecordPolicy, SandboxRecord, TimestampMs};

/// One `sandboxes` row.
struct SandboxRow {
    sandbox_id: String,
    org_id: String,
    agent_id: String,
    generation: i64,
    sandbox_name: String,
    workspace: String,
    policy_version: i64,
    policy_hash: String,
    bundle_hash: Vec<u8>,
    intent_static_hash: Vec<u8>,
    intent_network_hash: Vec<u8>,
    last_op_id: String,
    adopted: i64,
    created_at: i64,
    ended_at: Option<i64>,
}

impl TryFrom<SandboxRow> for SandboxRecord {
    type Error = StoreError;

    fn try_from(r: SandboxRow) -> Result<Self, StoreError> {
        let corrupt = |_| StoreError::Corrupt;
        let (static_hash, network_hash) = (
            bytes32(&r.intent_static_hash)?,
            bytes32(&r.intent_network_hash)?,
        );
        let intent = Sha256::new()
            .chain_update(static_hash)
            .chain_update(network_hash);
        Ok(Self {
            sandbox_id: SandboxId::new(r.sandbox_id).map_err(corrupt)?,
            org_id: OrgId::new(r.org_id).map_err(corrupt)?,
            agent_id: parse(&r.agent_id)?,
            generation: generation(r.generation)?,
            name: SandboxName::new(r.sandbox_name).map_err(corrupt)?,
            workspace: WorkspaceRef::new(r.workspace).map_err(corrupt)?,
            policy_version: u64::try_from(r.policy_version).map_err(|_| StoreError::Corrupt)?,
            policy_hash: r.policy_hash,
            bundle_hash: BundleHash::from_bytes(bytes32(&r.bundle_hash)?),
            hashes: IntentHashes {
                static_hash,
                network_hash,
                intent_hash: intent.finalize().into(),
            },
            last_op_id: parse(&r.last_op_id)?,
            adopted: r.adopted != 0,
            created_at: ts(r.created_at),
            ended_at: ts_opt(r.ended_at),
        })
    }
}

/// Why a move of a live sandbox changed no row: `Conflict` when it exists (it ended), else
/// `NotFound`.
async fn missing_or_ended(conn: &mut SqliteConnection, id: &str) -> StoreError {
    let found = sqlx::query_scalar!("SELECT 1 AS found FROM sandboxes WHERE sandbox_id = ?1", id)
        .fetch_optional(conn)
        .await;
    match found {
        Ok(Some(_)) => StoreError::Conflict,
        Ok(None) => StoreError::NotFound,
        Err(e) => db_error(e),
    }
}

/// The agent is live at `l.generation` and `l.op` is that generation's `create_sandbox` op,
/// else `Conflict`; returns the agent's org.
async fn link_cas(tx: &mut Tx, l: &LinkSandbox) -> Result<String, StoreError> {
    let agent = l.agent_id.to_string();
    let a = sqlx::query!(
        "SELECT org_id, generation, deleted_at FROM agents WHERE id = ?1",
        agent
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?
    .ok_or(StoreError::NotFound)?;
    let generation = gen_col(l.generation);
    if a.generation != generation || a.deleted_at.is_some() {
        return Err(StoreError::Conflict);
    }
    let op = l.op.to_string();
    let o = sqlx::query!(
        "SELECT agent_id, generation, kind FROM runtime_ops WHERE id = ?1",
        op
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?
    .ok_or(StoreError::NotFound)?;
    let create = OpKind::CreateSandbox.as_str();
    if o.agent_id.as_deref() != Some(agent.as_str())
        || o.generation != Some(generation)
        || o.kind != create
    {
        return Err(StoreError::Conflict);
    }
    let org = a.org_id;
    Ok(org)
}

/// The checks of `link`, in the fake's order, so each refusal names the same rule; the
/// schema's keys stay as the second line. Returns the agent's org. A stale or foreign link is
/// `Conflict`: the agent is live at `l.generation`, and `l.op` is that generation's
/// `create_sandbox` op (the only kind that links, design/06 §3.10, §3.11).
async fn link_checks(tx: &mut Tx, l: &LinkSandbox) -> Result<String, StoreError> {
    let org = link_cas(tx, l).await?;
    let (agent, bundle) = (l.agent_id.to_string(), l.bundle_hash.as_bytes().as_slice());
    let known = sqlx::query_scalar!("SELECT 1 AS found FROM bundles WHERE hash = ?1", bundle)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)?;
    if known.is_none() {
        return Err(StoreError::Constraint("sandboxes_bundle"));
    }
    let (id, generation) = (l.sandbox_id.as_str(), gen_col(l.generation));
    let (workspace, name) = (l.workspace.as_str(), l.name.as_str());
    let taken = sqlx::query!(
        "SELECT
           EXISTS (SELECT 1 FROM sandboxes WHERE sandbox_id = ?1) AS \"pkey!: bool\",
           EXISTS (SELECT 1 FROM sandboxes WHERE agent_id = ?2 AND ended_at IS NULL)
             AS \"one_live!: bool\",
           EXISTS (SELECT 1 FROM sandboxes WHERE agent_id = ?2 AND generation = ?3)
             AS \"agent_generation!: bool\",
           EXISTS (SELECT 1 FROM sandboxes WHERE workspace = ?4 AND sandbox_name = ?5)
             AS \"name!: bool\"",
        id,
        agent,
        generation,
        workspace,
        name,
    )
    .fetch_one(&mut **tx)
    .await
    .map_err(db_error)?;
    let rules = [
        (taken.pkey, "sandboxes_pkey"),
        (taken.one_live, "sandboxes_one_live"),
        (taken.agent_generation, "sandboxes_agent_generation"),
        (taken.name, "sandboxes_name"),
    ];
    match rules.into_iter().find(|(hit, _)| *hit) {
        Some((_, rule)) => Err(StoreError::Constraint(rule)),
        None => Ok(org),
    }
}

/// Inserts the sandbox row of `l` for an agent of `org`.
async fn insert_row(tx: &mut Tx, l: &LinkSandbox, org: &str) -> Result<(), StoreError> {
    let (id, agent, generation) = (
        l.sandbox_id.as_str(),
        l.agent_id.to_string(),
        gen_col(l.generation),
    );
    let (name, workspace, bundle) = (
        l.name.as_str(),
        l.workspace.as_str(),
        l.bundle_hash.as_bytes().as_slice(),
    );
    let (st, net) = (
        l.hashes.static_hash.as_slice(),
        l.hashes.network_hash.as_slice(),
    );
    let (op, now) = (l.op.to_string(), l.now.as_millis());
    sqlx::query!(
        "INSERT INTO sandboxes (sandbox_id, org_id, agent_id, generation, sandbox_name, workspace,
           bundle_hash, intent_static_hash, intent_network_hash, last_op_id, adopted, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        id,
        org,
        agent,
        generation,
        name,
        workspace,
        bundle,
        st,
        net,
        op,
        l.adopted,
        now,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("sandboxes"))?;
    Ok(())
}

/// `SandboxMapRepo::link`, one transaction: the checks, `op → succeeded`, the sandbox row and
/// the agent's status. With `expected` the status update is conditional on the row still
/// having that status, else `Conflict` and the transaction rolls back (nothing is written).
async fn link(
    tx: &mut Tx,
    l: &LinkSandbox,
    expected: Option<AgentStatus>,
) -> Result<SandboxRecord, StoreError> {
    let org = link_checks(tx, l).await?;
    let (op, now) = (l.op.to_string(), l.now.as_millis());
    let done = sqlx::query!(
        "UPDATE runtime_ops SET state = 'succeeded', updated_at = ?2
         WHERE id = ?1 AND state = 'issued'",
        op,
        now,
    )
    .execute(&mut **tx)
    .await
    .map_err(db_error)?;
    if done.rows_affected() != 1 {
        return Err(missing_or_final(tx, &op).await);
    }
    insert_row(tx, l, &org).await?;
    let (status, agent) = (l.agent_status.as_str(), l.agent_id.to_string());
    let generation = gen_col(l.generation);
    let expected = expected.map(AgentStatus::as_str);
    let done = sqlx::query!(
        "UPDATE agents SET status = ?1, updated_at = ?2
         WHERE id = ?3 AND generation = ?4 AND deleted_at IS NULL
           AND (?5 IS NULL OR status = ?5)",
        status,
        now,
        agent,
        generation,
        expected,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("agents"))?;
    if done.rows_affected() != 1 {
        return Err(StoreError::Conflict);
    }
    Ok(SandboxRecord {
        sandbox_id: l.sandbox_id.clone(),
        org_id: OrgId::new(org).map_err(|_| StoreError::Corrupt)?,
        agent_id: l.agent_id,
        generation: l.generation,
        name: l.name.clone(),
        workspace: l.workspace.clone(),
        policy_version: 0,
        policy_hash: String::new(),
        bundle_hash: l.bundle_hash,
        hashes: l.hashes,
        last_op_id: l.op,
        adopted: l.adopted,
        created_at: l.now,
        ended_at: None,
    })
}

#[async_trait]
impl SandboxMapRepo for SqliteStore {
    async fn live_for_agent(&self, a: AgentId) -> Result<Option<SandboxRecord>, StoreError> {
        let a = a.to_string();
        let row = sqlx::query_as!(
            SandboxRow,
            "SELECT sandbox_id, org_id, agent_id, generation, sandbox_name, workspace,
               policy_version, policy_hash, bundle_hash, intent_static_hash, intent_network_hash,
               last_op_id, adopted, created_at, ended_at
             FROM sandboxes WHERE agent_id = ?1 AND ended_at IS NULL",
            a,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        row.map(SandboxRecord::try_from).transpose()
    }

    async fn by_sandbox_id(&self, id: &SandboxId) -> Result<Option<SandboxRecord>, StoreError> {
        let id = id.as_str();
        let row = sqlx::query_as!(
            SandboxRow,
            "SELECT sandbox_id, org_id, agent_id, generation, sandbox_name, workspace,
               policy_version, policy_hash, bundle_hash, intent_static_hash, intent_network_hash,
               last_op_id, adopted, created_at, ended_at
             FROM sandboxes WHERE sandbox_id = ?1",
            id,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        row.map(SandboxRecord::try_from).transpose()
    }

    async fn by_name(&self, ws: &WorkspaceRef, n: &SandboxName) -> Res<Option<SandboxRecord>> {
        let (ws, n) = (ws.as_str(), n.as_str());
        let row = sqlx::query_as!(
            SandboxRow,
            "SELECT sandbox_id, org_id, agent_id, generation, sandbox_name, workspace,
               policy_version, policy_hash, bundle_hash, intent_static_hash, intent_network_hash,
               last_op_id, adopted, created_at, ended_at
             FROM sandboxes WHERE workspace = ?1 AND sandbox_name = ?2",
            ws,
            n,
        )
        .fetch_optional(self.state.reader())
        .await
        .map_err(db_error)?;
        row.map(SandboxRecord::try_from).transpose()
    }

    async fn live_all(&self) -> Result<Vec<SandboxRecord>, StoreError> {
        let rows = sqlx::query_as!(
            SandboxRow,
            "SELECT sandbox_id, org_id, agent_id, generation, sandbox_name, workspace,
               policy_version, policy_hash, bundle_hash, intent_static_hash, intent_network_hash,
               last_op_id, adopted, created_at, ended_at
             FROM sandboxes WHERE ended_at IS NULL ORDER BY sandbox_id",
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        rows.into_iter().map(SandboxRecord::try_from).collect()
    }

    async fn link(&self, l: LinkSandbox) -> Result<SandboxRecord, StoreError> {
        let mut tx = begin(&self.state).await?;
        let rec = link(&mut tx, &l, None).await?;
        commit(tx).await?;
        Ok(rec)
    }

    async fn link_expecting(
        &self,
        l: LinkSandbox,
        expected: AgentStatus,
    ) -> Result<SandboxRecord, StoreError> {
        let mut tx = begin(&self.state).await?;
        let rec = link(&mut tx, &l, Some(expected)).await?;
        commit(tx).await?;
        Ok(rec)
    }

    async fn record_policy(&self, p: RecordPolicy) -> Result<(), StoreError> {
        let version = i64::try_from(p.policy_version)
            .map_err(|_| StoreError::Constraint("sandboxes_policy_version"))?;
        let (id, bundle) = (p.sandbox_id.as_str(), p.bundle_hash.as_bytes().as_slice());
        let (st, net, op) = (
            p.hashes.static_hash.as_slice(),
            p.hashes.network_hash.as_slice(),
            p.op.to_string(),
        );
        let mut tx = begin(&self.state).await?;
        let done = sqlx::query!(
            "UPDATE sandboxes SET policy_version = ?1, policy_hash = ?2, bundle_hash = ?3,
               intent_static_hash = ?4, intent_network_hash = ?5, last_op_id = ?6
             WHERE sandbox_id = ?7 AND ended_at IS NULL",
            version,
            p.policy_hash,
            bundle,
            st,
            net,
            op,
            id,
        )
        .execute(&mut *tx)
        .await
        .map_err(constraint("sandboxes_bundle"))?;
        if done.rows_affected() != 1 {
            return Err(missing_or_ended(&mut tx, id).await);
        }
        commit(tx).await
    }

    async fn end(&self, id: &SandboxId, at: TimestampMs) -> Result<(), StoreError> {
        let (id, at) = (id.as_str(), at.as_millis());
        let mut tx = begin(&self.state).await?;
        let done = sqlx::query!(
            "UPDATE sandboxes SET ended_at = ?2 WHERE sandbox_id = ?1 AND ended_at IS NULL",
            id,
            at,
        )
        .execute(&mut *tx)
        .await
        .map_err(db_error)?;
        if done.rows_affected() != 1 {
            return Err(missing_or_ended(&mut tx, id).await);
        }
        commit(tx).await
    }
}
