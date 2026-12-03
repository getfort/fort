//! The read side of `AgentRepo` (design/15 §2.2, design/06 §3.5.1) and the `tool_servers` row
//! that `tool_servers` reads; both repositories leave out the reserved project through one
//! filter, [`PROBE`] (R74). The lifecycle writes are in `lifecycle`.

use async_trait::async_trait;
use fort_core::policy_ir::{AgentName, ProjectName};
use fort_core::runtime::IntentHashes;
use fort_core::toolhost::SpecHash;
use fort_core::{AgentId, AgentRef, BundleHash, OrgId};
use sha2::{Digest, Sha256};
use sqlx::SqliteConnection;

use super::approvals::rows::{bytes32, db_error, generation, parse, parse_opt, ts, ts_opt, uint};
use super::lifecycle;
use super::projects::{Res, bad_token, page_of, token_parts};
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::AgentRepo;
use crate::types::{
    AgentQuery, AgentRecord, AgentStatus, AgentTransition, BeginGeneration, Desired, PageOf,
    RestartMode, RestartRequest, RestartWrite, RuntimeOp, SealedBlob, ToolServerRecord,
};

/// The project the reconciler and the tool host never converge (R74).
pub(super) const PROBE: &str = ProjectName::PROBE;

fn desired(s: &str) -> Result<Desired, StoreError> {
    Desired::parse(s).ok_or(StoreError::Corrupt)
}

/// One `agents` row and its project's name.
pub(super) struct AgentRow {
    id: String,
    org_id: String,
    project_id: String,
    project_name: String,
    name: String,
    image_digest: String,
    spec_json: String,
    spec_version: i64,
    intent_static_hash: Vec<u8>,
    intent_network_hash: Vec<u8>,
    bundle_hash: Vec<u8>,
    policy_apply_id: Option<String>,
    widening_apply_id: Option<String>,
    generation: i64,
    desired: String,
    status: String,
    status_reason: String,
    stopped: i64,
    restart_request_json: Option<String>,
    last_restart_count: i64,
    stable_restart_count: Option<i64>,
    stable_since: Option<i64>,
    failure_count: i64,
    failure_window_start: Option<i64>,
    next_attempt_at: Option<i64>,
    created_at: i64,
    updated_at: i64,
    deleted_at: Option<i64>,
}

/// `{mode, request_id}` as `agents.restart_request_json` stores it.
fn restart(json: &str) -> Result<RestartRequest, StoreError> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| StoreError::Corrupt)?;
    let field = |k: &str| v.get(k).and_then(|f| f.as_str()).ok_or(StoreError::Corrupt);
    Ok(RestartRequest {
        mode: RestartMode::parse(field("mode")?).ok_or(StoreError::Corrupt)?,
        request_id: parse(field("request_id")?)?,
    })
}

impl TryFrom<AgentRow> for AgentRecord {
    type Error = StoreError;

    fn try_from(r: AgentRow) -> Result<Self, StoreError> {
        let static_hash = bytes32(&r.intent_static_hash)?;
        let network_hash = bytes32(&r.intent_network_hash)?;
        let intent = Sha256::new()
            .chain_update(static_hash)
            .chain_update(network_hash);
        let corrupt = |_| StoreError::Corrupt;
        Ok(Self {
            agent: AgentRef {
                id: parse(&r.id)?,
                project_id: parse(&r.project_id)?,
                project_name: ProjectName::new(r.project_name).map_err(corrupt)?,
                name: AgentName::new(r.name).map_err(corrupt)?,
            },
            org_id: OrgId::new(r.org_id).map_err(corrupt)?,
            image: parse(&r.image_digest)?,
            spec_json: r.spec_json,
            spec_version: uint(r.spec_version)?,
            hashes: IntentHashes {
                static_hash,
                network_hash,
                intent_hash: intent.finalize().into(),
            },
            bundle_hash: BundleHash::from_bytes(bytes32(&r.bundle_hash)?),
            policy_apply_id: parse_opt(r.policy_apply_id.as_deref())?,
            widening_apply_id: parse_opt(r.widening_apply_id.as_deref())?,
            generation: (r.generation != 0)
                .then(|| generation(r.generation))
                .transpose()?,
            desired: desired(&r.desired)?,
            status: AgentStatus::parse(&r.status).ok_or(StoreError::Corrupt)?,
            status_reason: r.status_reason,
            stopped: r.stopped != 0,
            restart_request: r.restart_request_json.as_deref().map(restart).transpose()?,
            last_restart_count: uint(r.last_restart_count)?,
            stable_restart_count: r.stable_restart_count.map(uint).transpose()?,
            stable_since: ts_opt(r.stable_since),
            failure_count: uint(r.failure_count)?,
            failure_window_start: ts_opt(r.failure_window_start),
            next_attempt_at: ts_opt(r.next_attempt_at),
            created_at: ts(r.created_at),
            updated_at: ts(r.updated_at),
            deleted_at: ts_opt(r.deleted_at),
        })
    }
}

/// One agent, live or soft-deleted, read on `conn`.
pub(super) async fn fetch(
    conn: &mut SqliteConnection,
    id: AgentId,
) -> Result<Option<AgentRecord>, StoreError> {
    let id = id.to_string();
    let row = sqlx::query_as!(
        AgentRow,
        "SELECT a.id, a.org_id, a.project_id, p.name AS project_name, a.name, a.image_digest,
           a.spec_json, a.spec_version, a.intent_static_hash, a.intent_network_hash,
           a.bundle_hash, a.policy_apply_id, a.widening_apply_id, a.generation, a.desired, a.status, a.status_reason,
           a.stopped, a.restart_request_json, a.last_restart_count, a.stable_restart_count,
           a.stable_since, a.failure_count, a.failure_window_start, a.next_attempt_at, a.created_at, a.updated_at,
           a.deleted_at
         FROM agents a JOIN projects p ON p.id = a.project_id WHERE a.id = ?1",
        id,
    )
    .fetch_optional(conn)
    .await
    .map_err(db_error)?;
    row.map(AgentRecord::try_from).transpose()
}

/// One `tool_servers` row, with its project's name for the page key.
pub(super) struct ToolServerRow {
    pub(super) id: String,
    pub(super) org_id: String,
    pub(super) project_id: String,
    pub(super) project_name: String,
    pub(super) name: String,
    pub(super) image_digest: String,
    pub(super) spec_json: String,
    pub(super) spec_version: i64,
    pub(super) spec_hash: Vec<u8>,
    pub(super) desired: String,
    pub(super) rev: i64,
    pub(super) container_id: Option<String>,
    pub(super) status: String,
    pub(super) status_reason: String,
    pub(super) restarts: i64,
    pub(super) relay_token_nonce: Option<Vec<u8>>,
    pub(super) relay_token_ct: Option<Vec<u8>>,
    pub(super) relay_token_kek_id: Option<String>,
    pub(super) created_at: i64,
    pub(super) updated_at: i64,
    pub(super) deleted_at: Option<i64>,
}

impl TryFrom<ToolServerRow> for ToolServerRecord {
    type Error = StoreError;

    fn try_from(r: ToolServerRow) -> Result<Self, StoreError> {
        let relay_token = match (r.relay_token_nonce, r.relay_token_ct, r.relay_token_kek_id) {
            (Some(nonce), Some(ciphertext), Some(kek_id)) => Some(SealedBlob {
                nonce,
                ciphertext,
                kek_id,
            }),
            (None, None, None) => None,
            _ => return Err(StoreError::Corrupt),
        };
        // `fort-core` names both enums in `snake_case`; the reason is empty when there is none.
        let snake = |s: String| serde_json::Value::String(s);
        let reason = (!r.status_reason.is_empty()).then(|| snake(r.status_reason));
        Ok(Self {
            id: parse(&r.id)?,
            org_id: OrgId::new(r.org_id).map_err(|_| StoreError::Corrupt)?,
            project_id: parse(&r.project_id)?,
            name: parse(&r.name)?,
            image: parse(&r.image_digest)?,
            spec_json: r.spec_json,
            spec_version: uint(r.spec_version)?,
            spec_hash: SpecHash::from_bytes(bytes32(&r.spec_hash)?),
            desired: desired(&r.desired)?,
            rev: uint(r.rev)?,
            container_id: r.container_id,
            state: serde_json::from_value(snake(r.status)).map_err(|_| StoreError::Corrupt)?,
            last_error: reason
                .map(serde_json::from_value)
                .transpose()
                .map_err(|_| StoreError::Corrupt)?,
            restarts: uint(r.restarts)?,
            relay_token,
            created_at: ts(r.created_at),
            updated_at: ts(r.updated_at),
            deleted_at: ts_opt(r.deleted_at),
        })
    }
}

#[async_trait]
impl AgentRepo for SqliteStore {
    async fn list(&self, q: AgentQuery) -> Result<PageOf<AgentRecord>, StoreError> {
        let after = q.page.after.as_ref().map(token_parts::<3>).transpose()?;
        let (after_project, after_name, after_id) = match after {
            Some([p, n, i]) => {
                parse::<AgentId>(i).map_err(bad_token)?;
                (Some(p), Some(n), Some(i))
            }
            None => (None, None, None),
        };
        let (org, project) = (q.org.as_str(), q.project.map(|p| p.to_string()));
        let (status, deleted) = (q.status.map(AgentStatus::as_str), q.include_deleted);
        let limit = q.page.effective_limit();
        let fetch = i64::from(limit) + 1;
        let rows = sqlx::query_as!(
            AgentRow,
            "SELECT a.id, a.org_id, a.project_id, p.name AS project_name, a.name, a.image_digest,
               a.spec_json, a.spec_version, a.intent_static_hash, a.intent_network_hash,
               a.bundle_hash, a.policy_apply_id, a.widening_apply_id, a.generation, a.desired, a.status,
               a.status_reason, a.stopped, a.restart_request_json, a.last_restart_count,
               a.stable_restart_count, a.stable_since,
               a.failure_count, a.failure_window_start, a.next_attempt_at, a.created_at,
               a.updated_at, a.deleted_at
             FROM agents a JOIN projects p ON p.id = a.project_id
             WHERE a.org_id = ?1 AND (?2 IS NULL OR a.project_id = ?2)
               AND (?3 IS NULL OR a.status = ?3) AND (?4 OR a.deleted_at IS NULL)
               AND (?5 IS NULL OR (p.name, a.name, a.id) > (?5, ?6, ?7))
             ORDER BY p.name, a.name, a.id LIMIT ?8",
            org,
            project,
            status,
            deleted,
            after_project,
            after_name,
            after_id,
            fetch,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        let items = rows
            .into_iter()
            .map(AgentRecord::try_from)
            .collect::<Result<_, _>>()?;
        Ok(page_of(items, limit, |r: &AgentRecord| {
            let a = &r.agent;
            format!("{}.{}.{}", a.project_name.as_str(), a.name.as_str(), a.id)
        }))
    }

    async fn get(&self, id: AgentId) -> Result<Option<AgentRecord>, StoreError> {
        let mut conn = self.state.reader().acquire().await.map_err(db_error)?;
        fetch(&mut conn, id).await
    }

    async fn desired_all(&self) -> Result<Vec<AgentRecord>, StoreError> {
        let rows = sqlx::query_as!(
            AgentRow,
            "SELECT a.id, a.org_id, a.project_id, p.name AS project_name, a.name, a.image_digest,
               a.spec_json, a.spec_version, a.intent_static_hash, a.intent_network_hash,
               a.bundle_hash, a.policy_apply_id, a.widening_apply_id, a.generation, a.desired, a.status,
               a.status_reason, a.stopped, a.restart_request_json, a.last_restart_count,
               a.stable_restart_count, a.stable_since,
               a.failure_count, a.failure_window_start, a.next_attempt_at, a.created_at,
               a.updated_at, a.deleted_at
             FROM agents a JOIN projects p ON p.id = a.project_id
             WHERE a.deleted_at IS NULL AND p.name <> ?1 ORDER BY a.id",
            PROBE,
        )
        .fetch_all(self.state.reader())
        .await
        .map_err(db_error)?;
        rows.into_iter().map(AgentRecord::try_from).collect()
    }

    async fn transition(&self, t: AgentTransition) -> Result<AgentRecord, StoreError> {
        lifecycle::transition(&self.state, t).await
    }

    async fn begin_generation(&self, b: BeginGeneration) -> Res<(AgentRecord, RuntimeOp)> {
        lifecycle::begin_generation(&self.state, b).await
    }

    async fn refresh_intent_hashes(&self, updates: &[(AgentId, IntentHashes)]) -> Res<u32> {
        lifecycle::refresh_intent_hashes(&self.state, updates).await
    }

    async fn request_restart(&self, r: RestartWrite) -> Res<()> {
        lifecycle::request_restart(&self.state, r).await
    }
}
