//! `ProbeRepo` (R79; design/06 §3.5.1, design/16 §3.2): the only writer of `fort-probe` rows.
//! The probe bundle is stored without an apply; a run's rows go through the same inserts as an
//! apply (`applies::upsert`, `policy_apply_id` NULL), each labelled `fort.io/probe = <probe_id>`,
//! in one transaction with their `agent_desired` outbox rows; removal is a soft delete that
//! refuses the agents' approvals and revokes their grants; `leftovers` groups the live rows by
//! that label (R101, R102).

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use fort_core::approval::RefusalReason;
use fort_core::gate::AgentIds;
use fort_core::ledger::payload::AgentChange;
use fort_core::policy_ir::{AgentKey, AgentName, ProjectName};
use fort_core::runtime::ApplyId;
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentId, AgentRef, OrgId, ProjectId};

use super::agents::PROBE;
use super::applies::{
    Src, live_agent, live_project, live_tool_server, upsert_agent, upsert_project,
    upsert_tool_server,
};
use super::approvals::refuse::refuse_agent;
use super::approvals::rows::{Tx, begin, commit, constraint, db_error, parse};
use super::bundles::insert_bundle;
use super::outbox;
use super::projects::Res;
use super::shells::SqliteStore;
use crate::error::StoreError;
use crate::repos::ProbeRepo;
use crate::types::{
    Desired, DesiredAgent, DesiredProject, EntityKind, ProbeIds, ProbeRows, StoredBundle,
    TimestampMs,
};

/// The label that groups a run's rows (R101).
const PROBE_LABEL: &str = "fort.io/probe";

/// Labels `kind` row `id` with run `probe`.
async fn label(
    tx: &mut Tx,
    kind: EntityKind,
    id: &str,
    probe: ApplyId,
    now: i64,
) -> Result<(), StoreError> {
    let (kind, probe) = (kind.as_str(), probe.to_string());
    sqlx::query!(
        "INSERT INTO labels (org_id, entity_kind, entity_id, key, value, source, updated_at)
         VALUES ('default', ?1, ?2, ?3, ?4, 'probe', ?5)",
        kind,
        id,
        PROBE_LABEL,
        probe,
        now,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("labels"))?;
    Ok(())
}

/// The run's live names are free: a run never takes over another run's rows (`*_live_name`).
async fn names_free(tx: &mut Tx, project: ProjectId, r: &ProbeRows) -> Result<(), StoreError> {
    if live_tool_server(tx, project, &r.tool_server.name)
        .await?
        .is_some()
    {
        return Err(StoreError::Constraint("tool_servers_live_name"));
    }
    for a in &r.agents {
        if live_agent(tx, project, &a.key.agent).await?.is_some() {
            return Err(StoreError::Constraint("agents_live_name"));
        }
    }
    Ok(())
}

/// `ProbeRepo::create_rows` inside `tx`.
async fn create(tx: &mut Tx, r: &ProbeRows, now: TimestampMs) -> Result<ProbeIds, StoreError> {
    let bundle = r.bundle_hash.as_bytes().as_slice();
    let known = sqlx::query_scalar!("SELECT 1 AS found FROM bundles WHERE hash = ?1", bundle)
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)?;
    if known.is_none() {
        return Err(StoreError::Constraint("agents_bundle"));
    }
    let org = OrgId::default();
    let src = Src {
        org: &org,
        apply: r.probe_id,
        bundle: r.bundle_hash,
        policy_apply: None,
        widening_apply: None,
        now: now.as_millis(),
    };
    let name = ProjectName::new(PROBE).map_err(|_| StoreError::Corrupt)?;
    let desired = DesiredProject {
        name,
        desired: Desired::Present,
    };
    let project = upsert_project(tx, &src, &desired)
        .await?
        .ok_or(StoreError::Corrupt)?;
    names_free(tx, project, r).await?;
    let server = upsert_tool_server(tx, &src, &r.tool_server)
        .await?
        .ok_or(StoreError::Constraint("fort_probe_tool_server"))?;
    let kind = EntityKind::ToolServer;
    label(tx, kind, &server.to_string(), r.probe_id, src.now).await?;
    let (mut agents, mut drafts) = (AgentIds::new(), vec![]);
    for a in &r.agents {
        // Every probe agent gets its `agent_desired {apply_id: probe_id}` row.
        let a = &DesiredAgent {
            change: Some(a.change.unwrap_or(AgentChange::Added)),
            ..a.clone()
        };
        let (rec, draft) = upsert_agent(tx, &src, a).await?;
        let rec = rec.ok_or(StoreError::Constraint("fort_probe_agent"))?;
        let id = rec.agent.id.to_string();
        label(tx, EntityKind::Agent, &id, r.probe_id, src.now).await?;
        agents.insert(a.key.clone(), rec.agent);
        drafts.extend(draft);
    }
    outbox::insert(tx, &drafts).await?;
    Ok(ProbeIds {
        probe_id: r.probe_id,
        project,
        tool_server: server,
        agents,
    })
}

/// Whether a row `p` names is one to remove: `false` when missing or already deleted; a live row
/// outside `fort-probe` or of another run is `fort_probe_only` (decision 6, code review).
fn of_run(row: Option<(String, Option<i64>, Option<String>)>, p: &ProbeIds) -> Res<bool> {
    let Some((project, deleted, run)) = row else {
        return Ok(false);
    };
    if deleted.is_some() {
        return Ok(false);
    }
    if project != PROBE || run != Some(p.probe_id.to_string()) {
        return Err(StoreError::Constraint("fort_probe_only"));
    }
    Ok(true)
}

/// The live agents of run `p` it names, and whether its tool server is live; refuses any other
/// live row before anything is written.
async fn live_rows(tx: &mut Tx, p: &ProbeIds) -> Res<(Vec<AgentId>, bool)> {
    let mut agents = vec![];
    for a in p.agents.values() {
        let id = a.id.to_string();
        let row = sqlx::query!(
            "SELECT p.name, a.deleted_at, (SELECT l.value FROM labels l WHERE l.org_id = a.org_id
               AND l.entity_kind = 'agent' AND l.entity_id = a.id AND l.key = ?2) AS run
             FROM agents a JOIN projects p ON p.id = a.project_id WHERE a.id = ?1",
            id,
            PROBE_LABEL,
        )
        .fetch_optional(&mut **tx)
        .await
        .map_err(db_error)?;
        if of_run(row.map(|r| (r.name, r.deleted_at, r.run)), p)? {
            agents.push(a.id);
        }
    }
    let id = p.tool_server.to_string();
    let row = sqlx::query!(
        "SELECT p.name, t.deleted_at, (SELECT l.value FROM labels l WHERE l.org_id = t.org_id
           AND l.entity_kind = 'tool_server' AND l.entity_id = t.id AND l.key = ?2) AS run
         FROM tool_servers t JOIN projects p ON p.id = t.project_id WHERE t.id = ?1",
        id,
        PROBE_LABEL,
    )
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_error)?;
    let server = of_run(row.map(|r| (r.name, r.deleted_at, r.run)), p)?;
    Ok((agents, server))
}

/// `ProbeRepo::remove_rows` inside `tx`: soft delete of the run's live rows (a repeat keeps the
/// first `deleted_at`); the project and the labels stay (decision 2).
async fn remove(tx: &mut Tx, p: &ProbeIds, now: TimestampMs) -> Result<(), StoreError> {
    let (agents, server) = live_rows(tx, p).await?;
    let ms = now.as_millis();
    for a in agents {
        let id = a.to_string();
        sqlx::query!(
            "UPDATE agents SET desired = 'absent', deleted_at = ?1, updated_at = ?1
             WHERE id = ?2 AND deleted_at IS NULL",
            ms,
            id,
        )
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
        refuse_agent(tx, a, None, RefusalReason::AgentRemoved, now).await?;
    }
    if server {
        let id = p.tool_server.to_string();
        sqlx::query!(
            "UPDATE tool_servers SET desired = 'absent', deleted_at = ?1, updated_at = ?1
             WHERE id = ?2 AND deleted_at IS NULL",
            ms,
            id,
        )
        .execute(&mut **tx)
        .await
        .map_err(db_error)?;
    }
    Ok(())
}

/// The live probe rows of `project`, grouped by their `fort.io/probe` label.
async fn runs(tx: &mut Tx, project: ProjectId) -> Result<Vec<ProbeIds>, StoreError> {
    let key = project.to_string();
    let servers = sqlx::query!(
        "SELECT t.id, l.value FROM tool_servers t JOIN labels l ON l.org_id = t.org_id
           AND l.entity_kind = 'tool_server' AND l.entity_id = t.id AND l.key = ?2
         WHERE t.project_id = ?1 AND t.deleted_at IS NULL",
        key,
        PROBE_LABEL,
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(db_error)?;
    let agents = sqlx::query!(
        "SELECT a.id, a.name, l.value FROM agents a JOIN labels l ON l.org_id = a.org_id
           AND l.entity_kind = 'agent' AND l.entity_id = a.id AND l.key = ?2
         WHERE a.project_id = ?1 AND a.deleted_at IS NULL",
        key,
        PROBE_LABEL,
    )
    .fetch_all(&mut **tx)
    .await
    .map_err(db_error)?;
    let mut runs: BTreeMap<ApplyId, (Option<ToolServerId>, AgentIds)> = BTreeMap::new();
    for t in servers {
        runs.entry(parse(&t.value)?).or_default().0 = Some(parse(&t.id)?);
    }
    let project_name = ProjectName::new(PROBE).map_err(|_| StoreError::Corrupt)?;
    for a in agents {
        let name = AgentName::new(a.name).map_err(|_| StoreError::Corrupt)?;
        let key = AgentKey {
            project: project_name.clone(),
            agent: name.clone(),
        };
        let agent = AgentRef {
            id: parse(&a.id)?,
            project_id: project,
            project_name: project_name.clone(),
            name,
        };
        runs.entry(parse(&a.value)?)
            .or_default()
            .1
            .insert(key, agent);
    }
    // A run without a live tool server is not listed, as in the fake.
    let listed = runs.into_iter().filter_map(|(probe_id, (server, agents))| {
        Some(ProbeIds {
            probe_id,
            project,
            tool_server: server?,
            agents,
        })
    });
    Ok(listed.collect())
}

#[async_trait]
impl ProbeRepo for SqliteStore {
    async fn put_bundle(&self, b: &StoredBundle) -> Result<(), StoreError> {
        let mut tx = begin(&self.state).await?;
        insert_bundle(&mut tx, b).await?;
        commit(tx).await
    }

    async fn create_rows(&self, r: &ProbeRows, now: TimestampMs) -> Result<ProbeIds, StoreError> {
        let outside =
            !r.tool_server.project.is_probe() || r.agents.iter().any(|a| !a.key.project.is_probe());
        if outside {
            return Err(StoreError::Constraint("fort_probe_only"));
        }
        // Two agents of one run with one name: the second would take over the first.
        let keys: BTreeSet<_> = r.agents.iter().map(|a| &a.key).collect();
        if keys.len() != r.agents.len() {
            return Err(StoreError::Constraint("agents_live_name"));
        }
        let mut tx = begin(&self.state).await?;
        let ids = create(&mut tx, r, now).await?;
        commit(tx).await?;
        Ok(ids)
    }

    async fn remove_rows(&self, probe: &ProbeIds, now: TimestampMs) -> Result<(), StoreError> {
        let mut tx = begin(&self.state).await?;
        remove(&mut tx, probe, now).await?;
        commit(tx).await
    }

    async fn leftovers(&self) -> Result<Vec<ProbeIds>, StoreError> {
        // One snapshot: the project, its tool servers and its agents.
        let mut tx = self.state.reader().begin().await.map_err(db_error)?;
        let name = ProjectName::new(PROBE).map_err(|_| StoreError::Corrupt)?;
        let Some((project, _)) = live_project(&mut tx, &OrgId::default(), &name).await? else {
            return Ok(vec![]);
        };
        runs(&mut tx, project).await
    }
}
