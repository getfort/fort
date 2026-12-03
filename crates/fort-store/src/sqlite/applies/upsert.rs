//! The row upserts of `commit_apply`: one rule for every kind ([`step`]), a new id for a
//! re-added name and `Conflict` while its removal is unfinished (S9, R55), `policy_apply_id`
//! on any agent change (R73).

use fort_core::ledger::payload::{AgentChange, AgentDesired, EntryBody};
use fort_core::ledger::{Actor, Hash32, LedgerDraft, StreamRef};
use fort_core::runtime::ApplyId;
use fort_core::toolhost::ToolServerId;
use fort_core::{AgentId, BundleHash, Generation, OrgId, ProjectId};
use ulid::Ulid;

use super::live::{LiveAgent, Step, live_agent, live_project, live_tool_server, step};
use crate::error::StoreError;
use crate::sqlite::agents::fetch;
use crate::sqlite::approvals::rows::{Tx, constraint, db_error, parse};
use crate::types::TimestampMs;
use crate::types::{AgentRecord, Desired, DesiredAgent, DesiredProject, DesiredToolServer};

/// Where the rows come from: an apply, or a probe run (`ProbeRepo::create_rows`).
pub(in crate::sqlite) struct Src<'a> {
    pub org: &'a OrgId,
    /// The apply, or the probe id: the `apply_id` of the `agent_desired` drafts.
    pub apply: ApplyId,
    pub bundle: BundleHash,
    /// `agents.policy_apply_id` of an added or changed agent; `None` for probe rows (R73, R79).
    pub policy_apply: Option<ApplyId>,
    /// `agents.widening_apply_id` of an added or changed agent: the apply, when it carried a
    /// widening proof; `None` otherwise, which keeps the row's (APR-003 rule a', SPA-636).
    pub widening_apply: Option<ApplyId>,
    pub now: i64,
}

/// Upserts project `p` and returns its live or new id; `None` when removed and not there.
pub(in crate::sqlite) async fn upsert_project(
    tx: &mut Tx,
    src: &Src<'_>,
    p: &DesiredProject,
) -> Result<Option<ProjectId>, StoreError> {
    let live = live_project(tx, src.org, &p.name).await?;
    let (old, want, now) = (
        live.map(|(id, _)| id.to_string()),
        p.desired.as_str(),
        src.now,
    );
    match step(live.map(|(_, d)| d), p.desired)? {
        Step::Skip => return Ok(None),
        Step::Update => {
            sqlx::query!(
                "UPDATE projects SET desired = ?1, updated_at = ?2 WHERE id = ?3",
                want,
                now,
                old,
            )
            .execute(&mut **tx)
            .await
            .map_err(db_error)?;
            return Ok(live.map(|(id, _)| id));
        }
        Step::Insert => {}
    }
    let project = ProjectId::from_ulid(Ulid::generate());
    let (id, org, name) = (project.to_string(), src.org.as_str(), p.name.as_str());
    sqlx::query!(
        "INSERT INTO projects (id, org_id, name, openshell_workspace, desired, state, created_at,
           updated_at) VALUES (?1, ?2, ?3, ?3, 'present', 'pending', ?4, ?4)",
        id,
        org,
        name,
        now,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("projects"))?;
    Ok(Some(project))
}

/// The agent's `agent_desired {apply_id, change, sections}` on its stream. An agent with no
/// sandbox yet reports generation 1, the one its first deploy creates.
fn agent_desired(
    rec: &AgentRecord,
    src: &Src<'_>,
    a: &DesiredAgent,
    change: AgentChange,
) -> Result<LedgerDraft, StoreError> {
    let body = EntryBody::AgentDesired(AgentDesired {
        generation: rec.generation.unwrap_or(Generation::FIRST),
        bundle_hash: rec.bundle_hash,
        intent_hash: Hash32::from_bytes(rec.hashes.intent_hash),
        apply_id: src.apply,
        change,
        sections: a.sections.clone(),
    });
    let stream = StreamRef::Agent(rec.agent.id).id();
    let ts = TimestampMs::from_millis(src.now);
    LedgerDraft::new(stream, ts, Actor::System {}, None, body)
        .map_err(|_| StoreError::Constraint("ledger_outbox_record"))
}

async fn insert_agent(
    tx: &mut Tx,
    src: &Src<'_>,
    project: ProjectId,
    a: &DesiredAgent,
) -> Result<AgentId, StoreError> {
    let agent = AgentId::from_ulid(Ulid::generate());
    let (id, org, project, name) = (
        agent.to_string(),
        src.org.as_str(),
        project.to_string(),
        a.key.agent.as_str(),
    );
    let (image, version) = (a.image.to_string(), i64::from(a.spec_version));
    let (st, net) = (
        a.hashes.static_hash.as_slice(),
        a.hashes.network_hash.as_slice(),
    );
    let (bundle, apply, widening, now) = (
        src.bundle.as_bytes().as_slice(),
        src.policy_apply.map(|p| p.to_string()),
        src.widening_apply.map(|p| p.to_string()),
        src.now,
    );
    sqlx::query!(
        "INSERT INTO agents (id, org_id, project_id, name, image_digest, spec_json, spec_version,
           intent_static_hash, intent_network_hash, bundle_hash, policy_apply_id,
           widening_apply_id, desired, status, stopped, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?13, 'present', 'pending',
           CASE WHEN EXISTS (SELECT 1 FROM stops WHERE org_id = ?2 AND scope = 'all'
             AND released_at IS NULL) THEN 1 ELSE 0 END, ?12, ?12)",
        id,
        org,
        project,
        name,
        image,
        a.spec_json,
        version,
        st,
        net,
        bundle,
        apply,
        now,
        widening,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("agents"))?;
    Ok(agent)
}

/// The agent's last changer, last widening and desired state after this apply. R73: any change,
/// rules-only included, names this apply. A change names it as the last widening only when the
/// apply carried a widening proof; otherwise the row's stays (APR-003 rule a', SPA-636): a
/// harmless apply never lifts the bar on the last widening.
fn owners(
    src: &Src<'_>,
    l: &LiveAgent,
    change: Option<AgentChange>,
) -> (Option<ApplyId>, Option<ApplyId>, Desired) {
    match change {
        Some(AgentChange::Added | AgentChange::Changed) => (
            src.policy_apply,
            src.widening_apply.or(l.widening_apply),
            l.desired,
        ),
        Some(AgentChange::Removed) => (l.policy_apply, l.widening_apply, Desired::Absent),
        None => (l.policy_apply, l.widening_apply, l.desired),
    }
}

async fn update_agent(
    tx: &mut Tx,
    src: &Src<'_>,
    l: &LiveAgent,
    a: &DesiredAgent,
) -> Result<(), StoreError> {
    // R9: the runtime bundle moves only when what the sandbox runs changed.
    let moved = l.hashes != (a.hashes.static_hash, a.hashes.network_hash);
    let bundle = if moved {
        src.bundle.as_bytes().to_vec()
    } else {
        l.bundle.clone()
    };
    let (policy, widening, desired) = owners(src, l, a.change);
    let (image, version, desired) = (
        a.image.to_string(),
        i64::from(a.spec_version),
        desired.as_str(),
    );
    let (st, net) = (&a.hashes.static_hash[..], &a.hashes.network_hash[..]);
    let (policy, widening) = (
        policy.map(|p| p.to_string()),
        widening.map(|p| p.to_string()),
    );
    let (id, now) = (l.id.to_string(), src.now);
    sqlx::query!(
        "UPDATE agents SET image_digest = ?1, spec_json = ?2, spec_version = ?3,
           intent_static_hash = ?4, intent_network_hash = ?5, bundle_hash = ?6,
           policy_apply_id = ?7, desired = ?8, updated_at = ?9, widening_apply_id = ?11
         WHERE id = ?10",
        image,
        a.spec_json,
        version,
        st,
        net,
        bundle,
        policy,
        desired,
        now,
        id,
        widening,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("agents"))?;
    // A widening change moves the bar: the upgrade's other wideners of this agent go (SPA-636).
    if src.widening_apply.is_some()
        && matches!(a.change, Some(AgentChange::Added | AgentChange::Changed))
    {
        sqlx::query!("DELETE FROM agent_legacy_wideners WHERE agent_id = ?1", id)
            .execute(&mut **tx)
            .await
            .map_err(db_error)?;
    }
    if moved && a.change != Some(AgentChange::Removed) {
        restart(tx, &id).await?;
    }
    Ok(())
}

/// Row 26 (design/06 §3.5; owner decision on #106, SPA-331): a crashed or failed agent whose
/// intent changed starts again from pending, its failure counters reset. One whose intent is
/// unchanged (a rules-only change) keeps its status.
async fn restart(tx: &mut Tx, id: &str) -> Result<(), StoreError> {
    sqlx::query!(
        "UPDATE agents SET status = 'pending', status_reason = '', failure_count = 0,
               failure_window_start = NULL, next_attempt_at = NULL
             WHERE id = ?1 AND status IN ('crashed', 'failed')",
        id,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("agents"))?;
    Ok(())
}

/// Upserts the agent row of `a`; returns its record (unless removed) and its draft.
pub(in crate::sqlite) async fn upsert_agent(
    tx: &mut Tx,
    src: &Src<'_>,
    a: &DesiredAgent,
) -> Result<(Option<AgentRecord>, Option<LedgerDraft>), StoreError> {
    let (project, _) = live_project(tx, src.org, &a.key.project)
        .await?
        .ok_or(StoreError::Constraint("agents_project"))?;
    let live = live_agent(tx, project, &a.key.agent).await?;
    let removed = a.change == Some(AgentChange::Removed);
    let want = if removed {
        Desired::Absent
    } else {
        Desired::Present
    };
    let id = match (step(live.as_ref().map(|l| l.desired), want)?, &live) {
        (Step::Skip, _) => return Ok((None, None)),
        // The diff says new, the store has it live: they disagree, so nothing is written.
        (Step::Update, Some(_)) if a.change == Some(AgentChange::Added) => {
            return Err(StoreError::Conflict);
        }
        (Step::Update, Some(l)) => {
            update_agent(tx, src, l, a).await?;
            l.id
        }
        (Step::Insert, _) => insert_agent(tx, src, project, a).await?,
        // `step` updates only a live row.
        (Step::Update, None) => return Err(StoreError::Corrupt),
    };
    let rec = fetch(tx, id).await?.ok_or(StoreError::Corrupt)?;
    let draft = a
        .change
        .map(|ch| agent_desired(&rec, src, a, ch))
        .transpose()?;
    Ok(((!removed).then_some(rec), draft))
}

async fn update_tool_server(
    tx: &mut Tx,
    src: &Src<'_>,
    id: &str,
    t: &DesiredToolServer,
) -> Result<(), StoreError> {
    let (image, version, hash) = (
        t.image.to_string(),
        i64::from(t.spec_version),
        t.spec_hash.as_bytes().as_slice(),
    );
    let (want, now) = (t.desired.as_str(), src.now);
    sqlx::query!(
        "UPDATE tool_servers SET image_digest = ?1, spec_json = ?2, spec_version = ?3,
           spec_hash = ?4, desired = ?5, updated_at = ?6 WHERE id = ?7",
        image,
        t.spec_json,
        version,
        hash,
        want,
        now,
        id,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("tool_servers"))?;
    Ok(())
}

async fn insert_tool_server(
    tx: &mut Tx,
    src: &Src<'_>,
    project: ProjectId,
    t: &DesiredToolServer,
) -> Result<ToolServerId, StoreError> {
    let server = ToolServerId::from_ulid(Ulid::generate());
    let (id, org, project, name) = (
        server.to_string(),
        src.org.as_str(),
        project.to_string(),
        t.name.as_str(),
    );
    let (image, version, hash) = (
        t.image.to_string(),
        i64::from(t.spec_version),
        t.spec_hash.as_bytes().as_slice(),
    );
    let now = src.now;
    sqlx::query!(
        "INSERT INTO tool_servers (id, org_id, project_id, name, image_digest, spec_json,
           spec_version, spec_hash, desired, status, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 'present', 'pulling', ?9, ?9)",
        id,
        org,
        project,
        name,
        image,
        t.spec_json,
        version,
        hash,
        now,
    )
    .execute(&mut **tx)
    .await
    .map_err(constraint("tool_servers"))?;
    Ok(server)
}

/// Upserts the tool server of `t` and returns its live or new id; `None` when removed and not
/// there.
pub(in crate::sqlite) async fn upsert_tool_server(
    tx: &mut Tx,
    src: &Src<'_>,
    t: &DesiredToolServer,
) -> Result<Option<ToolServerId>, StoreError> {
    let (project, _) = live_project(tx, src.org, &t.project)
        .await?
        .ok_or(StoreError::Constraint("tool_servers_project"))?;
    let live = live_tool_server(tx, project, &t.name).await?;
    let old = live.as_ref().map(|l| l.0.clone());
    match (step(live.map(|l| l.1), t.desired)?, old) {
        (Step::Update, Some(old)) => {
            update_tool_server(tx, src, &old, t).await?;
            parse(&old).map(Some)
        }
        (Step::Insert, _) => insert_tool_server(tx, src, project, t).await.map(Some),
        (Step::Skip, _) => Ok(None),
        // `step` updates only a live row.
        (Step::Update, None) => Err(StoreError::Corrupt),
    }
}
