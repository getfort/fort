//! `ProbeRepo`: the only writer of project `fort-probe` (R79); runs are grouped by the label
//! `fort.io/probe = <probe_id>` (R101, R102).

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use fort_core::approval::RefusalReason;
use fort_core::gate::AgentIds;
use fort_core::ledger::payload::AgentChange;
use fort_core::policy_ir::{AgentKey, ProjectName};
use fort_core::runtime::ApplyId;
use fort_store::StoreError;
use fort_store::repos::ProbeRepo;
use fort_store::types::{
    Desired, DesiredAgent, EntityKind, Label, OrgId, ProbeIds, ProbeRows, StoredBundle, TimestampMs,
};

use super::commit::Source;
use super::{FakeStore, LabelRow, PROBE_LABEL, PROBE_PROJECT, State};

/// Every row in `fort-probe` and no agent name twice, before anything is written.
fn checked(r: &ProbeRows) -> Result<(), StoreError> {
    let probe = |p: &ProjectName| p.as_str() == PROBE_PROJECT;
    if !probe(&r.tool_server.project) || !r.agents.iter().all(|a| probe(&a.key.project)) {
        return Err(StoreError::Constraint("fort_probe_only"));
    }
    // Two agents of one run with one name: the second would take over the first.
    let keys: BTreeSet<_> = r.agents.iter().map(|a| &a.key).collect();
    if keys.len() != r.agents.len() {
        return Err(StoreError::Constraint("agents_live_name"));
    }
    Ok(())
}

impl State {
    fn probe_label(&mut self, kind: EntityKind, entity: String, probe: ApplyId, now: TimestampMs) {
        self.labels.push(LabelRow {
            org: OrgId::default(),
            kind,
            entity,
            label: Label {
                key: PROBE_LABEL.to_owned(),
                value: probe.to_string(),
                source: "probe".to_owned(),
                updated_at: now,
            },
        });
    }

    fn create_probe_rows(
        &mut self,
        r: &ProbeRows,
        now: TimestampMs,
    ) -> Result<ProbeIds, StoreError> {
        checked(r)?;
        if !self.bundles.contains_key(&r.bundle_hash) {
            return Err(StoreError::Constraint("agents_bundle"));
        }
        let org = OrgId::default();
        let name = ProjectName::new(PROBE_PROJECT).map_err(|_| StoreError::Corrupt)?;
        let project = self
            .upsert_project(&org, &name, Desired::Present, now)?
            .ok_or(StoreError::Corrupt)?;
        // A run inserts its rows; it never takes over another run's (`*_live_name`).
        let taken = self.tool_servers.values().any(|t| {
            t.project_id == project && t.name == r.tool_server.name && t.deleted_at.is_none()
        });
        if taken {
            return Err(StoreError::Constraint("tool_servers_live_name"));
        }
        if r.agents
            .iter()
            .any(|a| self.live_agent(project, a.key.agent.as_str()).is_some())
        {
            return Err(StoreError::Constraint("agents_live_name"));
        }
        let tool_server = self
            .upsert_tool_server(&org, &r.tool_server, now)?
            .ok_or(StoreError::Constraint("fort_probe_tool_server"))?;
        self.probe_label(
            EntityKind::ToolServer,
            tool_server.to_string(),
            r.probe_id,
            now,
        );
        let src = Source {
            org,
            apply: r.probe_id,
            bundle: r.bundle_hash,
            policy_apply: None,
            widening_apply: None,
            now,
        };
        let mut agents = AgentIds::new();
        let mut drafts = vec![];
        for a in &r.agents {
            // Every probe agent gets its `agent_desired {apply_id: probe_id}` row.
            let a = &DesiredAgent {
                change: Some(a.change.unwrap_or(AgentChange::Added)),
                ..a.clone()
            };
            let (agent, draft) = self.upsert_agent(&src, a)?;
            let agent = agent.ok_or(StoreError::Constraint("fort_probe_agent"))?;
            self.probe_label(EntityKind::Agent, agent.id.to_string(), r.probe_id, now);
            agents.insert(a.key.clone(), agent);
            drafts.extend(draft);
        }
        self.outbox(drafts);
        Ok(ProbeIds {
            probe_id: r.probe_id,
            project,
            tool_server,
            agents,
        })
    }

    /// The run label of row `id` of `kind`, if any.
    fn run_of(&self, kind: EntityKind, id: &str) -> Option<&str> {
        self.labels
            .iter()
            .find(|l| l.kind == kind && l.entity == id && l.label.key == PROBE_LABEL)
            .map(|l| l.label.value.as_str())
    }

    /// The run's live rows, soft-deleted, with the agents' approvals refused; a live row outside
    /// `fort-probe` or of another run refuses the whole call, and missing or deleted rows are
    /// skipped (decision 6, code review).
    fn remove_probe_rows(&mut self, p: &ProbeIds, now: TimestampMs) -> Result<(), StoreError> {
        let run = p.probe_id.to_string();
        let foreign = |project: &str, kind, id: String| {
            project != PROBE_PROJECT || self.run_of(kind, &id) != Some(run.as_str())
        };
        let mut agents = vec![];
        for a in p.agents.values() {
            let Some(rec) = self.agents.get(&a.id).filter(|r| r.deleted_at.is_none()) else {
                continue;
            };
            if foreign(
                rec.agent.project_name.as_str(),
                EntityKind::Agent,
                a.id.to_string(),
            ) {
                return Err(StoreError::Constraint("fort_probe_only"));
            }
            agents.push(a.id);
        }
        let server = self.tool_servers.get(&p.tool_server);
        let server = server.filter(|t| t.deleted_at.is_none()).map(|t| {
            let project = self.projects.get(&t.project_id);
            let name = project.map_or("", |pr| pr.name.as_str());
            foreign(name, EntityKind::ToolServer, t.id.to_string())
        });
        if server == Some(true) {
            return Err(StoreError::Constraint("fort_probe_only"));
        }
        for id in agents {
            if let Some(rec) = self.agents.get_mut(&id) {
                rec.desired = Desired::Absent;
                rec.deleted_at = Some(now);
                rec.updated_at = now;
            }
            self.refuse_for_agent(id, None, RefusalReason::AgentRemoved, now)?;
        }
        if server.is_some()
            && let Some(t) = self.tool_servers.get_mut(&p.tool_server)
        {
            t.desired = Desired::Absent;
            t.deleted_at = Some(now);
            t.updated_at = now;
        }
        Ok(())
    }

    /// The live probe rows, grouped by run.
    fn probe_leftovers(&self) -> Vec<ProbeIds> {
        let org = OrgId::default();
        let Some(project) = self.live_project(&org, PROBE_PROJECT).map(|p| p.id) else {
            return vec![];
        };
        let run_of = |kind, id: String| {
            self.labels
                .iter()
                .find(|l| l.kind == kind && l.entity == id && l.label.key == PROBE_LABEL)
                .and_then(|l| l.label.value.parse::<ApplyId>().ok())
        };
        let mut runs: BTreeMap<ApplyId, (Option<_>, AgentIds)> = BTreeMap::new();
        let servers = self.tool_servers.values();
        for t in servers.filter(|t| t.project_id == project && t.deleted_at.is_none()) {
            if let Some(run) = run_of(EntityKind::ToolServer, t.id.to_string()) {
                runs.entry(run).or_default().0 = Some(t.id);
            }
        }
        let agents = self.agents.values();
        for a in agents.filter(|a| a.agent.project_id == project && a.deleted_at.is_none()) {
            if let Some(run) = run_of(EntityKind::Agent, a.agent.id.to_string()) {
                let key = AgentKey {
                    project: a.agent.project_name.clone(),
                    agent: a.agent.name.clone(),
                };
                runs.entry(run).or_default().1.insert(key, a.agent.clone());
            }
        }
        runs.into_iter()
            .filter_map(|(probe_id, (ts, agents))| {
                Some(ProbeIds {
                    probe_id,
                    project,
                    tool_server: ts?,
                    agents,
                })
            })
            .collect()
    }
}

#[async_trait]
impl ProbeRepo for FakeStore {
    async fn put_bundle(&self, b: &StoredBundle) -> Result<(), StoreError> {
        self.write(|s| {
            s.bundles.entry(b.hash).or_insert_with(|| b.clone());
            Ok(())
        })
    }

    async fn create_rows(&self, r: &ProbeRows, now: TimestampMs) -> Result<ProbeIds, StoreError> {
        self.write(|s| s.create_probe_rows(r, now))
    }

    async fn remove_rows(&self, probe: &ProbeIds, now: TimestampMs) -> Result<(), StoreError> {
        self.write(|s| s.remove_probe_rows(probe, now))
    }

    async fn leftovers(&self) -> Result<Vec<ProbeIds>, StoreError> {
        self.read(|s| Ok(s.probe_leftovers()))
    }
}
