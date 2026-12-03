//! `BundleRepo::commit_apply` and the row upserts it shares with `ProbeRepo::create_rows`.
//! Every upsert follows one rule ([`step`]), as the SQLite store does: a name re-added while
//! its removal is unfinished is `Conflict`, and a re-add after that gets a new id (S9, R55).

use fort_core::approval::StopScope;
use fort_core::gate::AgentIds;
use fort_core::ledger::LedgerDraft;
use fort_core::ledger::payload::AgentChange;
use fort_core::policy_ir::ProjectName;
use fort_core::runtime::{ApplyId, ProjectState, WorkspaceRef};
use fort_core::toolhost::{ToolServerId, ToolServerState};
use fort_core::{AgentId, AgentRef, BundleHash, ProjectId};
use fort_store::StoreError;
use fort_store::types::{
    ActiveBundle, AgentRecord, AgentStatus, ApplyRecord, ApplyState, BundleLabel, CommitApply,
    Desired, DesiredAgent, DesiredToolServer, EntityKind, Label, LabelTarget, OrgId, Project,
    TimestampMs, ToolServerRecord,
};

use super::drafts::agent_desired;
use super::{LabelRow, PROBE_PROJECT, State};

/// Where an agent row comes from: the apply (or probe run) and its bundle.
pub(crate) struct Source {
    pub org: OrgId,
    pub apply: ApplyId,
    pub bundle: BundleHash,
    /// `agents.policy_apply_id` for an added or changed agent; `None` for probe rows.
    pub policy_apply: Option<ApplyId>,
    /// `agents.widening_apply_id` for an added or changed agent: the apply, when it carried a
    /// widening proof; `None` keeps the row's (APR-003 rule a', SPA-636), as the SQLite store.
    pub widening_apply: Option<ApplyId>,
    pub now: TimestampMs,
}

/// What an upsert does with a declared row, given the live row's `desired` (if any).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Step {
    /// Removed and not there: nothing.
    Skip,
    /// New: insert a row with a new id.
    Insert,
    /// Update the live row.
    Update,
}

/// The one rule for every kind. A live row that is still `absent` is a removal the reconciler
/// has not finished (it sets `deleted_at`), so re-adding its name is `Conflict`.
const fn step(live: Option<Desired>, want: Desired) -> Result<Step, StoreError> {
    match (live, want) {
        (None, Desired::Absent) => Ok(Step::Skip),
        (None, Desired::Present) => Ok(Step::Insert),
        (Some(Desired::Absent), Desired::Present) => Err(StoreError::Conflict),
        (Some(_), _) => Ok(Step::Update),
    }
}

fn names_probe(c: &CommitApply) -> bool {
    let probe = |p: &ProjectName| p.as_str() == PROBE_PROJECT;
    c.projects.iter().any(|p| probe(&p.name))
        || c.agents.iter().any(|a| probe(&a.key.project))
        || c.tool_servers.iter().any(|t| probe(&t.project))
        || c.labels.iter().any(|l| match &l.target {
            LabelTarget::Project(p) | LabelTarget::ToolServer(p, _) => probe(p),
            LabelTarget::Agent(k) => probe(&k.project),
        })
}

impl State {
    pub(crate) fn commit_apply(
        &mut self,
        c: CommitApply,
    ) -> Result<(ApplyRecord, AgentIds), StoreError> {
        let authorised_by = c.authorised_by();
        let apply = self.applies.get(&c.apply_id).ok_or(StoreError::NotFound)?;
        let active = self.active.get(&c.org_id).map(|a| a.bundle_hash);
        if apply.state != ApplyState::Staged
            || apply.org_id != c.org_id
            || active != apply.previous_hash
        {
            return Err(StoreError::Conflict);
        }
        if names_probe(&c) {
            return Err(StoreError::Constraint("fort_probe_only"));
        }
        let src = Source {
            org: c.org_id.clone(),
            apply: c.apply_id,
            bundle: apply.bundle_hash,
            policy_apply: Some(c.apply_id),
            widening_apply: authorised_by.is_some().then_some(c.apply_id),
            now: c.now,
        };
        for p in &c.projects {
            self.upsert_project(&src.org, &p.name, p.desired, src.now)?;
        }
        let mut ids = AgentIds::new();
        let mut drafts = vec![c.record];
        for a in &c.agents {
            let (agent, draft) = self.upsert_agent(&src, a)?;
            if let Some(agent) = agent {
                ids.insert(a.key.clone(), agent);
            }
            drafts.extend(draft);
        }
        for t in &c.tool_servers {
            self.upsert_tool_server(&src.org, t, src.now)?;
        }
        self.replace_bundle_labels(&src.org, &c.labels, src.now)?;
        self.active.insert(
            src.org.clone(),
            ActiveBundle {
                org_id: src.org.clone(),
                bundle_hash: src.bundle,
                apply_id: src.apply,
                activated_at: src.now,
            },
        );
        let apply = self
            .applies
            .get_mut(&c.apply_id)
            .ok_or(StoreError::NotFound)?;
        apply.state = ApplyState::Committed;
        apply.finished_at = Some(src.now);
        apply.authorised_by = authorised_by;
        let apply = apply.clone();
        self.outbox(drafts);
        Ok((apply, ids))
    }

    /// The live project `name`, created `pending` when new and present; `None` for a removed
    /// project that does not exist.
    pub(crate) fn upsert_project(
        &mut self,
        org: &OrgId,
        name: &ProjectName,
        desired: Desired,
        now: TimestampMs,
    ) -> Result<Option<ProjectId>, StoreError> {
        let live = self
            .live_project(org, name.as_str())
            .map(|p| (p.id, p.desired));
        match (step(live.map(|l| l.1), desired)?, live) {
            (Step::Skip, _) => return Ok(None),
            (Step::Update, Some((id, _))) => {
                let p = self.projects.get_mut(&id).ok_or(StoreError::Corrupt)?;
                p.desired = desired;
                p.updated_at = now;
                return Ok(Some(id));
            }
            (Step::Update, None) => return Err(StoreError::Corrupt),
            (Step::Insert, _) => {}
        }
        let id = ProjectId::from_ulid(self.next_ulid());
        let project = Project {
            id,
            org_id: org.clone(),
            name: name.clone(),
            workspace: WorkspaceRef::new(name.as_str()).map_err(|_| StoreError::Corrupt)?,
            desired,
            state: ProjectState::Pending,
            state_reason: String::new(),
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        self.projects.insert(id, project);
        Ok(Some(id))
    }

    pub(crate) fn live_agent(&self, project: ProjectId, name: &str) -> Option<AgentId> {
        self.agents
            .values()
            .find(|r| {
                r.agent.project_id == project
                    && r.agent.name.as_str() == name
                    && r.deleted_at.is_none()
            })
            .map(|r| r.agent.id)
    }

    /// Updates or inserts the agent row of `a` (R9, R73) and returns its ref (unless removed)
    /// and its `agent_desired` draft (when the apply changed it).
    pub(crate) fn upsert_agent(
        &mut self,
        src: &Source,
        a: &DesiredAgent,
    ) -> Result<(Option<AgentRef>, Option<LedgerDraft>), StoreError> {
        let project = self
            .live_project(&src.org, a.key.project.as_str())
            .map(|p| p.id)
            .ok_or(StoreError::Constraint("agents_project"))?;
        let live = self.live_agent(project, a.key.agent.as_str());
        let live_desired = live.and_then(|id| self.agents.get(&id)).map(|r| r.desired);
        let removed = a.change == Some(AgentChange::Removed);
        let want = if removed {
            Desired::Absent
        } else {
            Desired::Present
        };
        let rec = match (step(live_desired, want)?, live) {
            (Step::Skip, _) => return Ok((None, None)),
            // The diff says new, the store has it live: they disagree, so nothing is written.
            (Step::Update, Some(_)) if a.change == Some(AgentChange::Added) => {
                return Err(StoreError::Conflict);
            }
            (Step::Update, Some(id)) => {
                let rec = self.agents.get_mut(&id).ok_or(StoreError::Corrupt)?;
                update_agent(rec, src, a);
                let rec = rec.clone();
                // A widening change moves the bar: the upgrade's other wideners go (SPA-636).
                if src.widening_apply.is_some() && widens(a.change) {
                    self.legacy_wideners.remove(&id);
                }
                rec
            }
            (Step::Update, None) => return Err(StoreError::Corrupt),
            (Step::Insert, _) => {
                let rec = self.new_agent(src, project, a);
                self.agents.insert(rec.agent.id, rec.clone());
                rec
            }
        };
        let draft = a
            .change
            .map(|ch| agent_desired(&rec, src.apply, ch, &a.sections, src.now))
            .transpose()?;
        let agent = (!removed).then(|| rec.agent.clone());
        Ok((agent, draft))
    }

    fn new_agent(&mut self, src: &Source, project: ProjectId, a: &DesiredAgent) -> AgentRecord {
        let id = AgentId::from_ulid(self.next_ulid());
        let stopped = self.stops.values().any(|(org, s)| {
            org == &src.org && s.released_at.is_none() && s.scope == StopScope::All
        });
        AgentRecord {
            agent: AgentRef {
                id,
                project_id: project,
                project_name: a.key.project.clone(),
                name: a.key.agent.clone(),
            },
            org_id: src.org.clone(),
            image: a.image.clone(),
            spec_json: a.spec_json.clone(),
            spec_version: a.spec_version,
            hashes: a.hashes,
            bundle_hash: src.bundle,
            policy_apply_id: src.policy_apply,
            widening_apply_id: src.widening_apply,
            generation: None,
            desired: Desired::Present,
            status: AgentStatus::Pending,
            status_reason: String::new(),
            stopped,
            restart_request: None,
            last_restart_count: 0,
            stable_restart_count: None,
            stable_since: None,
            failure_count: 0,
            failure_window_start: None,
            next_attempt_at: None,
            created_at: src.now,
            updated_at: src.now,
            deleted_at: None,
        }
    }

    /// Updates or inserts the tool server of `t`; `None` for a removed one that does not exist.
    pub(crate) fn upsert_tool_server(
        &mut self,
        org: &OrgId,
        t: &DesiredToolServer,
        now: TimestampMs,
    ) -> Result<Option<ToolServerId>, StoreError> {
        let project = self
            .live_project(org, t.project.as_str())
            .map(|p| p.id)
            .ok_or(StoreError::Constraint("tool_servers_project"))?;
        let existing = self
            .tool_servers
            .values_mut()
            .find(|r| r.project_id == project && r.name == t.name && r.deleted_at.is_none());
        let live = existing.as_ref().map(|r| r.desired);
        match (step(live, t.desired)?, existing) {
            (Step::Skip, _) => return Ok(None),
            (Step::Update, Some(r)) => {
                r.image = t.image.clone();
                r.spec_json.clone_from(&t.spec_json);
                r.spec_version = t.spec_version;
                r.spec_hash = t.spec_hash;
                r.desired = t.desired;
                r.updated_at = now;
                return Ok(Some(r.id));
            }
            (Step::Update, None) => return Err(StoreError::Corrupt),
            (Step::Insert, _) => {}
        }
        let id = ToolServerId::from_ulid(self.next_ulid());
        let rec = ToolServerRecord {
            id,
            org_id: org.clone(),
            project_id: project,
            name: t.name.clone(),
            image: t.image.clone(),
            spec_json: t.spec_json.clone(),
            spec_version: t.spec_version,
            spec_hash: t.spec_hash,
            desired: t.desired,
            rev: 0,
            container_id: None,
            // The host's first step for a new tool server.
            state: ToolServerState::Pulling,
            last_error: None,
            restarts: 0,
            relay_token: None,
            created_at: now,
            updated_at: now,
            deleted_at: None,
        };
        self.tool_servers.insert(id, rec);
        Ok(Some(id))
    }

    fn label_entity(&self, org: &OrgId, t: &LabelTarget) -> Option<(EntityKind, String)> {
        let project = |name: &ProjectName| self.live_project(org, name.as_str()).map(|p| p.id);
        match t {
            LabelTarget::Project(p) => Some((EntityKind::Project, project(p)?.to_string())),
            LabelTarget::Agent(k) => {
                let id = self.live_agent(project(&k.project)?, k.agent.as_str())?;
                Some((EntityKind::Agent, id.to_string()))
            }
            LabelTarget::ToolServer(p, name) => {
                let pid = project(p)?;
                let ts = self
                    .tool_servers
                    .values()
                    .find(|r| r.project_id == pid && &r.name == name && r.deleted_at.is_none())?;
                Some((EntityKind::ToolServer, ts.id.to_string()))
            }
        }
    }

    /// Replaces every `source = bundle` label of the org with `labels`.
    fn replace_bundle_labels(
        &mut self,
        org: &OrgId,
        labels: &[BundleLabel],
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        self.labels
            .retain(|l| !(&l.org == org && l.label.source == "bundle"));
        for l in labels {
            let (kind, entity) = self
                .label_entity(org, &l.target)
                .ok_or(StoreError::Constraint("labels_entity"))?;
            self.labels.push(LabelRow {
                org: org.clone(),
                kind,
                entity,
                label: Label {
                    key: l.key.as_str().to_owned(),
                    value: l.value.clone(),
                    source: "bundle".to_owned(),
                    updated_at: now,
                },
            });
        }
        Ok(())
    }
}

/// Whether `change` adds or changes the agent, so that a widening apply names itself on it.
const fn widens(change: Option<AgentChange>) -> bool {
    matches!(change, Some(AgentChange::Added | AgentChange::Changed))
}

fn update_agent(rec: &mut AgentRecord, src: &Source, a: &DesiredAgent) {
    rec.image = a.image.clone();
    rec.spec_json.clone_from(&a.spec_json);
    rec.spec_version = a.spec_version;
    // R9: the runtime bundle moves only when what the sandbox runs changed.
    let moved = rec.hashes.static_hash != a.hashes.static_hash
        || rec.hashes.network_hash != a.hashes.network_hash;
    if moved {
        rec.hashes = a.hashes;
        rec.bundle_hash = src.bundle;
    }
    // Row 26 (SPA-331), as the SQLite store: a changed crashed or failed agent starts again.
    let restarts = matches!(rec.status, AgentStatus::Crashed | AgentStatus::Failed);
    if moved && restarts && a.change != Some(AgentChange::Removed) {
        rec.status = AgentStatus::Pending;
        rec.status_reason.clear();
        rec.failure_count = 0;
        rec.failure_window_start = None;
        rec.next_attempt_at = None;
    }
    match a.change {
        // R73: any change, rules-only included, names this apply.
        Some(AgentChange::Added | AgentChange::Changed) => {
            rec.policy_apply_id = src.policy_apply;
            // APR-003 rule a': only a widening apply names the last widening.
            rec.widening_apply_id = src.widening_apply.or(rec.widening_apply_id);
        }
        Some(AgentChange::Removed) => rec.desired = Desired::Absent,
        None => {}
    }
    rec.updated_at = src.now;
}
