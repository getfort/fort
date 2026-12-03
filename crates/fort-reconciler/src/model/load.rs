//! Read-only loaders (design/06 §3.4). Two tiers, so a failed optional read never holds back a
//! stop (STP-006): a failed *restrictive* read (agent row, stop scope, sandbox mapping) is an
//! error and nothing is planned; a failed *readiness* read only marks the observation
//! `Readiness::Unknown` (or `Governance::Unknown` for `Runtime::info`), which allows restrictive
//! rows and blocks every permissive one. "Absent" answers (`NotFound`, `None`) are observations,
//! never errors. Loaders never write.

use std::collections::HashMap;
use std::time::Duration;

use fort_core::approval::StopScope;
use fort_core::policy_ir::ProviderName;
use fort_core::runtime::{RuntimeError, SandboxObservation, SandboxRef, WorkspaceRef};
use fort_core::toolhost::{ToolServerState, ToolServerStatus};
use fort_core::{AgentId, OrgId, ProjectId, runtime::ProjectState};
use fort_store::types::{AgentStatus, Desired, ProviderQuery, SandboxRecord, ToolServerRecord};
use tokio::sync::Mutex;
use tokio::time::Instant;

use super::{
    DesiredAgent, DesiredProject, DesiredToolServer, Governance, ObservedAgent, ObservedProject,
    ObservedToolServer, PROBE_PROJECT, Readiness,
};
use crate::{ReconcileError, ReconcilerDeps};

/// How long the runtime and readiness reads may take while a stop is set, well inside
/// STP-006's 5 s from stop to `Runtime.stop`.
pub const STOP_READ_BUDGET: Duration = Duration::from_secs(2);

/// How often a load with no stop checks whether one was engaged since it began.
pub const STOP_POLL: Duration = Duration::from_millis(100);

/// `provider_status` answers per `(workspace, provider)`, kept for `provider_cache_ttl`
/// (design/06 §3.8 item 3).
#[derive(Debug)]
pub struct ProviderCache {
    ttl: Duration,
    seen: Mutex<HashMap<(WorkspaceRef, ProviderName), (Instant, bool)>>,
}

impl ProviderCache {
    /// An empty cache.
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Whether the provider exists; `NotFound` is "absent", other errors are errors.
    async fn present(
        &self,
        deps: &ReconcilerDeps,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<bool, RuntimeError> {
        let key = (w.clone(), name.clone());
        if let Some((at, present)) = self.seen.lock().await.get(&key)
            && at.elapsed() < self.ttl
        {
            return Ok(*present);
        }
        let present = match crate::beat::within(deps.runtime.provider_status(w, name)).await {
            Ok(_) => true,
            Err(RuntimeError::NotFound) => false,
            Err(e) => return Err(e),
        };
        self.seen
            .lock()
            .await
            .insert(key, (Instant::now(), present));
        Ok(present)
    }
}

/// A removed tool server leaves `Stopped` with no container; an unknown one counts as removed
/// only after the tool host's adoption pass (`adopted`).
fn removed(status: Option<&ToolServerStatus>, adopted: bool) -> bool {
    match status {
        Some(s) => s.state == ToolServerState::Stopped && s.container_id.is_none(),
        None => adopted,
    }
}

/// Fills desired and observed state from the deps.
pub struct Loader<'a> {
    /// What to read.
    pub deps: &'a ReconcilerDeps,
    /// Provider answers.
    pub providers: &'a ProviderCache,
    /// `ToolHost::adopt` has run since start-up (set by M08e; `false` until then).
    pub toolhost_adopted: bool,
}

impl Loader<'_> {
    /// One agent; `None` when its row is gone.
    pub async fn agent(
        &self,
        id: AgentId,
    ) -> Result<Option<(DesiredAgent, ObservedAgent)>, ReconcileError> {
        let deps = self.deps;
        let Some(record) = deps.agents.get(id).await? else {
            return Ok(None);
        };
        let stop = deps.stops.is_stopped(id);
        let sandbox = deps.sandboxes.live_for_agent(id).await?;
        // Tool-server ids are resolved with the other readiness reads, inside the stop budget.
        let mut d = DesiredAgent::new(record, stop, |_| None);
        let mut known = d.intent.is_some();
        let mut o = ObservedAgent {
            sandbox,
            ..ObservedAgent::default()
        };
        known &= self.read_runtime(&mut d, &mut o, id).await;
        o.readiness = if known {
            Readiness::Known
        } else {
            Readiness::Unknown
        };
        Ok(Some((d, o)))
    }

    /// The readiness reads, never holding back a stop (STP-006: within 5 s). With a stop set they
    /// get `STOP_READ_BUDGET`; a stop engaged while they run ends them at once and is put in
    /// `d`. What is unread stays unknown, which plans only restrictive rows; an unobserved live
    /// sandbox counts as up, so it is stopped. `false` when a read failed or was cut short.
    async fn read_runtime(&self, d: &mut DesiredAgent, o: &mut ObservedAgent, id: AgentId) -> bool {
        if d.stop.is_some() {
            let reads = self.observe_all(d, o, id);
            return tokio::time::timeout(STOP_READ_BUDGET, reads)
                .await
                .unwrap_or(false);
        }
        let outcome = tokio::select! {
            known = self.observe_all(d, o, id) => Ok(known),
            scope = self.stop_engaged(id) => Err(scope),
        };
        match outcome {
            Ok(known) => known,
            Err(scope) => {
                d.stop = Some(scope);
                false
            }
        }
    }

    /// Resolves once a stop covers `id`, checked every `STOP_POLL`.
    async fn stop_engaged(&self, id: AgentId) -> StopScope {
        loop {
            tokio::time::sleep(STOP_POLL).await;
            if let Some(scope) = self.deps.stops.is_stopped(id) {
                return scope;
            }
        }
    }

    /// The tool servers `d` calls, then the runtime reads. `false` when a read failed.
    async fn observe_all(&self, d: &mut DesiredAgent, o: &mut ObservedAgent, id: AgentId) -> bool {
        let servers = self.deps.tool_servers.desired_all().await;
        if let Ok(servers) = &servers {
            let project_id = d.record.agent.project_id;
            d.resolve_tools(|name| {
                let found = servers
                    .iter()
                    .find(|s| s.project_id == project_id && s.name.as_str() == name);
                found.map(|s| s.id)
            });
        }
        let runtime = self.observe_runtime(d, o, id).await;
        servers.is_ok() && runtime
    }

    /// Governance, the sandbox and every readiness input. `false` when a read failed.
    async fn observe_runtime(&self, d: &DesiredAgent, o: &mut ObservedAgent, id: AgentId) -> bool {
        o.governance = match crate::beat::within(self.deps.runtime.info()).await {
            Ok(i) if i.governed => Governance::Governed,
            Ok(_) => Governance::Ungoverned,
            Err(_) => Governance::Unknown,
        };
        let sandbox = self.observe_sandbox(o, id).await;
        let deps = self.observe_deps(d, o).await;
        sandbox && deps
    }

    /// The runtime's view of the live sandbox, its policy and an open op. `false` when a read
    /// failed.
    async fn observe_sandbox(&self, o: &mut ObservedAgent, agent: AgentId) -> bool {
        let deps = self.deps;
        let mut known = true;
        if let Some(sbx) = o.sandbox.clone() {
            known &= self.observe_mapped(o, &sbx).await;
        }
        // By the agent, not its sandbox row: a create op is open before any sandbox exists.
        match deps.ops.open_ops().await {
            Ok(ops) => {
                o.open_op = ops.into_iter().find(|op| op.agent_id == Some(agent));
                o.journal = Readiness::Known;
            }
            Err(_) => known = false,
        }
        known
    }
}

impl Loader<'_> {
    /// The mapped sandbox and its policy, read by its name; a different sandbox under that
    /// name sets `name_reused` and is not read further. `false` when a read failed.
    async fn observe_mapped(&self, o: &mut ObservedAgent, sbx: &SandboxRecord) -> bool {
        let deps = self.deps;
        let r = SandboxRef {
            workspace: sbx.workspace.clone(),
            name: sbx.name.clone(),
            id: Some(sbx.sandbox_id.clone()),
        };
        match crate::beat::within(deps.runtime.get_agent(&r)).await {
            Ok(Some(obs)) if !is_mapped(&obs, sbx) => {
                log_reused(sbx);
                o.name_reused = Some(obs.sandbox.id.unwrap_or_else(|| sbx.sandbox_id.clone()));
                return true;
            }
            Ok(obs) => {
                o.runtime_stale = obs
                    .as_ref()
                    .is_some_and(|s| !runtime_current(s, &deps.expected_runtime_version));
                o.runtime = obs;
            }
            Err(_) => return false,
        }
        match crate::beat::within(deps.runtime.policy_status(&r)).await {
            Ok(p) => {
                if p.source_global {
                    o.governance = Governance::Ungoverned;
                }
                o.policy = Some(p);
                true
            }
            Err(RuntimeError::NotFound) => true,
            Err(_) => false,
        }
    }
}

/// `obs` carries the version label of `expected`, the OpenShell this build pins (M26a).
pub(crate) fn runtime_current(obs: &SandboxObservation, expected: &str) -> bool {
    obs.labels
        .get(fort_core::runtime::OPENSHELL_VERSION_LABEL)
        .is_some_and(|v| v == expected)
}

fn log_reused(sbx: &SandboxRecord) {
    tracing::warn!(
        agent = %sbx.agent_id,
        sandbox = %sbx.sandbox_id,
        "the mapped sandbox's name holds another sandbox; it is left alone"
    );
}

/// Fort's label naming the agent a sandbox was created for (RTM-001).
const AGENT_LABEL: &str = "fort.io/agent";

/// The sandbox found under the mapped name is the mapped one: its id, and labelled for the
/// row's agent. Names are looked up, not ids, so a sandbox created out of band under a deleted
/// one's name would otherwise be read, and written, as Fort's (RTM-003).
fn is_mapped(obs: &SandboxObservation, sbx: &SandboxRecord) -> bool {
    let agent = sbx.agent_id.to_string();
    obs.sandbox.id.as_ref() == Some(&sbx.sandbox_id) && obs.labels.get(AGENT_LABEL) == Some(&agent)
}

impl Loader<'_> {
    /// Project, tool-server and provider readiness. `false` when a read failed.
    async fn observe_deps(&self, d: &DesiredAgent, o: &mut ObservedAgent) -> bool {
        let deps = self.deps;
        let mut known = true;
        let r = &d.record;
        let Ok(project) = deps
            .projects
            .resolve(&r.org_id, &r.agent.project_id.to_string())
            .await
        else {
            return false;
        };
        o.project_ready = project
            .as_ref()
            .is_some_and(|p| p.state == ProjectState::Ready);
        let mut tools_ready =
            d.tool_deps.len() == d.intent.as_ref().map_or(0, |i| i.tool_endpoints.len());
        for t in &d.tool_deps {
            let status = crate::beat::within(deps.toolhost.status(t)).await;
            tools_ready &= status.is_some_and(|s| s.state == ToolServerState::Healthy);
        }
        o.tools_ready = tools_ready;
        o.providers_present = true;
        if let Some(p) = &project {
            for name in &d.provider_deps {
                match self.providers.present(deps, &p.workspace, name).await {
                    Ok(present) => o.providers_present &= present,
                    Err(_) => known = false,
                }
            }
        }
        known
    }

    /// One project of `org`; `None` when its row is gone.
    pub async fn project(
        &self,
        org: &OrgId,
        id: ProjectId,
    ) -> Result<Option<(DesiredProject, ObservedProject)>, ReconcileError> {
        let deps = self.deps;
        let Some(project) = deps.projects.resolve(org, &id.to_string()).await? else {
            return Ok(None);
        };
        let q = ProviderQuery {
            org: org.clone(),
            project: Some(id),
            status: None,
        };
        let providers_left = deps
            .providers
            .list(q)
            .await?
            .into_iter()
            .map(|p| p.name)
            .collect();
        let live = deps.sandboxes.live_all().await?;
        let sandboxes_left = live
            .iter()
            .filter(|s| s.workspace == project.workspace)
            .count();
        let servers = deps.tool_servers.desired_all().await?;
        let mut tool_servers_left = 0_usize;
        for s in servers.iter().filter(|s| s.project_id == id) {
            if !removed(
                crate::beat::within(deps.toolhost.status(&s.id))
                    .await
                    .as_ref(),
                self.toolhost_adopted,
            ) {
                tool_servers_left = tool_servers_left.saturating_add(1);
            }
        }
        let o = ObservedProject {
            workspace_ready: project.state == ProjectState::Ready,
            sandboxes_left: u32::try_from(sandboxes_left).unwrap_or(u32::MAX),
            tool_servers_left: u32::try_from(tool_servers_left).unwrap_or(u32::MAX),
            providers_left,
            toolhost_adopted: self.toolhost_adopted,
        };
        let d = DesiredProject {
            present: project.desired == Desired::Present,
            project,
        };
        Ok(Some((d, o)))
    }

    /// One tool server, with the agents of its project that reference it: `(referenced by a
    /// present agent, absent agents not yet deleted)`.
    pub async fn tool_server(
        &self,
        record: ToolServerRecord,
        referencing: &[(AgentStatus, bool)],
    ) -> Result<(DesiredToolServer, ObservedToolServer, bool), ReconcileError> {
        let deps = self.deps;
        let project = deps
            .projects
            .resolve(&record.org_id, &record.project_id.to_string())
            .await?;
        let status = crate::beat::within(deps.toolhost.status(&record.id)).await;
        let o = ObservedToolServer {
            state: status.as_ref().map(|s| s.state),
            spec_hash: status.as_ref().map(|s| s.spec_hash),
            removed: removed(status.as_ref(), self.toolhost_adopted),
            project_ready: project
                .as_ref()
                .is_some_and(|p| p.state == ProjectState::Ready),
            agents_removing: u32::try_from(
                referencing
                    .iter()
                    .filter(|(st, present)| !present && *st != AgentStatus::Deleted)
                    .count(),
            )
            .unwrap_or(u32::MAX),
        };
        let referenced = referencing.iter().any(|(_, present)| *present);
        let d = DesiredToolServer {
            present: record.desired == Desired::Present,
            probe: project
                .as_ref()
                .is_some_and(|p| p.name.as_str() == PROBE_PROJECT),
            record,
        };
        Ok((d, o, referenced))
    }
}
