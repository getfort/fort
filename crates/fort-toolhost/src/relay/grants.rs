//! The grant source for step 10 and the body limit of decision 5 (plan decisions 3 and 5).
//!
//! An agent of the reserved probe project is checked only against the relay's probe slot, which
//! the probe runner (M16b) loads beside the gate's; every other agent only against the active
//! bundle. So a probe agent is never granted by an apply, and no apply agent by the probe bundle
//! (R60, R74).

use std::sync::{Arc, PoisonError, RwLock};

use fort_core::ProjectId;
use fort_core::gate::GateRegistry;
use fort_core::ids::AgentRef;
use fort_core::policy_ir::{PolicyIr, ServerName, ToolServerIr};

use super::RelayError;

/// The active bundle's IR; `None` before the first apply.
pub trait ActiveIr: Send + Sync {
    /// The IR decisions currently evaluate.
    fn active_ir(&self) -> Option<Arc<PolicyIr>>;
}

impl ActiveIr for Arc<dyn GateRegistry> {
    fn active_ir(&self) -> Option<Arc<PolicyIr>> {
        self.active().map(|(_, ir)| ir)
    }
}

/// The relay's probe slot.
#[derive(Default)]
pub struct ProbeGrants {
    slot: RwLock<Option<(ProjectId, Arc<PolicyIr>)>>,
}

impl ProbeGrants {
    /// Loads the probe bundle's IR for agents of `project` (next to
    /// `GateRegistry::load_probe_bundle`).
    pub fn load(&self, project: ProjectId, ir: Arc<PolicyIr>) {
        *self.slot.write().unwrap_or_else(PoisonError::into_inner) = Some((project, ir));
    }

    /// Empties the slot (next to `GateRegistry::unload_probe_bundle`).
    pub fn unload(&self) {
        *self.slot.write().unwrap_or_else(PoisonError::into_inner) = None;
    }

    fn get(&self, project: ProjectId) -> Option<Arc<PolicyIr>> {
        let slot = self.slot.read().unwrap_or_else(PoisonError::into_inner);
        slot.as_ref()
            .filter(|(p, _)| *p == project)
            .map(|(_, ir)| ir.clone())
    }
}

pub(crate) struct Grants {
    pub active: Arc<dyn ActiveIr>,
    pub probe: Arc<ProbeGrants>,
}

impl Grants {
    /// The one IR that decides for `agent`, if any.
    fn ir_for(&self, agent: &AgentRef) -> Option<Arc<PolicyIr>> {
        if agent.project_name.is_probe() {
            self.probe.get(agent.project_id)
        } else {
            self.active.active_ir()
        }
    }

    fn server<'a>(ir: &'a PolicyIr, agent: &AgentRef, s: &ServerName) -> Option<&'a ToolServerIr> {
        ir.projects.get(&agent.project_name)?.tool_servers.get(s)
    }

    /// The agent's `tool_access` contains `server` and `server` is in the agent's project, else
    /// `ToolNotGranted`.
    pub fn granted(&self, agent: &AgentRef, server: &ServerName) -> Result<(), RelayError> {
        let ir = self.ir_for(agent).ok_or(RelayError::ToolNotGranted)?;
        let project = ir.projects.get(&agent.project_name);
        let access = project
            .and_then(|p| p.agents.get(&agent.name))
            .is_some_and(|a| a.tool_access.contains_key(server));
        if access && Self::server(&ir, agent, server).is_some() {
            Ok(())
        } else {
            Err(RelayError::ToolNotGranted)
        }
    }

    /// The addressed server's `mcp.max_body_bytes` in the agent's project; `None` when the IR or
    /// the server is unknown.
    pub fn body_limit(&self, agent: &AgentRef, server: &ServerName) -> Option<u32> {
        let ir = self.ir_for(agent)?;
        Self::server(&ir, agent, server).map(|t| t.mcp.max_body_bytes)
    }
}
