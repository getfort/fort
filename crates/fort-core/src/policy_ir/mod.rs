//! Policy IR and runtime intent: plain serde data compiled by `fort-warden-policy` and
//! re-exported there (design/01 §2.7–§2.8, R69), plus the §2.7 lookup helpers the gate uses.
//!
//! Core declares these types because core signatures name them (`GateRegistry::load_bundle`,
//! `AgentDeployment.intent`) and core depends on no workspace crate. Building, hashing, checking
//! and evaluating them stays in `fort-warden-policy`.

pub mod env;
pub mod ir;
pub mod names;
pub mod runtime;

pub use env::reserved_env;
pub use ir::*;
pub use names::*;
pub use runtime::*;

/// The MCP method governed by rules rather than by the method allowlist.
pub const TOOLS_CALL: &str = "tools/call";

/// Whether a tool is reachable for an agent (design/01 §2.7, POL-023).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ToolReach {
    /// The server is in the agent's `tool_access` and declares the tool.
    Ok,
    /// The agent may not call this server (`arc_deny_tool_server_not_allowed`).
    ServerNotAllowed,
    /// The server does not declare the tool (`arc_deny_unknown_tool`).
    UnknownTool,
}

impl PolicyIr {
    /// The agent with key `k`.
    pub fn agent(&self, k: &AgentKey) -> Option<&AgentIr> {
        self.projects.get(&k.project)?.agents.get(&k.agent)
    }

    /// ENF-006: is the non-`tools/call` MCP method `method` allowed for this agent and server?
    /// `tools/call` is governed by rules, so it is never "allowed" here; an unknown agent or
    /// server allows nothing.
    pub fn method_allowed(&self, k: &AgentKey, server: &ServerName, method: &str) -> bool {
        method != TOOLS_CALL
            && self
                .agent(k)
                .and_then(|a| a.tool_access.get(server))
                .is_some_and(|access| access.methods.contains(method))
    }

    /// Is `tool` declared by `server` in the agent's project, and is the server in the agent's
    /// `tool_access`? An unknown agent reaches nothing.
    pub fn tool_reachable(&self, k: &AgentKey, server: &ServerName, tool: &str) -> ToolReach {
        let Some(project) = self.projects.get(&k.project) else {
            return ToolReach::ServerNotAllowed;
        };
        let granted = project
            .agents
            .get(&k.agent)
            .is_some_and(|a| a.tool_access.contains_key(server));
        if !granted {
            return ToolReach::ServerNotAllowed;
        }
        match project.tool_servers.get(server) {
            Some(s) if s.tools.contains_key(tool) => ToolReach::Ok,
            Some(_) => ToolReach::UnknownTool,
            None => ToolReach::ServerNotAllowed,
        }
    }
}

/// Serde for `Duration` as whole seconds: IR durations are written in s/m/h, so seconds are
/// lossless, and an integer keeps the IR's JCS form (and so `ir_hash`) simple. A sub-second
/// part is an error rather than a silent truncation, and so is more than 2^53 − 1 seconds,
/// which JCS (numbers as doubles) could not write exactly.
pub(crate) mod duration_secs {
    use std::time::Duration;

    use serde::{Deserialize, Deserializer, Serializer};

    /// The largest integer a double holds exactly.
    const MAX_SECS: u64 = (1 << 53) - 1;

    pub(crate) fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        if d.subsec_nanos() != 0 {
            return Err(serde::ser::Error::custom("IR durations are whole seconds"));
        }
        if d.as_secs() > MAX_SECS {
            return Err(serde::ser::Error::custom(
                "IR durations are at most 2^53-1 s",
            ));
        }
        s.serialize_u64(d.as_secs())
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        let secs = u64::deserialize(d)?;
        if secs > MAX_SECS {
            return Err(serde::de::Error::custom(
                "IR durations are at most 2^53-1 s",
            ));
        }
        Ok(Duration::from_secs(secs))
    }
}

/// Serde for an IR `i64` as canonical decimal text (no sign on zero, no leading zeros), so the
/// value survives JCS exactly.
pub(crate) mod i64_text {
    use std::borrow::Cow;

    use serde::de::Error;
    use serde::{Deserialize, Deserializer, Serializer};

    #[allow(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde `with` passes a reference"
    )]
    pub(crate) fn serialize<S: Serializer>(v: &i64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
        let text = <Cow<'de, str>>::deserialize(d)?;
        let v: i64 = text.parse().map_err(D::Error::custom)?;
        if v.to_string() == text {
            Ok(v)
        } else {
            Err(D::Error::custom("integer text is not canonical"))
        }
    }
}

#[cfg(test)]
#[path = "names_tests.rs"]
mod names_tests;

#[cfg(test)]
#[path = "ir_fixture.rs"]
pub(crate) mod ir_fixture;

#[cfg(test)]
#[path = "ir_tests.rs"]
mod ir_tests;
