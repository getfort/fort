//! Target routing (design/02 §4.3): the target must be the relay, and its path names a tool
//! server bound to the agent. Agent-to-agent paths are denied in v0 (design/13 §1.3, R61).

use fort_core::AgentId;
use fort_core::gate::{Scheme, Target};
use fort_core::reason::{ReasonCode, codes};

use crate::state::{GateConfig, LoadedBundle, ServerBinding};

/// Where a target path leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// `^/tools/[a-z0-9][a-z0-9-]{0,62}/mcp$`: a tool server of the agent's project.
    Tool,
    /// `^/agents/[0-7][0-9A-HJKMNP-TV-Z]{25}/mcp$`: another agent (design/13, not in v0).
    Agent,
    /// Anything else.
    Unknown,
}

/// The target must be the relay: its host (ASCII case-insensitive), its port and plain `http`
/// (else `arc_deny_target_unknown`); an MCP endpoint takes no query (`arc_deny_mcp_query`).
pub(crate) fn check_target(cfg: &GateConfig, t: &Target) -> Result<(), ReasonCode> {
    let relay = t.scheme == Scheme::Http
        && t.port == cfg.relay_port
        && t.host.eq_ignore_ascii_case(&cfg.relay_host);
    if !relay {
        return Err(codes::DENY_TARGET_UNKNOWN);
    }
    if !t.query.is_empty() {
        return Err(codes::DENY_MCP_QUERY);
    }
    Ok(())
}

/// Classifies a path by exact ASCII match.
pub(crate) fn route(path: &str) -> Route {
    let inner = |prefix: &str| {
        path.strip_prefix(prefix)
            .and_then(|p| p.strip_suffix("/mcp"))
    };
    if inner("/tools/").is_some_and(is_server_name) {
        Route::Tool
    } else if inner("/agents/").is_some_and(is_upper_ulid) {
        Route::Agent
    } else {
        Route::Unknown
    }
}

/// The server `path` names, if it is bound to `agent` in `bundle`.
pub(crate) fn server<'b>(
    bundle: &'b LoadedBundle,
    agent: AgentId,
    path: &str,
) -> Result<&'b ServerBinding, ReasonCode> {
    match route(path) {
        Route::Tool => bundle
            .servers
            .get(&(agent, path.to_owned()))
            .ok_or(codes::DENY_SERVER_UNKNOWN),
        Route::Agent => Err(codes::DENY_A2A_NOT_ENABLED),
        Route::Unknown => Err(codes::DENY_SERVER_UNKNOWN),
    }
}

/// `[a-z0-9][a-z0-9-]{0,62}` (design/01's name type).
fn is_server_name(s: &str) -> bool {
    let b = s.as_bytes();
    let lower_alnum = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=63).contains(&b.len())
        && b.first().is_some_and(lower_alnum)
        && b.iter().all(|c| lower_alnum(c) || *c == b'-')
}

/// An uppercase Crockford ULID: `[0-7][0-9A-HJKMNP-TV-Z]{25}` (R61).
fn is_upper_ulid(s: &str) -> bool {
    let b = s.as_bytes();
    let crockford = |c: &u8| {
        c.is_ascii_digit() || (c.is_ascii_uppercase() && !matches!(c, b'I' | b'L' | b'O' | b'U'))
    };
    b.len() == 26 && b.first().is_some_and(|c| (b'0'..=b'7').contains(c)) && b.iter().all(crockford)
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod tests;
