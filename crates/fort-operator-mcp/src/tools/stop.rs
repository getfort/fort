//! `stop_agent` (no confirmation: stopping is the fail-safe direction, [decision]) and
//! `stop_all`, which runs only after a form-elicitation confirmation or a single-use,
//! caller-bound token (design/09 §3.4, OPM-007). The daemon checks `agents:stop` (at global
//! scope for `stop_all`, STP-004). No tool releases a stop (OPM-003). `stop_agent`'s
//! `runtime_stop_pending` is the daemon's answer (`!already`), never a confirmation that the
//! sandbox stopped.

use fort_core::ids::AgentId;
use fort_proto::v1::{Agent, GetAgentRequest, StopAgentRequest, StopAllRequest};
use rmcp::handler::server::router::tool::ToolRoute;
use serde::Deserialize;
use serde_json::json;
use tonic::Code;

use super::agents::resolve_agent;
use super::{Cx, Reply, malformed, schema, set, views};
use crate::client::ClientError;
use crate::confirm;
use crate::elicit::{self, Confirm};
use crate::errors::ToolError;
use crate::server::OperatorMcp;

pub(super) fn routes() -> Vec<ToolRoute<OperatorMcp>> {
    vec![
        route!(schema::stop_agent(), stop_agent),
        route!(schema::stop_all(), stop_all),
    ]
}

/// The characters of a reason Fort keeps (design/03 `StopReason`).
const REASON_MAX: usize = 256;

/// A global stop held only in memory while fortd retries saving it (STP-007).
const NOT_PERSISTED: &str = "The stop is in effect but not yet saved; Fort keeps retrying. If fortd restarts before it is saved, the stop is lost: check `fort status` and stop again if needed.";

/// `stop_all`'s `next` on the token path.
const CONFIRM_NEXT: &str =
    "Ask the user to confirm, then call stop_all again with this confirmation value.";

fn reason(r: Option<String>) -> String {
    r.unwrap_or_default().chars().take(REASON_MAX).collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopIn {
    agent: String,
    reason: Option<String>,
}

/// The agent `r` names and, when the caller may read it, the agent before the stop. An id
/// needs only `agents:stop` (design/09 §2.4); a name is looked up, which needs `agents:read`.
async fn target(cx: &Cx<'_>, r: &str) -> Result<(String, Option<Agent>), ToolError> {
    if AgentId::parse_upper(r).is_err() {
        let a = resolve_agent(cx, r).await?;
        return Ok((a.id.clone(), Some(a)));
    }
    let req = GetAgentRequest {
        agent_id: r.to_owned(),
    };
    match cx.mcp.daemon.get_agent(req).await {
        Ok(a) => Ok((r.to_owned(), Some(a))),
        Err(ClientError::Rpc(f)) if f.code == Code::PermissionDenied => Ok((r.to_owned(), None)),
        Err(e) => Err(e.into()),
    }
}

async fn stop_agent(cx: Cx<'_>, p: StopIn) -> Reply {
    let (agent_id, before) = target(&cx, &p.agent).await?;
    let req = StopAgentRequest {
        agent_id,
        reason: reason(p.reason),
        request_id: String::new(),
    };
    let r = cx.mcp.daemon.stop_agent(req).await?;
    let agent = r.agent.ok_or_else(malformed)?;
    let mut out = json!({
        "stopped": true,
        "agent": views::agent_summary(&agent)?,
        "runtime_stop_pending": r.runtime_stop_pending,
        "release": schema::RELEASE,
    });
    if let Some(b) = before {
        let already = views::stop_scope(b.stop_scope)? == Some("agent");
        set(&mut out, "already_stopped", already.into());
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StopAllIn {
    reason: Option<String>,
    confirmation: Option<String>,
}

/// `^[A-Z2-7]{26}$`.
fn token_shape(t: &str) -> bool {
    t.len() == 26
        && t.bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
}

async fn stop_all(cx: Cx<'_>, p: StopAllIn) -> Reply {
    if p.confirmation.as_deref().is_some_and(|t| !token_shape(t)) {
        return Err(ToolError::invalid_argument());
    }
    match elicit::confirm_stop_all(&cx.peer).await {
        Confirm::Confirmed => return run(&cx, p.reason).await,
        Confirm::Cancelled => return Ok(json!({ "status": "cancelled" })),
        Confirm::NoForm => {}
    }
    let settings = &cx.mcp.settings;
    let daemon = &cx.mcp.daemon;
    // Read fresh on each call: the credential, and so the caller, can change in between.
    let who = daemon.who_am_i().await?;
    let principal = who.principal.map(|p| p.id).unwrap_or_default();
    let now = settings.clock.now();
    let Some(t) = p.confirmation else {
        // The count is informational: `stats` needs system:read, which StopAll does not.
        let running = match daemon.stats().await {
            Ok(s) => Some(
                s.agents_by_state
                    .iter()
                    .filter(|c| c.state == "running")
                    .map(|c| c.count)
                    .sum::<u32>(),
            ),
            Err(ClientError::Rpc(f)) if f.code == Code::PermissionDenied => None,
            Err(e) => return Err(e.into()),
        };
        let (token, expires) = confirm::issue(&principal, now, settings.confirm_ttl)?;
        let mut out = json!({
            "status": "confirmation_required",
            "confirmation": token,
            "confirmation_expires_at": views::time_ms(expires)?,
            "next": CONFIRM_NEXT,
        });
        if let Some(n) = running {
            set(&mut out, "agents_affected", n.into());
        }
        return Ok(out);
    };
    if !confirm::consume(&principal, &t, now) {
        return Err(ToolError::confirmation_required());
    }
    run(&cx, p.reason).await
}

async fn run(cx: &Cx<'_>, r: Option<String>) -> Reply {
    let req = StopAllRequest {
        reason: reason(r),
        request_id: String::new(),
    };
    let s = cx.mcp.daemon.stop_all(req).await?;
    if s.stop_id.is_empty() {
        return Err(malformed());
    }
    let mut out = json!({
        "status": "stopped",
        "stop_id": s.stop_id,
        "agents_affected": s.affected_agents,
        "refused_approvals": s.approvals_refused,
        "persisted": s.persisted,
    });
    if !s.persisted {
        set(&mut out, "warning", NOT_PERSISTED.into());
    }
    Ok(out)
}
