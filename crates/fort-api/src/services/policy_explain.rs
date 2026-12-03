//! `PolicyService.ExplainAgent`: the agent card (design/16 §2.2, §3.1; TRU-001, ENF-023).
//!
//! The card comes from the IR the gate enforces (`GateRegistry::active()`), never from the
//! store or a separate compile. No active bundle, or an agent missing from it, is an error,
//! never an empty card.

use fort_core::AgentId;
use fort_core::identity::AuthzTarget;
use fort_proto::v1::{ExplainAgentRequest, ExplainAgentResponse};
use fort_warden_policy::card::{agent_card, render_text};
use tonic::{Request, Response, Status};

use super::state::Services;
use crate::authz::{ResolvedScope, call_context};
use crate::convert::card::card_to_proto;
use crate::convert::common::{parse_id, ts};
use crate::error::ApiError;

/// The text width the API renders at (design/16 §2.1's default).
const TEXT_WIDTH: u16 = 100;

/// `PolicyService.ExplainAgent`.
pub(crate) async fn explain_agent(
    s: &Services,
    r: Request<ExplainAgentRequest>,
) -> Result<Response<ExplainAgentResponse>, Status> {
    Ok(Response::new(explain(s, &r).await?))
}

async fn explain(
    s: &Services,
    r: &Request<ExplainAgentRequest>,
) -> Result<ExplainAgentResponse, ApiError> {
    // AGENT-scoped: the layer checked `agents:read` on the agent's project.
    let ResolvedScope::Target(AuthzTarget::Project(p)) = call_context(r)?.scope else {
        return Err(ApiError::Internal);
    };
    let id: AgentId = parse_id("agent_id", &r.get_ref().agent_id)?;
    let rec = s.deps.agents.get(id).await?.ok_or(ApiError::NotFound)?;
    if rec.agent.project_id != p || rec.deleted_at.is_some() {
        return Err(ApiError::NotFound);
    }
    let Some((_, ir)) = s.deps.gate.active() else {
        return Err(ApiError::Precondition {
            reason: "no_active_bundle",
            message: "no policy has been applied yet",
        });
    };
    let mut card = agent_card(&ir, &rec.agent.key()).ok_or(ApiError::Precondition {
        reason: "agent_not_in_active_bundle",
        message: "the agent is not in the applied policy",
    })?;
    // Every ask needs at least the install's minimum (design/16 §3.1 step 4); both forms show it.
    card.raise_quorum(s.config.approvals.required_approvals);
    Ok(ExplainAgentResponse {
        card: Some(card_to_proto(&card)),
        text: render_text(&card, TEXT_WIDTH),
        generated_time: Some(ts(s.clock.now())),
    })
}

#[cfg(test)]
#[path = "policy_explain_tests.rs"]
mod tests;
