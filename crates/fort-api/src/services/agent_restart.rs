//! `RestartAgent` (design/06 §3.14, API-007): stores `{mode, request_id}` on the agent with its
//! request record in one transaction (`AgentRepo::request_restart`, owner decision D), then
//! triggers the reconciler, whose planner consumes the request once.

use std::sync::Arc;

use fort_core::AgentId;
use fort_core::runtime::OpId;
use fort_proto::v1::{RestartAgentRequest, RestartAgentResponse, RestartMode as PbMode};
use fort_store::StoreError;
use fort_store::types::{RestartMode, RestartRequest, RestartWrite};
use serde_json::json;
use tonic::Request;

use super::agent_control::agent_view;
use super::agent_keyed::{self as keyed, Keyed, RESTART_AGENT, STORE_DEADLINE};
use super::apply::parse_request_id;
use super::request_backlog::RequestBacklog;
use super::state::Services;
use crate::convert::common::parse_id;
use crate::error::ApiError;

/// The store's mode for the proto's; unspecified is a recreate (the proto's default).
fn mode(m: i32) -> Result<RestartMode, ApiError> {
    match PbMode::try_from(m) {
        Ok(PbMode::Unspecified | PbMode::Recreate) => Ok(RestartMode::Recreate),
        Ok(PbMode::InPlace) => Ok(RestartMode::InPlace),
        Err(_) => Err(ApiError::invalid("mode", "unknown restart mode")),
    }
}

/// A fresh id for a restart sent without one; the planner still consumes it once.
fn fresh_id() -> Result<OpId, ApiError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ApiError::Internal)?;
    Ok(OpId::from_random(bytes))
}

/// `RestartAgent`: a stopped agent is `AGENT_STOPPED`; nothing is written while the store
/// cannot record the request.
pub(super) async fn restart_agent(
    s: &Arc<Services>,
    r: Request<RestartAgentRequest>,
) -> Result<RestartAgentResponse, ApiError> {
    let req = r.into_inner();
    let id: AgentId = parse_id("agent_id", &req.agent_id)?;
    let how = mode(req.mode)?;
    let now = s.clock.now();
    let rid = parse_request_id(&req.request_id)?;
    let key = rid.map(|rid| keyed::key(rid, RESTART_AGENT, &req, |m| m.request_id.clear()));
    if let Some(key) = &key {
        match keyed::lookup(&s.deps.api_requests, key, now, STORE_DEADLINE).await {
            Ok(Some(_)) => return answer(s, id).await,
            Ok(None) => {}
            Err(Keyed::Down) => return Err(ApiError::StoreBusy),
            Err(Keyed::Api(e)) => return Err(e),
        }
    }
    if s.deps.stops.is_stopped(id).is_some() {
        return Err(ApiError::AgentStopped);
    }
    let request_id = match rid {
        Some(rid) => rid,
        None => fresh_id()?,
    };
    let write = RestartWrite {
        agent: id,
        request: RestartRequest {
            mode: how,
            request_id,
        },
        key: key.clone(),
        result_json: json!({ "agent_id": id.to_string() }).to_string(),
        at: now,
        since: RequestBacklog::since(now),
    };
    match tokio::time::timeout(STORE_DEADLINE, s.deps.agents.request_restart(write)).await {
        Ok(Ok(())) => {}
        // Another call recorded this id meanwhile: answer as its retry would.
        Ok(Err(StoreError::Constraint(_))) => {
            let Some(key) = &key else {
                return Err(ApiError::Internal);
            };
            return match keyed::lookup(&s.deps.api_requests, key, now, STORE_DEADLINE).await {
                Ok(_) => answer(s, id).await,
                Err(Keyed::Down) => Err(ApiError::StoreBusy),
                Err(Keyed::Api(e)) => Err(e),
            };
        }
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => return Err(ApiError::StoreBusy),
    }
    s.deps.reconcile.enqueue_all();
    answer(s, id).await
}

/// The agent as it is now.
async fn answer(s: &Services, id: AgentId) -> Result<RestartAgentResponse, ApiError> {
    Ok(RestartAgentResponse {
        agent: Some(agent_view(s, id, STORE_DEADLINE).await?),
    })
}
