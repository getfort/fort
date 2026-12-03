//! A retried `StopAgent` or `StopAll` whose record says the stop was not yet persisted (STP-007,
//! API-007; gate 3 rounds 3–5, COORDINATOR DECISION on #166).
//!
//! The recovery runs under the apply mutex on a task of its own, so a cancelled request still
//! records what it engaged, and it re-reads the request record under the lock, so a retry queued
//! behind another never acts on a stale one. Then:
//! - the stop's row exists (active or released): it was written, so the recorded answer;
//! - no row, or the store cannot say (fail closed, ENF-011): the stop is still held unwritten or
//!   was lost to a restart. Re-issuing it changes nothing on a stop already set, or completes the
//!   lost one, and its id and persistence are recorded under the original request id;
//! - for `StopAgent` under a global stop alone, nothing is re-issued (a new per-agent stop would
//!   outlive `ReleaseAll`, gate 2 round 1), and the warning stands.

use std::sync::Arc;

use fort_core::approval::{StopReason, StopScope, StopTarget, StopVia};
use fort_core::{ActorRef, AgentId, StopId};
use fort_proto::v1::{StopAgentResponse, StopAllResponse};
use fort_store::types::RequestKey;
use serde_json::Value;

use super::agent_control::{agent_view, engaged, stop_all_response};
use super::agent_keyed::{self as keyed, Keyed, STOP_DEADLINE, STORE_DEADLINE};
use super::apply::{lock, spawned};
use super::state::Services;
use crate::error::ApiError;

/// Whether the recorded stop was ever written, read under [`STORE_DEADLINE`]; `None` when the
/// store cannot say, which a retry treats as not written (fail closed).
async fn written(s: &Services, answer: &Value) -> Result<Option<bool>, ApiError> {
    let id: StopId = keyed::text(answer, "stop_id")?
        .parse()
        .map_err(|_| ApiError::Internal)?;
    match tokio::time::timeout(STORE_DEADLINE, s.deps.stop_records.exists(id)).await {
        Ok(Ok(w)) => Ok(Some(w)),
        _ => Ok(None),
    }
}

/// The request record as it is now, read under the lock (gate 3 round 5); the answer the caller
/// read stands in when the store cannot say.
async fn fresh(s: &Services, key: &RequestKey, read: Value) -> Result<Value, ApiError> {
    match keyed::lookup(&s.deps.api_requests, key, s.clock.now(), STORE_DEADLINE).await {
        Ok(Some(now)) => Ok(now),
        Ok(None) | Err(Keyed::Down) => Ok(read),
        Err(Keyed::Api(e)) => Err(e),
    }
}

/// Records what a retry engaged under the original request id, so later retries check the
/// replacement stop's own row (gate 3 round 4).
async fn rerecord(s: &Services, key: &RequestKey, was: &Value, now: &Value) {
    if was != now {
        keyed::finish(&s.deps.api_requests, key, now, s.clock.now()).await;
    }
}

/// Re-issues `target`'s stop and records the result; the answer and whether it is persisted.
async fn reissue(
    s: &Services,
    target: StopTarget,
    by: &ActorRef,
    reason: Option<&StopReason>,
    key: &RequestKey,
    answer: &Value,
) -> Result<(Value, bool), ApiError> {
    // The request's own reason: a replacement for a stop lost to a restart keeps it (STP-009).
    let again = s.deps.stops.stop(target, by, StopVia::Api, reason).await;
    let (stop_id, persisted, _) = engaged(again)?;
    let now = match target {
        StopTarget::Agent(_) => {
            keyed::stop_answer(&stop_id, keyed::flag(answer, "pending")?, persisted)
        }
        StopTarget::All => keyed::stop_all_answer(
            &stop_id,
            keyed::count(answer, "affected")?,
            keyed::count(answer, "refused")?,
            persisted,
        ),
    };
    rerecord(s, key, answer, &now).await;
    Ok((now, persisted))
}

/// Steps under the lock, on their own task: the current record and whether its stop is durable.
async fn recover(
    s: &Arc<Services>,
    target: StopTarget,
    by: ActorRef,
    reason: Option<StopReason>,
    key: RequestKey,
    read: Value,
) -> Result<(Value, bool), ApiError> {
    let guard = lock(s).await?;
    let s = Arc::clone(s);
    let drain = s.drain.clone();
    spawned(&drain, async move {
        let _guard = guard;
        let answer = fresh(&s, &key, read).await?;
        if keyed::flag(&answer, "persisted")? || written(&s, &answer).await? == Some(true) {
            return Ok((answer, true));
        }
        if let StopTarget::Agent(id) = target
            && s.deps.stops.is_stopped(id) == Some(StopScope::All)
        {
            return Ok((answer, false));
        }
        reissue(&s, target, &by, reason.as_ref(), &key, &answer).await
    })
    .await
}

/// A retried `StopAgent`.
pub(super) async fn stop_agent(
    s: &Arc<Services>,
    id: AgentId,
    by: ActorRef,
    reason: Option<StopReason>,
    key: RequestKey,
    answer: Value,
) -> Result<StopAgentResponse, ApiError> {
    let (answer, persisted) = if keyed::flag(&answer, "persisted")? {
        (answer, true)
    } else {
        recover(s, StopTarget::Agent(id), by, reason, key, answer).await?
    };
    if !persisted {
        return Err(ApiError::StopNotPersisted);
    }
    Ok(StopAgentResponse {
        agent: Some(agent_view(s, id, STOP_DEADLINE).await?),
        runtime_stop_pending: keyed::flag(&answer, "pending")?,
    })
}

/// A retried `StopAll`: the recorded counts, with the persistence of the stop in effect.
pub(super) async fn stop_all(
    s: &Arc<Services>,
    by: ActorRef,
    reason: Option<StopReason>,
    key: RequestKey,
    answer: Value,
) -> Result<StopAllResponse, ApiError> {
    if keyed::flag(&answer, "persisted")? {
        return stop_all_response(&answer, true);
    }
    let (answer, persisted) = recover(s, StopTarget::All, by, reason, key, answer).await?;
    stop_all_response(&answer, persisted)
}
