//! `StopAgent`, `StopAll`, `ReleaseAgent`, `ReleaseAll` and `RestartAgent` (design/06 §3.14,
//! STP-001/004/007, API-007; owner decisions 1–9 on #166).
//!
//! A stop never waits on the store: its record steps get [`STOP_DEADLINE`], and when they fail
//! the stop still takes effect and its record waits in the outage backlog. Release and restart
//! refuse with no effect while the store cannot record them.

use std::sync::Arc;

use fort_core::approval::{StopError, StopOutcome, StopReason, StopTarget, StopVia};
use fort_core::{ActorRef, AgentId, TimestampMs};
use fort_proto::v1::{
    self as pb, ReleaseAgentRequest, ReleaseAgentResponse, ReleaseAllRequest, ReleaseAllResponse,
    StopAgentRequest, StopAgentResponse, StopAllRequest, StopAllResponse,
};
use fort_store::types::RequestKey;
use serde_json::Value;
use tonic::Request;

use super::agent_keyed::{
    self as keyed, Keyed, RELEASE_AGENT, RELEASE_ALL, STOP_AGENT, STOP_ALL, STOP_DEADLINE,
    STORE_DEADLINE,
};
use super::agent_replay;
use super::apply::{actor_of, lock, parse_request_id, spawned};
use super::state::Services;
use crate::authz::call_context;
use crate::convert::common::parse_id;
use crate::error::ApiError;

/// The caller as an actor; a request that bypassed the layer has none, which fails closed.
fn actor<T>(r: &Request<T>) -> Result<ActorRef, ApiError> {
    let caller = call_context(r)?.caller.clone().ok_or(ApiError::Internal)?;
    Ok(actor_of(&caller))
}

/// Where a stop's record goes once it took effect.
enum Record {
    /// No `request_id`: nothing to record.
    None,
    /// Reserved: fill the record in.
    Reserved(RequestKey),
    /// The store did not answer: hold it for the writer (decision 2).
    Outage(RequestKey),
}

/// Steps 1–3 of a keyed stop: the stored answer to replay, or where the record goes.
async fn begin_stop(
    s: &Services,
    key: Option<RequestKey>,
    now: TimestampMs,
) -> Result<Result<Record, (RequestKey, Value)>, ApiError> {
    let Some(key) = key else {
        return Ok(Ok(Record::None));
    };
    let repo = &s.deps.api_requests;
    match keyed::lookup(repo, &key, now, STOP_DEADLINE).await {
        Ok(Some(answer)) => return Ok(Err((key, answer))),
        Ok(None) => {}
        Err(Keyed::Down) => return Ok(Ok(Record::Outage(key))),
        Err(Keyed::Api(e)) => return Err(e),
    }
    match keyed::reserve(repo, &key, now, STOP_DEADLINE).await {
        Ok(Some(answer)) => Ok(Err((key, answer))),
        Ok(None) => Ok(Ok(Record::Reserved(key))),
        Err(Keyed::Down) => Ok(Ok(Record::Outage(key))),
        Err(Keyed::Api(e)) => Err(e),
    }
}

/// Step 5 of a keyed stop: records `answer` where `rec` says.
async fn record_stop(s: &Services, rec: &Record, answer: &Value, now: TimestampMs) {
    let repo = &s.deps.api_requests;
    match rec {
        Record::None => {}
        Record::Reserved(key) => {
            keyed::finish(repo, key, answer, now).await;
        }
        Record::Outage(key) => {
            keyed::hold(repo, key, answer.to_string(), now);
        }
    }
}

/// A stop that had no effect: its reservation is undone, so a retry is a fresh call.
async fn undo(s: &Services, rec: &Record) {
    if let Record::Reserved(key) = rec {
        keyed::abandon(&s.deps.api_requests, key).await;
    }
}

/// The engaged stop's id and whether it is persisted; `UnknownAgent` and `Internal` refuse.
pub(super) fn engaged(r: Result<StopOutcome, StopError>) -> Result<(String, bool, u32), ApiError> {
    match r {
        Ok(o) => Ok((o.stop_id.to_string(), true, o.approvals_refused)),
        Err(StopError::NotPersisted { stop_id }) => Ok((stop_id.to_string(), false, 0)),
        Err(StopError::UnknownAgent) => Err(ApiError::NotFound),
        Err(StopError::Internal) => Err(ApiError::Internal),
    }
}

/// The agent as `StopAgent` and `RestartAgent` answer it: read within `deadline`; if the store
/// cannot answer (a stop in an outage), only its id and stop scope.
pub(super) async fn agent_view(
    s: &Services,
    id: AgentId,
    deadline: std::time::Duration,
) -> Result<pb::Agent, ApiError> {
    let read = async {
        let rec = s.deps.agents.get(id).await?;
        let live = s.deps.sandboxes.live_for_agent(id).await?;
        Ok::<_, fort_store::StoreError>((rec, live))
    };
    match tokio::time::timeout(deadline, read).await {
        Ok(Ok((Some(rec), live))) => {
            crate::convert::agent::agent(&rec, live.as_ref(), s.deps.stops.is_stopped(id))
        }
        Ok(Ok((None, _))) => Err(ApiError::NotFound),
        _ => Ok(pb::Agent {
            id: id.to_string(),
            stop_scope: crate::convert::agent::stop_scope(s.deps.stops.is_stopped(id)).into(),
            ..pb::Agent::default()
        }),
    }
}

/// What a stop engages, and whether its target was already stopped.
struct Stop {
    target: StopTarget,
    by: ActorRef,
    reason: Option<StopReason>,
    already: bool,
}

/// What a keyed stop's task ended with: the stop's answer, or a stored answer to replay.
enum Begun {
    Done(Value),
    Replay(RequestKey, Value),
}

/// Steps 1–5 of a stop on one task the drain tracks (gate 3 rounds 1 and 9): admitted before
/// anything is reserved, so once the drain started nothing is; then the reservation, the stop
/// and its record all run on that task, so a cancelled request neither leaves the reservation
/// behind nor loses what took effect, in the store or the backlog.
async fn keyed_stop(
    s: &Arc<Services>,
    key: Option<RequestKey>,
    stop: Stop,
    now: TimestampMs,
) -> Result<Begun, ApiError> {
    let admitted = s.drain.admit()?;
    let s = Arc::clone(s);
    let Stop {
        target,
        by,
        reason,
        already,
    } = stop;
    admitted
        .run(async move {
            let rec = match begin_stop(&s, key, now).await? {
                Ok(rec) => rec,
                Err((key, answer)) => return Ok(Begun::Replay(key, answer)),
            };
            let done = s
                .deps
                .stops
                .stop(target, &by, StopVia::Api, reason.as_ref())
                .await;
            let (stop_id, persisted, refused) = match engaged(done) {
                Ok(v) => v,
                Err(e) => {
                    undo(&s, &rec).await;
                    return Err(e);
                }
            };
            let answer = match target {
                StopTarget::Agent(_) => keyed::stop_answer(&stop_id, !already, persisted),
                StopTarget::All => {
                    keyed::stop_all_answer(&stop_id, affected(&s).await, refused, persisted)
                }
            };
            record_stop(&s, &rec, &answer, now).await;
            Ok(Begun::Done(answer))
        })
        .await
}

/// `StopAgent`: the stop is in the gate before this returns (STP-001).
pub(super) async fn stop_agent(
    s: &Arc<Services>,
    r: Request<StopAgentRequest>,
) -> Result<StopAgentResponse, ApiError> {
    let by = actor(&r)?;
    let req = r.into_inner();
    let id: AgentId = parse_id("agent_id", &req.agent_id)?;
    let now = s.clock.now();
    let key = parse_request_id(&req.request_id)?
        .map(|rid| keyed::key(rid, STOP_AGENT, &req, |m| m.request_id.clear()));
    let already = s.deps.stops.is_stopped(id).is_some();
    let reason = StopReason::sanitized(&req.reason);
    let stop = Stop {
        target: StopTarget::Agent(id),
        by: by.clone(),
        reason: reason.clone(),
        already,
    };
    let answer = match keyed_stop(s, key, stop, now).await? {
        Begun::Done(answer) => answer,
        Begun::Replay(key, answer) => {
            return agent_replay::stop_agent(s, id, by, reason, key, answer).await;
        }
    };
    let persisted = keyed::flag(&answer, "persisted")?;
    if !persisted {
        return Err(ApiError::StopNotPersisted);
    }
    Ok(StopAgentResponse {
        agent: Some(agent_view(s, id, STOP_DEADLINE).await?),
        runtime_stop_pending: !already,
    })
}

/// `StopAll`: every agent is stopped in the gate before this returns.
pub(super) async fn stop_all(
    s: &Arc<Services>,
    r: Request<StopAllRequest>,
) -> Result<StopAllResponse, ApiError> {
    let by = actor(&r)?;
    let req = r.into_inner();
    let now = s.clock.now();
    let key = parse_request_id(&req.request_id)?
        .map(|rid| keyed::key(rid, STOP_ALL, &req, |m| m.request_id.clear()));
    let reason = StopReason::sanitized(&req.reason);
    let stop = Stop {
        target: StopTarget::All,
        by: by.clone(),
        reason: reason.clone(),
        already: false,
    };
    let answer = match keyed_stop(s, key, stop, now).await? {
        Begun::Done(answer) => answer,
        Begun::Replay(key, answer) => {
            return agent_replay::stop_all(s, by, reason, key, answer).await;
        }
    };
    let persisted = keyed::flag(&answer, "persisted")?;
    stop_all_response(&answer, persisted)
}

/// The agents a global stop covers; 0 when the store cannot say in time (a stop in an outage).
async fn affected(s: &Services) -> u32 {
    match tokio::time::timeout(STOP_DEADLINE, s.deps.agents.desired_all()).await {
        Ok(Ok(all)) => u32::try_from(all.len()).unwrap_or(u32::MAX),
        _ => 0,
    }
}

pub(super) fn stop_all_response(
    answer: &Value,
    persisted: bool,
) -> Result<StopAllResponse, ApiError> {
    Ok(StopAllResponse {
        stop_id: keyed::text(answer, "stop_id")?,
        affected_agents: keyed::count(answer, "affected")?,
        approvals_refused: keyed::count(answer, "refused")?,
        persisted,
    })
}

/// `ReleaseAgent` / `ReleaseAll` (`system:admin`): under the apply mutex, held by a task that
/// outlives a cancelled request until the release, its record and the trigger are done.
async fn release(
    s: &Arc<Services>,
    target: StopTarget,
    by: ActorRef,
    reason: Option<StopReason>,
    key: Option<RequestKey>,
) -> Result<u32, ApiError> {
    let guard = lock(s).await?;
    let s = Arc::clone(s);
    let drain = s.drain.clone();
    spawned(&drain, async move {
        let _guard = guard;
        let now = s.clock.now();
        let repo = &s.deps.api_requests;
        if let Some(key) = &key {
            match keyed::lookup(repo, key, now, STORE_DEADLINE).await {
                Ok(Some(answer)) => return keyed::count(&answer, "released"),
                Ok(None) => {}
                Err(Keyed::Down) => return Err(ApiError::StoreBusy),
                Err(Keyed::Api(e)) => return Err(e),
            }
        }
        policy_loaded(&s).await?;
        if let Some(key) = &key {
            match keyed::reserve(repo, key, now, STORE_DEADLINE).await {
                Ok(Some(answer)) => return keyed::count(&answer, "released"),
                Ok(None) => {}
                Err(Keyed::Down) => return Err(ApiError::StoreBusy),
                Err(Keyed::Api(e)) => return Err(e),
            }
        }
        let released = match s.deps.stops.release(target, &by, reason.as_ref()).await {
            Ok(n) => n,
            Err(e) => {
                if let Some(key) = &key {
                    keyed::abandon(repo, key).await;
                }
                // `Stops` answers `Internal` for a release its store refused: no effect, so
                // the client may retry.
                return Err(match e {
                    StopError::UnknownAgent => ApiError::NotFound,
                    StopError::NotPersisted { .. } | StopError::Internal => ApiError::StoreBusy,
                });
            }
        };
        if let Some(key) = &key {
            keyed::finish(repo, key, &keyed::release_answer(released), now).await;
        }
        s.deps.reconcile.enqueue_all();
        Ok(released)
    })
    .await
}

/// A release refuses while the gate's active bundle is not the store's (decision A on #139):
/// a failed load stopped every agent, and only a reload may lift that. Fails closed.
async fn policy_loaded(s: &Services) -> Result<(), ApiError> {
    let gate = s.deps.gate.active().map(|(h, _)| h);
    let store = tokio::time::timeout(STORE_DEADLINE, s.deps.bundles.active(&s.deps.org)).await;
    match (gate, store) {
        (Some(g), Ok(Ok(Some(a)))) if g == a.bundle_hash => Ok(()),
        _ => Err(ApiError::PolicyNotLoaded),
    }
}

/// `ReleaseAgent`.
pub(super) async fn release_agent(
    s: &Arc<Services>,
    r: Request<ReleaseAgentRequest>,
) -> Result<ReleaseAgentResponse, ApiError> {
    let by = actor(&r)?;
    let req = r.into_inner();
    let id: AgentId = parse_id("agent_id", &req.agent_id)?;
    let key = parse_request_id(&req.request_id)?
        .map(|rid| keyed::key(rid, RELEASE_AGENT, &req, |m| m.request_id.clear()));
    let reason = StopReason::sanitized(&req.reason);
    let released = release(s, StopTarget::Agent(id), by, reason, key).await?;
    Ok(ReleaseAgentResponse { released })
}

/// `ReleaseAll`: the global stop only.
pub(super) async fn release_all(
    s: &Arc<Services>,
    r: Request<ReleaseAllRequest>,
) -> Result<ReleaseAllResponse, ApiError> {
    let by = actor(&r)?;
    let req = r.into_inner();
    let key = parse_request_id(&req.request_id)?
        .map(|rid| keyed::key(rid, RELEASE_ALL, &req, |m| m.request_id.clear()));
    let reason = StopReason::sanitized(&req.reason);
    let released = release(s, StopTarget::All, by, reason, key).await?;
    Ok(ReleaseAllResponse { released })
}
