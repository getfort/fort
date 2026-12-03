//! The request records of stop, release and restart (API-007, owner decisions 1–3 on #166).
//!
//! A keyed call looks its `request_id` up, reserves a pending record, takes effect, then fills
//! the record in (decision 1). The record binds the id to its RPC and a SHA-256 of its payload
//! (decision 3). A stop whose store steps fail or miss their deadline takes the outage path
//! instead (decision 2): see [`super::agent_control`].

use std::future::Future;
use std::time::Duration;

use fort_core::TimestampMs;
use fort_core::runtime::OpId;
use fort_store::StoreError;
use fort_store::repos::ApiRequestRepo;
use fort_store::types::{ApiRequest, RequestKey, Reserve};
use prost::Message;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::request_backlog::RequestBacklog;
use crate::error::ApiError;

/// `StopAgent`'s record method.
pub(super) const STOP_AGENT: &str = "fort.v1.AgentService/StopAgent";
/// `StopAll`'s record method.
pub(super) const STOP_ALL: &str = "fort.v1.AgentService/StopAll";
/// `ReleaseAgent`'s record method.
pub(super) const RELEASE_AGENT: &str = "fort.v1.AgentService/ReleaseAgent";
/// `ReleaseAll`'s record method.
pub(super) const RELEASE_ALL: &str = "fort.v1.AgentService/ReleaseAll";
/// `RestartAgent`'s record method.
pub(super) const RESTART_AGENT: &str = "fort.v1.AgentService/RestartAgent";
/// `CreateProject`'s record method.
pub(super) const CREATE_PROJECT: &str = "fort.v1.ProjectService/CreateProject";

/// The fingerprint key: a plain digest, for payloads that hold no secret (decision 3).
const KEY_ID: &str = "sha256";

/// How long a stop waits on the store before it takes the outage path (STP-006's 5 s budget
/// starts with the call; a held write lock waits `busy_timeout`, 5 s by default).
pub(super) const STOP_DEADLINE: Duration = Duration::from_millis(250);

/// How long release and restart wait on a store step before answering `StoreBusy`.
pub(super) const STORE_DEADLINE: Duration = Duration::from_secs(5);

/// A pending record older than this has no live handler: its outcome is unknown.
const PENDING_TTL_MS: i64 = 60_000;

/// The key of `msg` under `method`: SHA-256 over a domain tag, the method and the message
/// re-encoded with its `request_id` cleared (`clear` does that), so field order never matters.
pub(super) fn key<M: Message + Clone>(
    id: OpId,
    method: &'static str,
    msg: &M,
    clear: impl FnOnce(&mut M),
) -> RequestKey {
    let mut m = msg.clone();
    clear(&mut m);
    let mut h = Sha256::new();
    h.update(b"fort.api_request.v1\0");
    h.update(method.as_bytes());
    h.update(b"\0");
    h.update(m.encode_to_vec());
    RequestKey {
        request_id: id,
        method,
        fingerprint: h.finalize().into(),
        key_id: KEY_ID.to_owned(),
    }
}

/// Why a store step did not answer.
#[derive(Debug)]
pub(super) enum Keyed {
    /// The answer for the client (a mismatch, an in-progress or unknown record, a store error
    /// on a path that refuses).
    Api(ApiError),
    /// The store failed or missed its deadline: a stop takes the outage path.
    Down,
}

impl From<ApiError> for Keyed {
    fn from(e: ApiError) -> Self {
        Self::Api(e)
    }
}

/// `f` within `deadline`; a store error or a timeout is [`Keyed::Down`].
async fn bounded<T>(
    deadline: Duration,
    f: impl Future<Output = Result<T, StoreError>>,
) -> Result<T, Keyed> {
    match tokio::time::timeout(deadline, f).await {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => {
            tracing::debug!(error = %e, "request record step failed");
            Err(Keyed::Down)
        }
        Err(_) => Err(Keyed::Down),
    }
}

/// What an existing record means for this call: its stored answer, or an error.
fn existing(key: &RequestKey, r: &ApiRequest, now: TimestampMs) -> Result<Value, ApiError> {
    if r.method != key.method || r.fingerprint != key.fingerprint || r.key_id != key.key_id {
        return Err(ApiError::IdempotencyMismatch);
    }
    if r.is_pending() {
        return if now.as_millis().saturating_sub(r.created_at.as_millis()) > PENDING_TTL_MS {
            Err(ApiError::Precondition {
                reason: "outcome_unknown",
                message: "the first call with this request_id did not finish; check the agent",
            })
        } else {
            Err(ApiError::RequestInProgress)
        };
    }
    serde_json::from_str(&r.result_json).map_err(|_| ApiError::Internal)
}

/// Step 1: the stored answer of `key`, or `None` for a fresh call.
pub(super) async fn lookup(
    repo: &RequestBacklog,
    key: &RequestKey,
    now: TimestampMs,
    deadline: Duration,
) -> Result<Option<Value>, Keyed> {
    let since = RequestBacklog::since(now);
    match bounded(deadline, repo.get(&key.request_id, since)).await? {
        None => Ok(None),
        Some(r) => Ok(Some(existing(key, &r, now)?)),
    }
}

/// Step 3: reserves `key`; `Some` is the answer of a record that appeared meanwhile.
pub(super) async fn reserve(
    repo: &RequestBacklog,
    key: &RequestKey,
    now: TimestampMs,
    deadline: Duration,
) -> Result<Option<Value>, Keyed> {
    let since = RequestBacklog::since(now);
    match bounded(deadline, repo.reserve(key, now, since)).await? {
        Reserve::Reserved => Ok(None),
        Reserve::Existing(r) => Ok(Some(existing(key, &r, now)?)),
    }
}

/// Step 5: records `answer`; a failure hands it to the outage writer, so a retry still finds
/// it (`false` only when the backlog is full: logged, decision 5).
pub(super) async fn finish(
    repo: &RequestBacklog,
    key: &RequestKey,
    answer: &Value,
    now: TimestampMs,
) -> bool {
    let json = answer.to_string();
    let since = RequestBacklog::since(now);
    if bounded(STORE_DEADLINE, repo.finish(key, &json, now, since))
        .await
        .is_ok()
    {
        return true;
    }
    hold(repo, key, json, now)
}

/// Keeps an outage record for the writer; logs when the backlog is full (decision 5).
pub(super) fn hold(
    repo: &RequestBacklog,
    key: &RequestKey,
    json: String,
    now: TimestampMs,
) -> bool {
    let kept = repo.hold(super::request_backlog::Held {
        key: key.clone(),
        result_json: json,
        created_at: now,
    });
    if !kept {
        tracing::warn!(request = %key.request_id, "outage stop not remembered: backlog full");
    }
    kept
}

/// Undoes a reservation after a failure with no effect, so a retry is a fresh call.
pub(super) async fn abandon(repo: &RequestBacklog, key: &RequestKey) {
    if let Err(Keyed::Down) = bounded(STORE_DEADLINE, repo.abandon(key)).await {
        tracing::warn!(request = %key.request_id, "pending request record not removed");
    }
}

/// A stop's stored answer: its id, whether the runtime stop was pending, and whether the stop
/// was persisted when the call answered (STP-007).
pub(super) fn stop_answer(stop_id: &str, pending: bool, persisted: bool) -> Value {
    json!({ "stop_id": stop_id, "pending": pending, "persisted": persisted })
}

/// `StopAll`'s stored answer.
pub(super) fn stop_all_answer(
    stop_id: &str,
    affected: u32,
    refused: u32,
    persisted: bool,
) -> Value {
    json!({ "stop_id": stop_id, "affected": affected, "refused": refused, "persisted": persisted })
}

/// A release's stored answer.
pub(super) fn release_answer(released: u32) -> Value {
    json!({ "released": released })
}

/// A field of a stored answer.
pub(super) fn field<'a>(v: &'a Value, name: &str) -> Result<&'a Value, ApiError> {
    v.get(name).ok_or(ApiError::Internal)
}

/// A text field of a stored answer.
pub(super) fn text(v: &Value, name: &str) -> Result<String, ApiError> {
    field(v, name)?
        .as_str()
        .map(str::to_owned)
        .ok_or(ApiError::Internal)
}

/// A flag of a stored answer.
pub(super) fn flag(v: &Value, name: &str) -> Result<bool, ApiError> {
    field(v, name)?.as_bool().ok_or(ApiError::Internal)
}

/// A count of a stored answer.
pub(super) fn count(v: &Value, name: &str) -> Result<u32, ApiError> {
    let n = field(v, name)?.as_u64().ok_or(ApiError::Internal)?;
    u32::try_from(n).map_err(|_| ApiError::Internal)
}
