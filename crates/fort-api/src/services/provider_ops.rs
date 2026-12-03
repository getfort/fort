//! What every provider write shares (M10c): fresh op ids and their journal rows, the runtime's
//! errors as fixed answers, the gateway delete under its own op, the agents that reference a
//! provider, and the durable restart requests of a reconfigure (RTM-006).

use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, RuntimeWrite, RuntimeWriteRequested};
use fort_core::ledger::{Actor, LedgerRecord, StreamRef};
use fort_core::policy_ir::AgentIr;
use fort_core::provider::{CredentialMode, ProviderRecord};
use fort_core::runtime::{OpId, RuntimeError, WorkspaceRef};
use fort_core::{AgentId, ProjectId, TimestampMs};
use fort_store::StoreError;
use fort_store::types::{
    AgentStatus, Desired, NewRuntimeOp, OpKind, OpOutcome, RequestKey, RestartMode, RestartRequest,
    RestartWrite, RuntimeOp,
};
use fort_warden_policy::ir::runtime::runtime_intents;
use serde_json::json;
use sha2::{Digest, Sha256};

use super::policy::decode_ir;
use super::provider::ProviderApi;
use super::request_backlog::RequestBacklog;
use super::state::Services;
use crate::error::ApiError;

/// The record method of a reconfigure's restart requests (impl-plan, rotate step 3).
pub(super) const RESTART: &str = "fort.v1.ProviderService/RotateProvider#restart";

/// A fresh version-4 op id.
pub(super) fn fresh_op() -> Result<OpId, ApiError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ApiError::Internal)?;
    Ok(OpId::from_random(bytes))
}

/// Seconds as a wait.
pub(super) fn secs(n: u32) -> Duration {
    Duration::from_secs(u64::from(n))
}

/// The digest of an op of `kind` on `r` in `ws`: kind, workspace, name and profile, never a
/// secret.
pub(super) fn op_digest(r: &ProviderRecord, ws: &WorkspaceRef, kind: OpKind) -> [u8; 32] {
    let mut h = Sha256::new();
    for f in [
        "fort/runtime-op/v1",
        kind.as_str(),
        ws.as_str(),
        r.name.as_str(),
        r.profile_id.as_str(),
    ] {
        h.update(f.as_bytes());
        h.update([0]);
    }
    h.finalize().into()
}

/// The journal row of op `id` on `r` in `ws`. A `DeleteProvider` row carries no project:
/// fort-reconciler settles every open `DeleteProvider` of a project as its own (it would
/// abandon a live API delete whose digest differs), so the API's rows stay out of its reach and
/// [`owns`] finds them by name and digest.
pub(super) fn new_op(
    r: &ProviderRecord,
    ws: &WorkspaceRef,
    id: OpId,
    kind: OpKind,
    now: TimestampMs,
) -> NewRuntimeOp {
    NewRuntimeOp {
        id,
        kind,
        agent_id: None,
        project_id: (kind != OpKind::DeleteProvider).then_some(r.project_id),
        generation: None,
        target: r.name.as_str().to_owned(),
        payload_digest: op_digest(r, ws, kind),
        now,
    }
}

/// Whether the open op `o` is one the API journaled on `r` (in `ws`).
pub(super) fn owns(r: &ProviderRecord, ws: &WorkspaceRef, o: &RuntimeOp) -> bool {
    o.target == r.name.as_str()
        && match o.project_id {
            // A project's `DeleteProvider` is fort-reconciler's, which holds no provider lock.
            Some(p) => p == r.project_id && o.kind != OpKind::DeleteProvider,
            None => {
                o.kind == OpKind::DeleteProvider && o.payload_digest == op_digest(r, ws, o.kind)
            }
        }
}

/// An earlier write of `r` still open (a registration or rotation whose end was not recorded,
/// so its outcome is unknown): the upkeep resolves it first. A new rotation could mistake its
/// unchanged parameters for a refresh, and a delete would strand the op, since the upkeep
/// finds an op only through its provider row.
pub(super) async fn recovery_pending(
    api: &ProviderApi,
    r: &ProviderRecord,
    ws: &WorkspaceRef,
) -> Result<(), ApiError> {
    let open = api.inner.ops.open_ops().await?;
    let unresolved = |o: &&RuntimeOp| {
        matches!(o.kind, OpKind::RotateProvider | OpKind::RegisterProvider) && owns(r, ws, o)
    };
    if open.iter().any(|o| unresolved(&o)) {
        return Err(ApiError::Unavailable {
            reason: "provider_recovery_pending",
            message: "an earlier change to this provider is still being recovered; try again shortly",
        });
    }
    Ok(())
}

/// The label every provider Fort creates carries: its row's id.
pub(super) const PROVIDER_ID_LABEL: &str = "fort.io/provider-id";

/// Whose a gateway provider of `r`'s name is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Owner {
    /// It carries `r`'s id: this registration made it.
    Ours,
    /// The workspace holds no provider of that name.
    Absent,
    /// A provider of that name exists that this row did not make (another id, or none).
    Foreign,
}

/// Reads the gateway provider's `fort.io/provider-id` label. An error is not an answer: the
/// caller keeps what it has and asks again (nothing is deleted or forgotten on a failed read).
pub(super) async fn owner(
    s: &Services,
    r: &ProviderRecord,
    ws: &WorkspaceRef,
) -> Result<Owner, ApiError> {
    let wait = secs(s.config.providers.register_timeout_secs);
    let read = tokio::time::timeout(wait, s.deps.runtime.provider_labels(ws, &r.name));
    let labels = match answer(read.await) {
        Ok(labels) => labels,
        Err((e, _, _)) => return Err(e),
    };
    Ok(match labels {
        None => Owner::Absent,
        Some(l) if l.get(PROVIDER_ID_LABEL) == Some(&r.id.to_string()) => Owner::Ours,
        Some(_) => Owner::Foreign,
    })
}

/// A runtime error as the client sees it, and its ledger code (never runtime text).
pub(super) fn runtime_error(e: &RuntimeError) -> (ApiError, &'static str) {
    let refused = ApiError::Precondition {
        reason: "runtime_rejected",
        message: "the runtime refused the provider",
    };
    match e {
        RuntimeError::Unavailable { .. } => (ApiError::RuntimeUnavailable, "unavailable"),
        RuntimeError::Timeout => (ApiError::RuntimeUnavailable, "timeout"),
        RuntimeError::NotGoverned { .. } => (ApiError::RuntimeNotGoverned, "not_governed"),
        RuntimeError::Rejected { .. } => (refused, "rejected"),
        RuntimeError::Denied { .. } => (refused, "denied"),
        RuntimeError::AlreadyExists => (refused, "already_exists"),
        RuntimeError::NotFound => (refused, "not_found"),
        RuntimeError::Conflict => (refused, "conflict"),
        _ => (ApiError::Internal, "internal"),
    }
}

/// The client's error for a credential refresh that was not `refreshed` when its wait ended
/// (SPA-625): OpenShell refreshes only on a 60 s sweep, and the outcome may still change
/// (a rotation's refresh can land later), so the client is told to look before retrying.
/// Any other failure keeps its own error.
pub(super) fn refresh_error(code: &str, e: ApiError) -> ApiError {
    if code == "timeout" {
        ApiError::Unavailable {
            reason: "provider_refresh_not_ready",
            message: "the gateway did not refresh the provider's credential in time; it may \
                      still complete; check `fort provider get` before retrying",
        }
    } else {
        e
    }
}

/// A gateway answer: `Ok`, or the error and its code (a timeout is `UNAVAILABLE`).
pub(super) fn answer<T>(
    got: Result<Result<T, RuntimeError>, tokio::time::error::Elapsed>,
) -> Result<T, (ApiError, &'static str, Option<RuntimeError>)> {
    match got {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => {
            let (api, code) = runtime_error(&e);
            Err((api, code, Some(e)))
        }
        Err(_) => Err((ApiError::RuntimeUnavailable, "timeout", None)),
    }
}

/// Whether the gateway refreshes the provider's credential itself (§3.2).
pub(super) fn refresh_managed(m: CredentialMode) -> bool {
    matches!(
        m,
        CredentialMode::AwsAssumeRole
            | CredentialMode::AwsAssumeRoleSourceKeys
            | CredentialMode::GcpServiceAccount
    )
}

/// A `DeleteProvider` that did not complete: the op (when it was journaled), the runtime's
/// error, and whether the op's failure was recorded (`false`: it is still open, and a later
/// delete must end it before it removes the row).
pub(super) struct DeleteFailed {
    pub(super) op: Option<OpId>,
    pub(super) error: Option<RuntimeError>,
    pub(super) closed: bool,
}

/// `DeleteProvider` under a fresh journaled op: `Ok(op)` once gone; otherwise why not.
pub(super) async fn gateway_delete(
    api: &ProviderApi,
    s: &Services,
    r: &ProviderRecord,
    ws: &WorkspaceRef,
    cause: &str,
) -> Result<OpId, DeleteFailed> {
    let ops = &api.inner.ops;
    let none = || DeleteFailed {
        op: None,
        error: None,
        closed: true,
    };
    let op = fresh_op().map_err(|_| none())?;
    let now = s.clock.now();
    // The row's op pointer stays where it is: on a registration it is the create's evidence.
    let issued = ops.issue(new_op(r, ws, op, OpKind::DeleteProvider, now));
    if issued.await.is_err() {
        return Err(none());
    }
    let ended = |code: &'static str, error: Option<RuntimeError>| async move {
        let failed = OpOutcome::Failed(code.to_owned());
        let closed = ops.finish(op, failed, s.clock.now()).await;
        if let Err(e) = &closed {
            tracing::warn!(op = %op, error = %e, "provider op not closed");
        }
        DeleteFailed {
            op: Some(op),
            error,
            closed: closed.is_ok(),
        }
    };
    // RTM-011: the call is made only once its intent is durable.
    if intent(api, s, r, op, RuntimeWrite::DeleteProvider, cause)
        .await
        .is_err()
    {
        return Err(ended("ledger", None).await);
    }
    let wait = secs(s.config.providers.register_timeout_secs);
    let gone = tokio::time::timeout(wait, s.deps.runtime.delete_provider(ws, &r.name, op));
    match answer(gone.await) {
        Ok(_) => Ok(op),
        Err((_, code, error)) => Err(ended(code, error).await),
    }
}

/// `runtime_write_requested` for a provider write on the `system` stream, awaited durable
/// (RTM-011): the gateway call that follows is made only on `Ok`.
pub(super) async fn intent(
    api: &ProviderApi,
    s: &Services,
    r: &ProviderRecord,
    op: OpId,
    write: RuntimeWrite,
    cause: &str,
) -> Result<(), ApiError> {
    let body = EntryBody::RuntimeWriteRequested(RuntimeWriteRequested {
        generation: None,
        bundle_hash: None,
        intent_hash: None,
        op_id: op,
        write,
        target: r.name.as_str().to_owned(),
        cause: cause.to_owned(),
    });
    let rec = LedgerRecord::new(
        StreamRef::System,
        s.clock.now(),
        Actor::System {},
        None,
        body,
        None,
    )
    .map_err(|_| ApiError::Internal)?;
    api.inner
        .sink
        .record_durable(rec, api.inner.durable_timeout)
        .await
        .map(drop)
        .map_err(|_| ApiError::LedgerUnavailable)
}

/// The agents of the active bundle whose intent names `name` in `project`, as their ids and
/// `<project>/<agent>`. A spec that does not decode counts: its providers are unknown, so it
/// may reference this one (fail closed).
pub(super) async fn referencing(
    s: &Services,
    project: ProjectId,
    name: &str,
) -> Result<Vec<(AgentId, String)>, ApiError> {
    let mut out = Vec::new();
    for a in s.deps.agents.desired_all().await? {
        if a.desired != Desired::Present || a.agent.project_id != project {
            continue;
        }
        let names = serde_json::from_str::<AgentIr>(&a.spec_json)
            .map(|ir| ir.runtime.providers.iter().any(|p| p.as_str() == name));
        if names.unwrap_or(true) {
            let shown = format!(
                "{}/{}",
                a.agent.project_name.as_str(),
                a.agent.name.as_str()
            );
            out.push((a.agent.id, shown));
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
}

/// `<project>/<agent>` of every agent of a staged (not yet committed) apply that names `name`
/// in `project_name`: a staged apply may still commit (PRV-009, coordinator, M10c3).
pub(super) async fn staged_referencing(
    s: &Services,
    project_name: &str,
    name: &str,
) -> Result<Vec<String>, ApiError> {
    let mut out = Vec::new();
    for apply in s.deps.bundles.staged_applies().await? {
        let stored = s.deps.bundles.get(&apply.bundle_hash).await?;
        let ir = decode_ir(&stored.ok_or(ApiError::Internal)?)?;
        for (key, intent) in runtime_intents(&ir) {
            let named = intent.providers.iter().any(|p| p.as_str() == name);
            if named && key.project.as_str() == project_name {
                out.push(format!("{}/{}", key.project.as_str(), key.agent.as_str()));
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The restart request of `agent` for reconfigure `op`: its id and fingerprint derive from the
/// two, so a second write within 24 h is `Constraint("api_requests")` even after the planner
/// consumed the first.
pub(super) fn restart_key(op: OpId, agent: AgentId) -> RequestKey {
    let mut h = Sha256::new();
    h.update(b"fort.provider_restart.v1\0");
    h.update(op.to_string().as_bytes());
    h.update([0]);
    h.update(agent.to_string().as_bytes());
    let digest: [u8; 32] = h.finalize().into();
    let id = digest.first_chunk::<16>().copied().unwrap_or_default();
    RequestKey {
        request_id: OpId::from_random(id),
        method: RESTART,
        fingerprint: digest,
        key_id: "sha256".to_owned(),
    }
}

/// The agents a reconfigure's restarts reached, and those it had to leave for later.
pub(super) struct Restarted {
    /// Agents with a recreate request filed (or already filed under this op's key).
    pub(super) asked: Vec<AgentId>,
    /// Agents still being created: their sandbox may have taken its credential handles before
    /// the reconfigure revoked them, and the reconciler treats a restart requested while an
    /// agent is `creating` as satisfied by that very sandbox, so no request is filed until
    /// the agent has settled (the op stays open and recovery files it then).
    pub(super) deferred: Vec<AgentId>,
}

/// Asks the reconciler to recreate every agent in `agents` for reconfigure `op` (the gateway
/// revoked the old handles), each request durable; one already recorded counts as done, an
/// agent no longer there needs none. Returns the agents asked.
pub(super) async fn restart_all(
    s: &Services,
    op: OpId,
    agents: &[(AgentId, String)],
) -> Result<Restarted, ApiError> {
    let mut out = Restarted {
        asked: Vec::with_capacity(agents.len()),
        deferred: Vec::new(),
    };
    for (agent, _) in agents {
        let creating = s
            .deps
            .agents
            .get(*agent)
            .await?
            .is_some_and(|a| a.status == AgentStatus::Creating);
        if creating {
            out.deferred.push(*agent);
            continue;
        }
        let key = restart_key(op, *agent);
        let now = s.clock.now();
        let write = RestartWrite {
            agent: *agent,
            request: RestartRequest {
                mode: RestartMode::Recreate,
                request_id: key.request_id,
            },
            key: Some(key),
            result_json: json!({ "agent_id": agent.to_string() }).to_string(),
            at: now,
            since: RequestBacklog::since(now),
        };
        match s.deps.agents.request_restart(write).await {
            Ok(()) | Err(StoreError::Constraint("api_requests")) => out.asked.push(*agent),
            Err(StoreError::NotFound) => {}
            Err(e) => return Err(e.into()),
        }
    }
    s.deps.reconcile.enqueue_all();
    Ok(out)
}
