//! `RotateProvider`'s write, on a task of its own that holds the provider's lock (C8):
//!
//! 1. `begin_rotation`: the new parameters, the row's op and the op journaled, together;
//! 2. the gateway call;
//! 3. a reconfigure, answered or not, may have revoked the old handles: every agent of the
//!    active bundle using the provider gets a durable restart request keyed by the op;
//! 4. success: `rotated_*`, `ready`, `provider_rotated` and the stored response in one
//!    transaction. A reconfigure that failed after it was sent leaves the sticky
//!    `reconfigure_interrupted` marker, which only a successful reconfigure clears; any other
//!    failure ends the op and keeps the old credential.

use std::sync::Arc;

use fort_core::ActorRef;
use fort_core::ledger::payload::{
    EntryBody, ProviderRotated, ProviderStatusChanged, RotationKind as Kind, RuntimeWrite,
    SandboxRotation,
};
use fort_core::provider::{
    ProviderRecord, ProviderRotation, ProviderStatus, RotationReport, SandboxCredentialState,
};
use fort_core::runtime::OpId;
use fort_proto::v1::{RotateProviderResponse, RotationKind, SandboxRotationOutcome};
use fort_store::types::{
    BeginRotation, OpKind, OpOutcome, Project, ProviderRow, RequestDone, RequestKey, Settle,
    Settled,
};
use serde_json::{Value, json};
use tokio::sync::OwnedMutexGuard;

use super::agent_keyed as keyed;
use super::provider::{ProviderApi, draft, references};
use super::provider_checks::{refresh_config, static_credentials};
use super::provider_collect::Secrets;
use super::provider_ops::{
    answer, fresh_op, intent, new_op, referencing, refresh_error, restart_all, secs,
};
use super::provider_rotate::Plan;
use super::request_backlog::RequestBacklog;
use super::state::Services;
use crate::convert::provider::{
    RECONFIGURE_INTERRUPTED, provider, provider_from_json, provider_json, status_text,
};
use crate::error::ApiError;

/// The response a request record kept.
pub(super) fn replay(v: &Value) -> Result<RotateProviderResponse, ApiError> {
    let p = v.get("provider").ok_or(ApiError::Internal)?;
    let kind = v
        .get("kind")
        .and_then(Value::as_i64)
        .ok_or(ApiError::Internal)?;
    let texts = |k: &str| -> Result<Vec<String>, ApiError> {
        let a = v
            .get(k)
            .and_then(Value::as_array)
            .ok_or(ApiError::Internal)?;
        a.iter()
            .map(|x| x.as_str().map(str::to_owned).ok_or(ApiError::Internal))
            .collect()
    };
    let rows = v
        .get("sandboxes")
        .and_then(Value::as_array)
        .ok_or(ApiError::Internal)?;
    let mut sandboxes = Vec::with_capacity(rows.len());
    for r in rows {
        let f = |k: &str| r.get(k).and_then(Value::as_str).map(str::to_owned);
        sandboxes.push(SandboxRotationOutcome {
            agent: f("agent").ok_or(ApiError::Internal)?,
            sandbox_id: f("sandbox_id").ok_or(ApiError::Internal)?,
            state: f("state").ok_or(ApiError::Internal)?,
        });
    }
    Ok(RotateProviderResponse {
        provider: Some(provider_from_json(p)?),
        kind: i32::try_from(kind).map_err(|_| ApiError::Internal)?,
        sandboxes,
        restarted_agents: texts("restarted_agents")?,
    })
}

fn response_json(r: &RotateProviderResponse) -> Value {
    let sandboxes: Vec<Value> = r
        .sandboxes
        .iter()
        .map(|s| json!({"agent": s.agent, "sandbox_id": s.sandbox_id, "state": s.state}))
        .collect();
    json!({
        "provider": r.provider.as_ref().map_or(Value::Null, provider_json),
        "kind": r.kind, "sandboxes": sandboxes, "restarted_agents": r.restarted_agents,
    })
}

const fn state_text(s: SandboxCredentialState) -> &'static str {
    match s {
        SandboxCredentialState::Ready => "ready",
        SandboxCredentialState::Failed => "failed",
        SandboxCredentialState::Withheld => "withheld",
        SandboxCredentialState::Pending => "pending",
    }
}

const fn ledger_kind(k: RotationKind) -> Kind {
    match k {
        RotationKind::RefreshRotate => Kind::RefreshRotate,
        RotationKind::RefreshReconfigure => Kind::RefreshReconfigure,
        _ => Kind::StaticUpdate,
    }
}

/// The reconfigure applied, but an agent still being created cannot be restarted yet.
fn deferred() -> ApiError {
    ApiError::Unavailable {
        reason: "provider_restarts_deferred",
        message: "the reconfigure applied; agents still being created are restarted once they settle",
    }
}

/// One rotation's write (see the module doc).
pub(super) struct RotateJob {
    pub(super) api: ProviderApi,
    pub(super) s: Arc<Services>,
    pub(super) key: RequestKey,
    pub(super) by: ActorRef,
    pub(super) row: ProviderRow,
    pub(super) plan: Plan,
    pub(super) project: Project,
    /// C7's lock, held, never read: released when the job ends.
    #[allow(dead_code, reason = "held for its drop")]
    pub(super) guard: OwnedMutexGuard<()>,
}

impl RotateJob {
    fn record(&self) -> ProviderRecord {
        ProviderRecord {
            params: self.plan.params.clone(),
            ..self.row.record.clone()
        }
    }

    async fn abandon(&self) {
        keyed::abandon(&self.api.inner.requests, &self.key).await;
    }

    /// The ledger `cause` of this rotation's intent.
    fn cause(&self) -> &'static str {
        match self.plan.kind {
            RotationKind::RefreshRotate => "refresh_rotate",
            RotationKind::RefreshReconfigure => "reconfigure",
            _ => "static_update",
        }
    }

    /// A reconfigure's recreate requests, whatever the gateway answered (it may have applied
    /// either way). A failure leaves the op open (recovery files the restarts again under the
    /// same keys), and the sticky marker is set at once so no rotation takes the unchanged
    /// parameters for a refresh-only one meanwhile. The reservation stays: a retry of this
    /// `request_id` must not send the reconfigure, or file restarts, again (C1).
    async fn file_restarts(
        &self,
        r: &ProviderRecord,
        op: OpId,
    ) -> Result<Vec<(fort_core::AgentId, String)>, ApiError> {
        let filed = async {
            let agents = referencing(&self.s, r.project_id, r.name.as_str()).await?;
            let sent = restart_all(&self.s, op, &agents).await?;
            if !sent.deferred.is_empty() {
                return Err(deferred());
            }
            Ok(agents
                .into_iter()
                .filter(|(a, _)| sent.asked.contains(a))
                .collect())
        };
        let restarted = filed.await;
        if restarted.is_err() {
            self.mark(None).await;
        }
        restarted
    }

    pub(super) async fn run(
        self,
        mut secrets: Secrets,
    ) -> Result<RotateProviderResponse, ApiError> {
        let (r, ws) = (self.record(), self.project.workspace.clone());
        let op = match self.begin(&r).await {
            Ok(op) => op,
            Err(e) => {
                self.abandon().await;
                return Err(e);
            }
        };
        let rotation = match self.rotation(&r, op, &mut secrets) {
            Ok(rotation) => rotation,
            Err(e) => return Err(self.failed(op, "internal", e, false).await),
        };
        drop(secrets);
        // RTM-011: nothing is sent until the intent is durable.
        let write = RuntimeWrite::RotateProvider;
        if let Err(e) = intent(&self.api, &self.s, &r, op, write, self.cause()).await {
            return Err(self.unsent(op, e).await);
        }
        let cfg = &self.s.config.providers;
        let wait = secs(cfg.register_timeout_secs)
            + secs(cfg.rotation_wait_secs)
            + secs(cfg.refresh_ready_timeout_secs);
        let got =
            tokio::time::timeout(wait, self.s.deps.runtime.rotate_provider(&ws, rotation, op));
        let got = answer(got.await);
        let restarted = if self.plan.kind == RotationKind::RefreshReconfigure {
            self.file_restarts(&r, op).await?
        } else {
            Vec::new()
        };
        match got {
            Ok(report) => self.success(op, &report, restarted).await,
            Err((e, code, _)) if self.plan.kind == RotationKind::RefreshReconfigure => {
                Err(self.interrupted(op, code, self.client_error(code, e)).await)
            }
            Err((e, code, _)) => Err(self
                .failed(op, code, self.client_error(code, e), true)
                .await),
        }
    }

    /// The client's error for a gateway failure `code`: a refresh kind still not `refreshed`
    /// when its wait ended says so (SPA-625); a static update keeps its own error.
    fn client_error(&self, code: &str, e: ApiError) -> ApiError {
        if self.plan.kind == RotationKind::StaticUpdate {
            e
        } else {
            refresh_error(code, e)
        }
    }

    /// Step 1: `begin_rotation` with a fresh op.
    async fn begin(&self, r: &ProviderRecord) -> Result<OpId, ApiError> {
        let op = fresh_op()?;
        let now = self.s.clock.now();
        let ws = &self.project.workspace;
        let begin = BeginRotation {
            id: r.id,
            params: r.params.clone(),
            op: new_op(r, ws, op, OpKind::RotateProvider, now),
        };
        self.s.deps.providers.begin_rotation(begin).await?;
        Ok(op)
    }

    fn rotation(
        &self,
        r: &ProviderRecord,
        op: OpId,
        secrets: &mut Secrets,
    ) -> Result<ProviderRotation, ApiError> {
        let name = r.name.clone();
        Ok(match self.plan.kind {
            RotationKind::RefreshRotate => ProviderRotation::RefreshRotate {
                credential_key: r.env.credential.first().ok_or(ApiError::Internal)?.clone(),
                name,
                request_id: op,
            },
            RotationKind::RefreshReconfigure => ProviderRotation::RefreshReconfigure {
                refresh: refresh_config(r, secrets)?.ok_or(ApiError::Internal)?,
                name,
                request_id: op,
            },
            _ => ProviderRotation::Static {
                credentials: static_credentials(r, secrets)?,
                name,
                request_id: op,
            },
        })
    }

    async fn agent_of(&self, sandbox: &fort_core::SandboxId) -> String {
        let shown = async {
            let rec = self.s.deps.sandboxes.by_sandbox_id(sandbox).await.ok()??;
            let a = self.s.deps.agents.get(rec.agent_id).await.ok()??;
            Some(format!(
                "{}/{}",
                a.agent.project_name.as_str(),
                a.agent.name.as_str()
            ))
        };
        shown.await.unwrap_or_default()
    }

    /// Each sandbox's outcome, with its agent.
    async fn outcomes(&self, report: &RotationReport) -> Vec<SandboxRotationOutcome> {
        let mut out = Vec::with_capacity(report.sandboxes.len());
        for (id, state) in &report.sandboxes {
            out.push(SandboxRotationOutcome {
                agent: self.agent_of(id).await,
                sandbox_id: id.as_str().to_owned(),
                state: state_text(*state).to_owned(),
            });
        }
        out
    }

    /// ✉ `provider_rotated`.
    fn rotated(
        &self,
        r: &ProviderRecord,
        report: &RotationReport,
        restarted: &[(fort_core::AgentId, String)],
    ) -> EntryBody {
        EntryBody::ProviderRotated(ProviderRotated {
            provider_id: r.id,
            name: r.name.clone(),
            rotation: ledger_kind(self.plan.kind),
            sandboxes: report
                .sandboxes
                .iter()
                .map(|(sandbox_id, state)| SandboxRotation {
                    sandbox_id: sandbox_id.clone(),
                    state: *state,
                })
                .collect(),
            restarted_agents: restarted.iter().map(|(a, _)| *a).collect(),
        })
    }

    /// Step 4 on success.
    async fn success(
        &self,
        op: OpId,
        report: &RotationReport,
        restarted: Vec<(fort_core::AgentId, String)>,
    ) -> Result<RotateProviderResponse, ApiError> {
        let r = self.record();
        let now = self.s.clock.now();
        let row = ProviderRow {
            record: ProviderRecord {
                status: ProviderStatus::Ready {},
                ..r.clone()
            },
            op,
            rotated_at: Some(now),
            rotated_by: Some(self.by.clone()),
            ..self.row.clone()
        };
        let refs = references(&self.s).await?;
        let refs = refs
            .get(&(r.project_id, r.name.clone()))
            .cloned()
            .unwrap_or_default();
        let response = RotateProviderResponse {
            provider: Some(provider(&row, self.project.name.as_str(), refs)?),
            kind: self.plan.kind.into(),
            sandboxes: self.outcomes(report).await,
            restarted_agents: restarted.iter().map(|(_, n)| n.clone()).collect(),
        };
        let body = self.rotated(&r, report, &restarted);
        let settle = Settle {
            id: r.id,
            to: Settled::Rotated {
                by: self.by.clone(),
            },
            op: Some((op, OpOutcome::Succeeded)),
            rec: Some(draft(&self.by, now, body)?),
            request: Some(RequestDone {
                key: self.key.clone(),
                result_json: response_json(&response).to_string(),
                since: RequestBacklog::since(now),
            }),
            at: now,
        };
        self.s.deps.providers.settle(settle).await?;
        Ok(response)
    }

    /// A failure that left the row as it was: the op ends and the row keeps its status. The
    /// request reservation is released only when nothing was sent. Once the gateway was
    /// reached it stays whatever the answer, since even a refusal can follow a write that
    /// applied (the refresh poll after a force-mint, say), so a retry of the same
    /// `request_id` cannot rotate a second time (C1).
    async fn failed(&self, op: OpId, code: &str, e: ApiError, sent: bool) -> ApiError {
        let settle = Settle {
            id: self.row.record.id,
            to: Settled::Status(self.row.record.status.clone()),
            op: Some((op, OpOutcome::Failed(code.to_owned()))),
            rec: None,
            request: None,
            at: self.s.clock.now(),
        };
        if let Err(err) = self.s.deps.providers.settle(settle).await {
            tracing::warn!(op = %op, error = %err, "failed rotation not recorded");
        }
        if !sent {
            self.abandon().await;
        }
        e
    }

    /// A rotation whose intent could not be recorded, so nothing was sent: the op ends and the
    /// reservation is released. A reconfigure has already stored the new parameters, so it
    /// also sets the marker (the next rotation must send the reconfigure, not a refresh).
    async fn unsent(&self, op: OpId, e: ApiError) -> ApiError {
        if self.plan.kind == RotationKind::RefreshReconfigure {
            self.mark(Some((op, OpOutcome::Failed("ledger".to_owned()))))
                .await;
            self.abandon().await;
            e
        } else {
            self.failed(op, "ledger", e, false).await
        }
    }

    /// A reconfigure that failed after it was sent: the sticky marker, and the op ended. The
    /// request reservation stays, since the reconfigure may have applied: a retry of the same
    /// `request_id` must not repeat it (C1).
    async fn interrupted(&self, op: OpId, code: &str, e: ApiError) -> ApiError {
        self.mark(Some((op, OpOutcome::Failed(code.to_owned()))))
            .await;
        e
    }

    /// The sticky `degraded reconfigure_interrupted` marker (with `op` ended in the same
    /// transaction), so the next rotation re-sends the reconfigure. Not recorded: logged, and
    /// the upkeep's recovery of the open op sets it.
    async fn mark(&self, op: Option<(OpId, OpOutcome)>) {
        let r = &self.row.record;
        let now = self.s.clock.now();
        let body = EntryBody::ProviderStatusChanged(ProviderStatusChanged {
            provider_id: r.id,
            name: r.name.clone(),
            from: status_text(&r.status).0.to_owned(),
            to: "degraded".to_owned(),
            recovery: Some(RECONFIGURE_INTERRUPTED.to_owned()),
            failure_code: Some(RECONFIGURE_INTERRUPTED.to_owned()),
        });
        let degraded = ProviderStatus::Degraded {
            recovery: RECONFIGURE_INTERRUPTED.to_owned(),
        };
        let written = match draft(&ActorRef::system(), now, body) {
            Ok(rec) => {
                let settle = Settle {
                    id: r.id,
                    to: Settled::Status(degraded),
                    op,
                    rec: Some(rec),
                    request: None,
                    at: now,
                };
                self.s
                    .deps
                    .providers
                    .settle(settle)
                    .await
                    .map_err(ApiError::from)
            }
            Err(err) => Err(err),
        };
        if let Err(err) = written {
            tracing::warn!(error = %err, "interrupted reconfigure not recorded");
        }
    }
}
