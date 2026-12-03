//! `DeleteProvider` (design/08 §3.4; PRV-009; M10c C1, C7, C8).
//!
//! Under the apply mutex, the same one `ApplyBundle` commits under: a provider an agent of the
//! active bundle or of a staged apply uses is refused, listing `<project>/<agent>`; otherwise
//! the row becomes `deleting`, which every later commit's re-check refuses. Then, on a task of
//! its own: `DeleteProvider` under a journaled op, and on OpenShell's refusal (still attached)
//! one retry after the detach wait. Gone: the row, `provider_deleted` and the stored `{}` in
//! one transaction, then the profile leaves the catalogue. Not gone: the row stays `deleting`
//! with its profile served, the record says `provider_delete_pending`, and the upkeep's cleanup
//! finishes the delete.

use std::sync::Arc;

use fort_core::ActorRef;
use fort_core::identity::AuthzTarget;
use fort_core::ledger::payload::{EntryBody, ProviderDeleted};
use fort_core::provider::{ProviderName, ProviderStatus};
use fort_core::runtime::{OpId, RuntimeError};
use fort_proto::v1::{DeleteProviderRequest, DeleteProviderResponse};
use fort_store::StoreError;
use fort_store::types::{
    OpOutcome, Project, ProviderRow, RequestDone, RequestKey, Settle, Settled,
};
use serde_json::Value;
use tokio::sync::OwnedMutexGuard;
use tonic::Request;

use super::agent_keyed::{self as keyed, Keyed, STORE_DEADLINE};
use super::apply::{actor_of, lock};
use super::provider::{ProviderApi, draft};
use super::provider_ops::{gateway_delete, recovery_pending, referencing, staged_referencing};
use super::request_backlog::RequestBacklog;
use super::state::Services;
use crate::authz::{ResolvedScope, call_context};
use crate::error::ApiError;

/// `DeleteProvider`'s record method.
pub(super) const DELETE: &str = "fort.v1.ProviderService/DeleteProvider";

/// The stored answer of a delete the gateway has not finished.
const PENDING_JSON: &str = r#"{"delete_pending":true}"#;

/// `UNAVAILABLE provider_delete_pending`: the delete finishes in the background.
pub(super) fn pending() -> ApiError {
    ApiError::Unavailable {
        reason: "provider_delete_pending",
        message: "the provider is being deleted; the delete finishes in the background",
    }
}

fn answer_of(v: &Value) -> Result<DeleteProviderResponse, ApiError> {
    if v.get("delete_pending").and_then(Value::as_bool) == Some(true) {
        return Err(pending());
    }
    Ok(DeleteProviderResponse {})
}

fn stored(r: Result<Option<Value>, Keyed>) -> Result<Option<DeleteProviderResponse>, ApiError> {
    match r {
        Ok(Some(v)) => answer_of(&v).map(Some),
        Ok(None) => Ok(None),
        Err(Keyed::Down) => Err(ApiError::StoreBusy),
        Err(Keyed::Api(e)) => Err(e),
    }
}

/// `DeleteProvider`: see the module doc.
pub(super) async fn delete(
    api: &ProviderApi,
    s: &Arc<Services>,
    r: Request<DeleteProviderRequest>,
) -> Result<DeleteProviderResponse, ApiError> {
    let ctx = call_context(&r)?;
    let ResolvedScope::Target(AuthzTarget::Project(project_id)) = ctx.scope else {
        return Err(ApiError::Internal);
    };
    let by = actor_of(ctx.caller.as_deref().ok_or(ApiError::Internal)?);
    let req = r.into_inner();
    let rid: OpId = req
        .request_id
        .parse()
        .map_err(|_| ApiError::invalid("request_id", "must be a UUID"))?;
    let name = ProviderName::new(req.name.as_str())
        .map_err(|_| ApiError::invalid("name", "not a valid provider name"))?;
    let key = keyed::key(rid, DELETE, &req, |m| m.request_id.clear());
    let guard = api.inner.locks.try_lock(project_id, &name)?;
    let (requests, now) = (&api.inner.requests, s.clock.now());
    if let Some(done) = stored(keyed::lookup(requests, &key, now, STORE_DEADLINE).await)? {
        return Ok(done);
    }
    let row = s.deps.providers.get_by_name(&project_id, &name).await?;
    let row = row.ok_or(ApiError::NotFound)?;
    if row.record.status == (ProviderStatus::Deleting {}) {
        return Err(pending());
    }
    // A `registering` row with the lock free is a crash's leftover: whether the gateway's
    // provider is this registration's is for the upkeep to settle, never for a delete by name.
    if row.record.status == (ProviderStatus::Registering {}) {
        return Err(ApiError::Unavailable {
            reason: "provider_recovery_pending",
            message: "the provider's registration is still being recovered; try again shortly",
        });
    }
    let project = s
        .deps
        .projects
        .resolve(&s.deps.org, &project_id.to_string())
        .await?;
    let project = project.ok_or(ApiError::NotFound)?;
    recovery_pending(api, &row.record, &project.workspace).await?;
    // Admitted before anything durable: once shutdown's drain started, nothing is reserved
    // or written (gate 3 round 3).
    let admitted = s.drain.admit()?;
    if let Some(done) = stored(keyed::reserve(requests, &key, now, STORE_DEADLINE).await)? {
        return Ok(done);
    }
    if let Err(e) = mark_deleting(s, &row, &project).await {
        keyed::abandon(requests, &key).await;
        return Err(e);
    }
    let job = DeleteJob {
        api: api.clone(),
        s: s.clone(),
        key,
        by,
        row,
        project,
        guard,
    };
    admitted.run(job.run()).await
}

/// PRV-009 and `deleting`, under the apply mutex (released before any gateway call).
async fn mark_deleting(s: &Services, row: &ProviderRow, project: &Project) -> Result<(), ApiError> {
    let _apply = lock(s).await?;
    let r = &row.record;
    let mut users: Vec<String> = referencing(s, r.project_id, r.name.as_str())
        .await?
        .into_iter()
        .map(|(_, n)| n)
        .collect();
    users.extend(staged_referencing(s, project.name.as_str(), r.name.as_str()).await?);
    users.sort();
    users.dedup();
    if !users.is_empty() {
        return Err(ApiError::ProviderReferenced(users));
    }
    let deleting = ProviderStatus::Deleting {};
    Ok(s.deps.providers.set_status(&r.id, deleting, None).await?)
}

/// OpenShell refused the delete because a sandbox still has the provider attached.
fn still_attached(e: Option<&RuntimeError>) -> bool {
    matches!(e, Some(RuntimeError::Rejected { reason }) if reason.code == "FAILED_PRECONDITION")
}

/// One delete's gateway calls and its last transaction.
struct DeleteJob {
    api: ProviderApi,
    s: Arc<Services>,
    key: RequestKey,
    by: ActorRef,
    row: ProviderRow,
    project: Project,
    /// C7's lock, held, never read: released when the job ends.
    #[allow(dead_code, reason = "held for its drop")]
    guard: OwnedMutexGuard<()>,
}

impl DeleteJob {
    /// The row stays `deleting` with its profile served, and the record answers retries until
    /// the upkeep's cleanup ends the delete.
    async fn park(&self) -> ApiError {
        let now = self.s.clock.now();
        let settle = Settle {
            id: self.row.record.id,
            to: Settled::Status(ProviderStatus::Deleting {}),
            op: None,
            rec: None,
            request: Some(RequestDone {
                key: self.key.clone(),
                result_json: PENDING_JSON.to_owned(),
                since: RequestBacklog::since(now),
            }),
            at: now,
        };
        match self.s.deps.providers.settle(settle).await {
            Ok(()) => pending(),
            Err(e) => e.into(),
        }
    }

    /// Ends the earlier attempts whose failure was not recorded; `false` when one cannot be.
    async fn close_earlier(&self, earlier: Vec<OpId>) -> bool {
        for old in earlier {
            let failed = OpOutcome::Failed("detach_retry".to_owned());
            let ended = self.api.inner.ops.finish(old, failed, self.s.clock.now());
            if ended.await.is_err() {
                return false;
            }
        }
        true
    }

    /// The last transaction: the row, `provider_deleted`, `op`'s end and the saved answer.
    async fn remove_row(&self, op: OpId) -> Result<(), ApiError> {
        let r = &self.row.record;
        let now = self.s.clock.now();
        let body = EntryBody::ProviderDeleted(ProviderDeleted {
            provider_id: r.id,
            name: r.name.clone(),
        });
        let settle = Settle {
            id: r.id,
            to: Settled::Deleted,
            op: Some((op, OpOutcome::Succeeded)),
            rec: Some(draft(&self.by, now, body)?),
            request: Some(RequestDone {
                key: self.key.clone(),
                result_json: "{}".to_owned(),
                since: RequestBacklog::since(now),
            }),
            at: now,
        };
        match self.s.deps.providers.settle(settle).await {
            Ok(()) => Ok(()),
            // The row is already gone (a project's removal deleted it while the gateway call
            // ran): the delete is done, and its op must still end.
            Err(StoreError::NotFound) => {
                let ended = self.api.inner.ops.finish(op, OpOutcome::Succeeded, now);
                if let Err(e) = ended.await {
                    tracing::warn!(op = %op, error = %e, "provider op not closed");
                }
                keyed::abandon(&self.api.inner.requests, &self.key).await;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn run(self) -> Result<DeleteProviderResponse, ApiError> {
        let (r, ws) = (&self.row.record, &self.project.workspace);
        // Earlier attempts whose failure could not be recorded: they must end before the row
        // goes, since the upkeep finds an op only through its provider row.
        let mut earlier: Vec<OpId> = Vec::new();
        let mut gone = gateway_delete(&self.api, &self.s, r, ws, "api_delete").await;
        if let Err(f) = &gone {
            if let (false, Some(op)) = (f.closed, f.op) {
                earlier.push(op);
            }
            if still_attached(f.error.as_ref()) {
                tokio::time::sleep(self.api.inner.detach_wait).await;
                gone = gateway_delete(&self.api, &self.s, r, ws, "api_delete").await;
            }
        }
        let Ok(op) = gone else {
            // The ops already ended as failed (or stay open with the row for the upkeep).
            return Err(self.park().await);
        };
        if !self.close_earlier(earlier).await {
            return Err(self.park().await);
        }
        self.remove_row(op).await?;
        self.api.inner.catalog.without(&r.profile_id);
        Ok(DeleteProviderResponse {})
    }
}
