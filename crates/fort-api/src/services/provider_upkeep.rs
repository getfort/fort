//! Provider upkeep (design/08 §3.1, §3.4, §4; M10c D3, ARC-004): fortd builds and spawns it,
//! the logic lives here. Every pass takes each provider's lock with `try_lock` and skips a
//! provider a write holds until its next pass (C7).
//!
//! - [`Upkeep::recover_at_start`] resolves what a crash left (RTM-006): a `registering` row is
//!   compensated, a `deleting` one deleted again, an open rotation of a refresh-managed
//!   provider treated as a possibly applied reconfigure (its restarts filed under the op's
//!   keys, the sticky marker set), any other open provider op closed as failed;
//! - [`Upkeep::cleanup_pass`] (every 60 s) does that recovery again, so a pass that failed (a
//!   store error, a reconfigure whose restarts could not be filed) is retried; each provider
//!   is read again under its lock, and an `orphaned` row is deleted;
//! - [`Upkeep::status_pass`] (every `status_poll_secs`) records refresh health changes, never
//!   touching a row with the interrupted-reconfigure marker.

use std::sync::Arc;
use std::time::Duration;

use fort_core::ledger::payload::{
    EntryBody, ProviderDeleted, ProviderRegistrationFailed, ProviderStatusChanged,
    RegistrationStage,
};
use fort_core::provider::{ProviderName, ProviderRecord, ProviderStatus, RefreshRecovery};
use fort_core::runtime::{OpId, WorkspaceRef};
use fort_core::{ActorRef, TimestampMs};
use fort_store::types::{
    OpKind, OpOutcome, OpState, ProviderQuery, ProviderRow, RuntimeOp, Settle, Settled,
};
use tokio_util::sync::CancellationToken;

use super::provider::{ProviderApi, draft};
use super::provider_ops::{
    Owner, gateway_delete, owner, owns, referencing, refresh_managed, restart_all,
};
use super::state::{Services, ServicesHandle};
use crate::convert::provider::{RECONFIGURE_INTERRUPTED, status_text};
use crate::error::ApiError;

/// How often the cleanup runs (§3.1).
const CLEANUP_EVERY: Duration = Duration::from_mins(1);

/// How old a project-less delete op is before the sweep may call it stranded.
const STRANDED_AFTER_MS: i64 = 5 * 60 * 1000;

/// The provider upkeep over the provider service's state and M08h's services.
pub struct Upkeep {
    api: ProviderApi,
    s: Arc<Services>,
}

/// Whether the gateway holds a provider a `registering` row made.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Created {
    Yes,
    No,
    Foreign,
}

fn is_provider_op(k: OpKind) -> bool {
    matches!(
        k,
        OpKind::RegisterProvider | OpKind::RotateProvider | OpKind::DeleteProvider
    )
}

fn interrupted(s: &ProviderStatus) -> bool {
    matches!(s, ProviderStatus::Degraded { recovery } if recovery == RECONFIGURE_INTERRUPTED)
}

fn changed(r: &ProviderRecord, to: &ProviderStatus, failure: Option<String>) -> EntryBody {
    let recovery = match to {
        ProviderStatus::Degraded { recovery } => Some(recovery.clone()),
        _ => None,
    };
    EntryBody::ProviderStatusChanged(ProviderStatusChanged {
        provider_id: r.id,
        name: r.name.clone(),
        from: status_text(&r.status).0.to_owned(),
        to: status_text(to).0.to_owned(),
        recovery,
        failure_code: failure,
    })
}

impl Upkeep {
    /// The upkeep of `api` over `services`.
    pub fn new(api: ProviderApi, services: &ServicesHandle) -> Self {
        Self {
            api,
            s: services.0.clone(),
        }
    }

    fn now(&self) -> TimestampMs {
        self.s.clock.now()
    }

    async fn rows(&self) -> Result<Vec<ProviderRow>, ApiError> {
        let q = ProviderQuery {
            org: self.s.deps.org.clone(),
            project: None,
            status: None,
        };
        Ok(self.s.deps.providers.rows(q).await?)
    }

    async fn workspace(&self, r: &ProviderRecord) -> Result<WorkspaceRef, ApiError> {
        let id = r.project_id.to_string();
        let p = self.s.deps.projects.resolve(&self.s.deps.org, &id).await?;
        Ok(p.ok_or(ApiError::NotFound)?.workspace)
    }

    /// One settle transaction; `false` (logged) when it was not written.
    async fn settle(
        &self,
        r: &ProviderRecord,
        to: Settled,
        op: Option<(OpId, OpOutcome)>,
        body: EntryBody,
    ) -> bool {
        let now = self.now();
        let written = match draft(&ActorRef::system(), now, body) {
            Ok(rec) => {
                let settle = Settle {
                    id: r.id,
                    to,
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
            Err(e) => Err(e),
        };
        if let Err(e) = &written {
            tracing::warn!(provider = %r.id, error = %e, "provider upkeep not recorded");
        }
        written.is_ok()
    }

    /// Ends `op`; an error leaves it open (and the provider's row with it, so a later pass
    /// can still find it).
    async fn close(&self, op: OpId, o: OpOutcome) -> Result<(), ApiError> {
        self.api
            .inner
            .ops
            .finish(op, o, self.now())
            .await
            .map_err(|e| {
                tracing::warn!(op = %op, error = %e, "provider op not closed");
                ApiError::from(e)
            })
    }

    /// Deletes `r` at the gateway; gone: the row, `body`, and the profile leaves the catalogue.
    /// Not gone: an `orphaned_from` row (a registration) becomes `orphaned`, a `deleting` one
    /// stays for the next pass.
    async fn delete(&self, r: &ProviderRecord, body: EntryBody, orphaned_from: bool, cause: &str) {
        let Ok(ws) = self.workspace(r).await else {
            return;
        };
        match gateway_delete(&self.api, &self.s, r, &ws, cause).await {
            Ok(op) => {
                let done = Some((op, OpOutcome::Succeeded));
                if self.settle(r, Settled::Deleted, done, body).await {
                    self.api.inner.catalog.without(&r.profile_id);
                } else if matches!(self.current(r).await, Ok(None)) {
                    // The row is already gone (a project's removal deleted it during the
                    // gateway call): the delete is done, and its op must still end.
                    if self.close(op, OpOutcome::Succeeded).await.is_ok() {
                        self.api.inner.catalog.without(&r.profile_id);
                    }
                }
            }
            Err(_) if orphaned_from => {
                let to = ProviderStatus::Orphaned {};
                let body = changed(r, &to, Some("delete_failed".to_owned()));
                self.settle(r, Settled::Status(to), None, body).await;
            }
            Err(_) => {}
        }
    }

    fn compensated(r: &ProviderRecord, code: &str) -> EntryBody {
        EntryBody::ProviderRegistrationFailed(ProviderRegistrationFailed {
            project_id: r.project_id,
            name: r.name.clone(),
            kind: r.kind,
            stage: RegistrationStage::Compensate,
            error_code: code.to_owned(),
        })
    }

    fn deleted(r: &ProviderRecord) -> EntryBody {
        EntryBody::ProviderDeleted(ProviderDeleted {
            provider_id: r.id,
            name: r.name.clone(),
        })
    }

    /// What the gateway holds for a `registering` row. A create journaled as succeeded proves
    /// the provider is this registration's (the row's op pointer is the registration's own op
    /// and never moves, so nothing overwrites that proof); a create never journaled, or
    /// refused because the name was taken, made nothing. Any other journal state (unanswered,
    /// failed, abandoned) proves nothing either way, so the gateway is asked whose the
    /// provider is (its `fort.io/provider-id` label). A failed read is an error: the row stays
    /// and the next pass asks again.
    async fn created(&self, row: &ProviderRow) -> Result<Created, ApiError> {
        let Some(op) = self.api.inner.ops.get(row.op).await? else {
            return Ok(Created::No);
        };
        match op.state {
            OpState::Succeeded => Ok(Created::Yes),
            OpState::Failed if op.last_error == "already_exists" => Ok(Created::No),
            OpState::Issued | OpState::Failed | OpState::Abandoned => {
                let ws = self.workspace(&row.record).await?;
                Ok(match owner(&self.s, &row.record, &ws).await? {
                    Owner::Ours => Created::Yes,
                    Owner::Absent => Created::No,
                    Owner::Foreign => Created::Foreign,
                })
            }
        }
    }

    async fn close_all(&self, ops: &[RuntimeOp]) -> Result<(), ApiError> {
        for o in ops {
            self.close(o.id, OpOutcome::Abandoned).await?;
        }
        Ok(())
    }

    /// Removes `r`'s row and catalogue entry without touching the gateway.
    async fn forget(&self, r: &ProviderRecord, code: &str) {
        let body = Self::compensated(r, code);
        if self.settle(r, Settled::Deleted, None, body).await {
            self.api.inner.catalog.without(&r.profile_id);
        }
    }

    /// A registration a crash left: the gateway provider is deleted only when it is proven
    /// this registration's. One that is not (absent, or a foreign provider of that name) is
    /// left alone, and the row and catalogue entry go. Giving an op up is never evidence, so
    /// a pass that closed the ops and then failed decides the same way on the next.
    async fn undo_registration(
        &self,
        row: &ProviderRow,
        open: &[RuntimeOp],
    ) -> Result<(), ApiError> {
        let r = &row.record;
        let created = self.created(row).await?;
        self.close_all(open).await?;
        match created {
            Created::Yes => {
                self.delete(
                    r,
                    Self::compensated(r, "interrupted"),
                    true,
                    "recovery_registration",
                )
                .await;
            }
            Created::No => self.forget(r, "interrupted").await,
            Created::Foreign => {
                tracing::warn!(
                    provider = %r.id,
                    "interrupted registration: the gateway's provider of that name is not this one's"
                );
                self.forget(r, "interrupted_foreign").await;
            }
        }
        Ok(())
    }

    /// The row of `r` as it is now, read under its lock: a pass lists rows before it holds
    /// any lock, and a write may finish between the list and the lock.
    async fn current(&self, r: &ProviderRecord) -> Result<Option<ProviderRow>, ApiError> {
        let row = self
            .s
            .deps
            .providers
            .get_by_name(&r.project_id, &r.name)
            .await?;
        Ok(row.filter(|row| row.record.id == r.id))
    }

    /// Tends one provider under its lock (skipped while a write holds it): a `registering` row
    /// is compensated, a `deleting` or `orphaned` one deleted again, and the open ops of a
    /// settled row recovered (RTM-006). Everything is read after the lock is taken.
    pub(super) async fn tend(&self, listed: &ProviderRecord) -> Result<(), ApiError> {
        let Ok(_held) = self
            .api
            .inner
            .locks
            .try_lock(listed.project_id, &listed.name)
        else {
            return Ok(());
        };
        let Some(row) = self.current(listed).await? else {
            return Ok(());
        };
        let r = &row.record;
        let ws = self.workspace(r).await?;
        let open: Vec<RuntimeOp> = self
            .api
            .inner
            .ops
            .open_ops()
            .await?
            .into_iter()
            .filter(|o| is_provider_op(o.kind) && owns(r, &ws, o))
            .collect();
        match &r.status {
            ProviderStatus::Registering {} => self.undo_registration(&row, &open).await?,
            ProviderStatus::Deleting {} => {
                // Older ops first: a failure to end one keeps the row, which is the only way
                // a later pass finds them.
                for o in &open {
                    self.close(o.id, OpOutcome::Abandoned).await?;
                }
                self.delete(r, Self::deleted(r), false, "recovery_delete")
                    .await;
            }
            ProviderStatus::Orphaned {} => {
                for o in &open {
                    self.close(o.id, OpOutcome::Abandoned).await?;
                }
                self.delete(
                    r,
                    Self::compensated(r, "interrupted"),
                    false,
                    "recovery_orphaned",
                )
                .await;
            }
            _ => {
                for o in &open {
                    self.recover_op(r, o).await?;
                }
            }
        }
        Ok(())
    }

    /// Tends every provider; a provider that fails is logged and left for the next pass.
    async fn tend_all(&self) -> Result<(), ApiError> {
        let rows = self.rows().await?;
        for row in &rows {
            if let Err(e) = self.tend(&row.record).await {
                tracing::warn!(provider = %row.record.id, error = %e, "provider recovery will retry");
            }
        }
        self.sweep_stranded_ops().await;
        Ok(())
    }

    /// Ends an API provider op no provider row owns any more (a project's removal, which takes
    /// no provider lock, deleted the row while the op ran; or a crash came between): no pass
    /// could find it through a row. That is a register or rotate op of a name no row of its
    /// project holds, or a project-less delete op no row owns. Only an op older than
    /// [`STRANDED_AFTER_MS`] is a candidate, and each is confirmed against the store as it is
    /// now and under the provider's lock (a write holds it for its whole run, however long the
    /// rotation wait, and a provider registered since the pass began has its row by then).
    async fn sweep_stranded_ops(&self) {
        let Ok(open) = self.api.inner.ops.open_ops().await else {
            return;
        };
        let now = self.now().as_millis();
        for o in open {
            let old = now.saturating_sub(o.created_at.as_millis()) >= STRANDED_AFTER_MS;
            let candidate = match o.kind {
                OpKind::RegisterProvider | OpKind::RotateProvider => true,
                // A project's own `DeleteProvider` is fort-reconciler's.
                OpKind::DeleteProvider => o.project_id.is_none(),
                _ => false,
            };
            if old && candidate {
                self.end_if_stranded(&o).await;
            }
        }
    }

    /// Ends `o` when no provider row owns it now, holding the lock of its provider for the
    /// check and the close, so a write that starts after finds the op ended and one that holds
    /// the lock is left alone. An unreadable store is "not stranded".
    async fn end_if_stranded(&self, o: &RuntimeOp) {
        let stranded = if let Some(project) = o.project_id {
            let Ok(name) = ProviderName::new(o.target.as_str()) else {
                return;
            };
            let Ok(_held) = self.api.inner.locks.try_lock(project, &name) else {
                return;
            };
            if !matches!(
                self.s.deps.providers.get_by_name(&project, &name).await,
                Ok(None)
            ) {
                return;
            }
            let _ = self.close(o.id, OpOutcome::Abandoned).await;
            return;
        } else {
            self.unowned_delete(o).await
        };
        if stranded {
            let _ = self.close(o.id, OpOutcome::Abandoned).await;
        }
    }

    /// Whether no current row owns the project-less delete op `o`.
    async fn unowned_delete(&self, o: &RuntimeOp) -> bool {
        let Ok(rows) = self.rows().await else {
            return false;
        };
        for row in rows.iter().filter(|r| r.record.name.as_str() == o.target) {
            match self.workspace(&row.record).await {
                Ok(ws) if !owns(&row.record, &ws, o) => {}
                _ => return false,
            }
        }
        true
    }

    /// See the module doc. A store that cannot be read is the error; per-provider failures are
    /// logged and left for the cleanup passes, which do the same work every minute.
    pub async fn recover_at_start(&self) -> Result<(), ApiError> {
        self.tend_all().await
    }

    /// An open op of a settled row: a refresh-managed rotation may have applied (RTM-006).
    async fn recover_op(&self, r: &ProviderRecord, o: &RuntimeOp) -> Result<(), ApiError> {
        let failed = OpOutcome::Failed("interrupted".to_owned());
        if o.kind != OpKind::RotateProvider || !refresh_managed(r.mode) {
            return self.close(o.id, failed).await;
        }
        let agents = referencing(&self.s, r.project_id, r.name.as_str()).await?;
        let sent = restart_all(&self.s, o.id, &agents).await?;
        let to = ProviderStatus::Degraded {
            recovery: RECONFIGURE_INTERRUPTED.to_owned(),
        };
        let body = changed(r, &to, Some(RECONFIGURE_INTERRUPTED.to_owned()));
        if !sent.deferred.is_empty() {
            // Agents still being created cannot take a restart yet: the op stays open and the
            // next pass files them. The marker is set meanwhile.
            if !interrupted(&r.status) {
                self.settle(r, Settled::Status(to), None, body).await;
            }
            return Ok(());
        }
        self.settle(r, Settled::Status(to), Some((o.id, failed)), body)
            .await;
        Ok(())
    }

    /// Recovery again, as at start: finishes the delete of every `orphaned` and `deleting` row
    /// and the work an interrupted write left open, for each provider no write holds.
    pub async fn cleanup_pass(&self) {
        if let Err(e) = self.tend_all().await {
            tracing::warn!(error = %e, "provider cleanup could not read the store");
        }
    }

    /// Records every refresh-health change of a `ready` or `degraded` row (§4).
    pub async fn status_pass(&self) {
        let Ok(rows) = self.rows().await else {
            return;
        };
        for row in rows {
            let listed = &row.record;
            let Ok(_held) = self
                .api
                .inner
                .locks
                .try_lock(listed.project_id, &listed.name)
            else {
                continue;
            };
            let Ok(Some(row)) = self.current(listed).await else {
                continue;
            };
            let r = &row.record;
            let settled = matches!(
                r.status,
                ProviderStatus::Ready {} | ProviderStatus::Degraded { .. }
            );
            if !settled || interrupted(&r.status) {
                continue;
            }
            let Ok(ws) = self.workspace(r).await else {
                continue;
            };
            let Ok(st) = self.s.deps.runtime.provider_status(&ws, &r.name).await else {
                continue;
            };
            let to = match st.recovery {
                Some(RefreshRecovery::Reauthorize) => "reauthorize",
                Some(RefreshRecovery::FixConfiguration) => "fix_configuration",
                Some(RefreshRecovery::Investigate) => "investigate",
                // A transient failure the gateway retries by itself is not a degradation.
                Some(RefreshRecovery::Retry) | None => "",
            };
            let to = if to.is_empty() {
                ProviderStatus::Ready {}
            } else {
                ProviderStatus::Degraded {
                    recovery: to.to_owned(),
                }
            };
            if to != r.status {
                let body = changed(r, &to, st.failure_code);
                self.settle(r, Settled::Status(to), None, body).await;
            }
        }
    }

    /// [`Self::cleanup_pass`] every 60 s until `cancel`.
    pub async fn cleanup_loop(self: Arc<Self>, cancel: CancellationToken) {
        self.every(
            CLEANUP_EVERY,
            cancel,
            |u| async move { u.cleanup_pass().await },
        )
        .await;
    }

    /// [`Self::status_pass`] every `providers.status_poll_secs` until `cancel`.
    pub async fn status_loop(self: Arc<Self>, cancel: CancellationToken) {
        let every = Duration::from_secs(u64::from(self.s.config.providers.status_poll_secs));
        self.every(every, cancel, |u| async move { u.status_pass().await })
            .await;
    }

    async fn every<F, Fut>(self: Arc<Self>, every: Duration, cancel: CancellationToken, pass: F)
    where
        F: Fn(Arc<Self>) -> Fut,
        Fut: Future<Output = ()>,
    {
        loop {
            tokio::select! {
                () = cancel.cancelled() => return,
                () = tokio::time::sleep(every) => pass(self.clone()).await,
            }
        }
    }
}
