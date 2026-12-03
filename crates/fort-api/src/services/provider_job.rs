//! `RegisterProvider`'s write (`provider_register`'s steps 1–4 and the undo), on a task of its
//! own (M10c C8): it holds the provider's lock until it ends.

use std::collections::BTreeMap;
use std::sync::Arc;

use fort_core::ActorRef;
use fort_core::ledger::Hash32;
use fort_core::ledger::payload::{
    EntryBody, ProviderRegistered, ProviderRegistrationFailed, ProviderStatusChanged,
    RegistrationStage, RuntimeWrite,
};
use fort_core::provider::{
    ProviderRecord, ProviderRegistration, ProviderRotation, ProviderStatus, RefreshConfig,
    RenderedProfile,
};
use fort_core::runtime::{OpId, RuntimeError};
use fort_proto::v1::RegisterProviderResponse;
use fort_store::StoreError;
use fort_store::types::{
    NewRuntimeOp, OpKind, OpOutcome, Project, ProviderMeta, ProviderRow, RequestDone, RequestKey,
    RuntimeOp, Settle, Settled,
};
use tokio::sync::OwnedMutexGuard;

use super::agent_keyed as keyed;
use super::provider::{ProviderApi, draft, references};
use super::provider_checks::{refresh_config, static_credentials};
use super::provider_collect::Secrets;
use super::provider_ops::{
    Owner, PROVIDER_ID_LABEL, fresh_op, gateway_delete, intent, new_op, owner, owns, refresh_error,
    runtime_error, secs,
};
use super::request_backlog::RequestBacklog;
use super::state::Services;
use crate::convert::provider::{provider, provider_json};
use crate::error::ApiError;

fn store_error(e: StoreError) -> ApiError {
    match e {
        StoreError::Constraint("providers_name" | "providers_profile") => ApiError::AlreadyExists {
            reason: "provider_exists",
        },
        e => e.into(),
    }
}

/// One registration's write, owned by its task (C8); the lock is released when it ends.
pub(super) struct Job {
    pub(super) api: ProviderApi,
    pub(super) s: Arc<Services>,
    pub(super) key: RequestKey,
    pub(super) by: ActorRef,
    pub(super) record: ProviderRecord,
    pub(super) rendered: RenderedProfile,
    pub(super) project: Project,
    /// C7's lock, held, never read: released when the job ends.
    #[allow(dead_code, reason = "held for its drop")]
    pub(super) guard: OwnedMutexGuard<()>,
}

/// Why the write stopped, and how far it got.
enum Failed {
    /// Before any gateway change (or after the gateway refused to create): only the row and the
    /// catalogue entry to remove, and no gateway provider to delete.
    Before(ApiError, &'static str),
    /// The create may have happened: compensate at this stage.
    After(RegistrationStage, ApiError, &'static str),
    /// The create did not answer and the gateway could not be asked whose the provider is:
    /// the row stays `registering`, and the upkeep settles it once it can read the label.
    Unresolved(ApiError, &'static str),
}

impl Job {
    fn op(&self, id: OpId, kind: OpKind) -> NewRuntimeOp {
        new_op(
            &self.record,
            &self.project.workspace,
            id,
            kind,
            self.s.clock.now(),
        )
    }

    fn failed(&self, stage: RegistrationStage, code: &str) -> EntryBody {
        let r = &self.record;
        EntryBody::ProviderRegistrationFailed(ProviderRegistrationFailed {
            project_id: r.project_id,
            name: r.name.clone(),
            kind: r.kind,
            stage,
            error_code: code.to_owned(),
        })
    }

    pub(super) async fn run(
        self,
        mut secrets: Secrets,
    ) -> Result<RegisterProviderResponse, ApiError> {
        let op = match fresh_op() {
            Ok(op) => op,
            Err(e) => {
                keyed::abandon(&self.api.inner.requests, &self.key).await;
                return Err(e);
            }
        };
        let meta = ProviderMeta {
            op,
            created_by: self.by.clone(),
            at: self.s.clock.now(),
        };
        if let Err(e) = self
            .s
            .deps
            .providers
            .register(&self.record, &meta, None)
            .await
        {
            keyed::abandon(&self.api.inner.requests, &self.key).await;
            return Err(store_error(e));
        }
        let last = match self.gateway(op, &mut secrets).await {
            Ok(last) => last,
            Err(f) => {
                drop(secrets);
                return Err(self.undo(f).await);
            }
        };
        drop(secrets);
        self.finish(meta, last).await
    }

    /// Steps 1–3; the op step 4 ends (`None`: every op has ended).
    async fn gateway(&self, op1: OpId, secrets: &mut Secrets) -> Result<Option<OpId>, Failed> {
        let inner = &self.api.inner;
        let cfg = &self.s.config.providers;
        let (r, ws) = (&self.record, &self.project.workspace);
        inner
            .catalog
            .with(self.rendered.clone())
            .map_err(|_| Failed::Before(ApiError::Internal, "internal"))?;
        inner
            .ops
            .issue(self.op(op1, OpKind::RegisterProvider))
            .await
            .map_err(|e| Failed::Before(e.into(), "store"))?;
        // Nothing was sent yet: no gateway provider to undo.
        let before = |e: ApiError, code| Failed::Before(e, code);
        let registration = ProviderRegistration {
            name: r.name.clone(),
            profile_id: r.profile_id.clone(),
            labels: BTreeMap::from([
                (PROVIDER_ID_LABEL.to_owned(), r.id.to_string()),
                ("fort.io/managed".to_owned(), "true".to_owned()),
            ]),
            credentials: static_credentials(r, secrets).map_err(|e| before(e, "internal"))?,
            refresh: None,
            request_id: op1,
        };
        // RTM-011: the create is sent only once its intent is durable; with none, nothing was
        // sent and the registration ends here.
        let intended = intent(
            &self.api,
            &self.s,
            r,
            op1,
            RuntimeWrite::CreateProvider,
            "registration",
        );
        if let Err(e) = intended.await {
            self.end_unsent(op1).await;
            return Err(Failed::Before(e, "ledger"));
        }
        let wait = secs(cfg.register_timeout_secs);
        let created = tokio::time::timeout(
            wait,
            self.s.deps.runtime.register_provider(ws, registration, op1),
        );
        self.answered(created.await, op1, RegistrationStage::Create)
            .await?;
        // The create's success is the one proof that the gateway's provider is this
        // registration's: it is journaled now, and the pointer to it never moves, so recovery
        // can delete the provider only on this evidence.
        let proved = inner
            .ops
            .finish(op1, OpOutcome::Succeeded, self.s.clock.now());
        proved
            .await
            .map_err(|e| Failed::After(RegistrationStage::Create, e.into(), "store"))?;
        let refresh = refresh_config(r, secrets)
            .map_err(|e| Failed::After(RegistrationStage::Create, e, "internal"))?;
        match refresh {
            Some(refresh) => self.refresh(refresh).await.map(Some),
            None => Ok(None),
        }
    }

    /// Ends an op whose call was never sent.
    async fn end_unsent(&self, op: OpId) {
        let failed = OpOutcome::Failed("ledger".to_owned());
        let ended = self.api.inner.ops.finish(op, failed, self.s.clock.now());
        if let Err(e) = ended.await {
            tracing::warn!(op = %op, error = %e, "provider op not closed");
        }
    }

    /// Step 3: op 2 is journaled and `ConfigureProviderRefresh` sent under it. The row keeps
    /// pointing at op 1, the create's evidence.
    async fn refresh(&self, refresh: RefreshConfig) -> Result<OpId, Failed> {
        let inner = &self.api.inner;
        let cfg = &self.s.config.providers;
        let (r, ws) = (&self.record, &self.project.workspace);
        let stage = |e: ApiError, code| Failed::After(RegistrationStage::Refresh, e, code);
        let op2 = fresh_op().map_err(|e| stage(e, "internal"))?;
        inner
            .ops
            .issue(self.op(op2, OpKind::RotateProvider))
            .await
            .map_err(|e| stage(e.into(), "store"))?;
        let rotation = ProviderRotation::RefreshReconfigure {
            name: r.name.clone(),
            refresh,
            request_id: op2,
        };
        // RTM-011: as for the create. The provider exists by now, so a refusal compensates.
        let intended = intent(
            &self.api,
            &self.s,
            r,
            op2,
            RuntimeWrite::RotateProvider,
            "registration_refresh",
        );
        if let Err(e) = intended.await {
            self.end_unsent(op2).await;
            return Err(stage(e, "ledger"));
        }
        let wait = secs(cfg.register_timeout_secs) + secs(cfg.refresh_ready_timeout_secs);
        let configured =
            tokio::time::timeout(wait, self.s.deps.runtime.rotate_provider(ws, rotation, op2));
        self.answered(configured.await, op2, RegistrationStage::Refresh)
            .await?;
        Ok(op2)
    }

    /// A gateway call's answer: an error or a timeout ends `op` as failed.
    async fn answered<T>(
        &self,
        got: Result<Result<T, RuntimeError>, tokio::time::error::Elapsed>,
        op: OpId,
        stage: RegistrationStage,
    ) -> Result<(), Failed> {
        let (err, code) = match got {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(e)) => runtime_error(&e),
            Err(_) => (ApiError::RuntimeUnavailable, "timeout"),
        };
        // A create refused because the name is taken made nothing: the provider is someone
        // else's and is never deleted. Any other create failure (no answer, say) may have
        // committed, so the gateway is asked whose the provider is.
        let created_nothing = stage == RegistrationStage::Create && code == "already_exists";
        let failed = OpOutcome::Failed(code.to_owned());
        if let Err(e) = self
            .api
            .inner
            .ops
            .finish(op, failed, self.s.clock.now())
            .await
        {
            tracing::warn!(op = %op, error = %e, "provider op not closed");
        }
        if created_nothing {
            return Err(Failed::Before(err, code));
        }
        if stage == RegistrationStage::Create {
            return Err(self.create_unanswered(err, code).await);
        }
        Err(Failed::After(stage, refresh_error(code, err), code))
    }

    /// A create that failed without a refusal: the provider is deleted only when its
    /// `fort.io/provider-id` label is this row's; absent or foreign, only our row goes; when
    /// the label cannot be read, the row stays for the upkeep.
    async fn create_unanswered(&self, err: ApiError, code: &'static str) -> Failed {
        let ws = &self.project.workspace;
        match owner(&self.s, &self.record, ws).await {
            Ok(Owner::Ours) => Failed::After(RegistrationStage::Create, err, code),
            Ok(Owner::Absent | Owner::Foreign) => Failed::Before(err, code),
            Err(_) => Failed::Unresolved(err, code),
        }
    }

    /// Step 4.
    async fn finish(
        &self,
        meta: ProviderMeta,
        last: Option<OpId>,
    ) -> Result<RegisterProviderResponse, ApiError> {
        let r = &self.record;
        let row = ProviderRow {
            record: ProviderRecord {
                status: ProviderStatus::Ready {},
                ..r.clone()
            },
            op: meta.op,
            created_at: meta.at,
            created_by: meta.created_by,
            rotated_at: None,
            rotated_by: None,
        };
        let refs = match references(&self.s).await {
            Ok(mut m) => m
                .remove(&(r.project_id, r.name.clone()))
                .unwrap_or_default(),
            Err(e) => {
                tracing::debug!(error = %e, "provider references not read");
                Vec::new()
            }
        };
        let shown = provider(&row, self.project.name.as_str(), refs)?;
        let now = self.s.clock.now();
        let body = EntryBody::ProviderRegistered(ProviderRegistered {
            provider_id: r.id,
            project_id: r.project_id,
            name: r.name.clone(),
            kind: r.kind,
            mode: r.mode,
            profile_id: r.profile_id.clone(),
            profile_sha256: Hash32::from_bytes(r.profile_sha256),
            template_version: r.template_version,
            credential_env: r.env.credential.clone(),
            config_env: r.env.plain.clone(),
            params: r.params.clone(),
        });
        let settle = Settle {
            id: r.id,
            to: Settled::Status(ProviderStatus::Ready {}),
            op: last.map(|op| (op, OpOutcome::Succeeded)),
            rec: Some(draft(&self.by, now, body)?),
            request: Some(RequestDone {
                key: self.key.clone(),
                result_json: provider_json(&shown).to_string(),
                since: RequestBacklog::since(now),
            }),
            at: now,
        };
        // A failure here leaves the op and the reservation open, as a crash would: recovery
        // resolves the provider, and a retry gets "outcome unknown" (C1).
        self.s.deps.providers.settle(settle).await?;
        Ok(RegisterProviderResponse {
            provider: Some(shown),
        })
    }

    /// What undoing `f` writes: the row's end, the op's, the record, and the client's error.
    async fn plan(&self, f: Failed) -> (Settled, Option<(OpId, OpOutcome)>, EntryBody, ApiError) {
        let r = &self.record;
        let (stage, err, code) = match f {
            Failed::Before(err, code) => {
                let rec = self.failed(RegistrationStage::Create, code);
                return (Settled::Deleted, None, rec, err);
            }
            Failed::After(stage, err, code) => (stage, err, code),
            // `undo` answers an unresolved create before it plans anything.
            Failed::Unresolved(err, _) => {
                return (
                    Settled::Status(ProviderStatus::Registering {}),
                    None,
                    self.failed(RegistrationStage::Create, "unresolved"),
                    err,
                );
            }
        };
        let compensated = self.compensate().await.ok();
        // The registration's own ops must end before the row goes: the upkeep finds an op only
        // through its provider row. When one cannot be ended the row stays `orphaned`, and
        // the upkeep ends it and removes the row.
        if let Some(op) = compensated
            && self.registration_ops_ended().await
        {
            let done = Some((op, OpOutcome::Succeeded));
            return (Settled::Deleted, done, self.failed(stage, code), err);
        }
        let body = EntryBody::ProviderStatusChanged(ProviderStatusChanged {
            provider_id: r.id,
            name: r.name.clone(),
            from: "registering".to_owned(),
            to: "orphaned".to_owned(),
            recovery: None,
            failure_code: Some(code.to_owned()),
        });
        let done = compensated.map(|op| (op, OpOutcome::Succeeded));
        (
            Settled::Status(ProviderStatus::Orphaned {}),
            done,
            body,
            err,
        )
    }

    /// Ends this registration's still-open ops (a create or refresh whose end was not
    /// recorded); `false` when one cannot be read or ended.
    async fn registration_ops_ended(&self) -> bool {
        let ws = &self.project.workspace;
        let ops = &self.api.inner.ops;
        let Ok(open) = ops.open_ops().await else {
            return false;
        };
        let mine = |o: &&RuntimeOp| {
            matches!(o.kind, OpKind::RegisterProvider | OpKind::RotateProvider)
                && owns(&self.record, ws, o)
        };
        for o in open.iter().filter(mine) {
            let failed = OpOutcome::Failed("compensated".to_owned());
            if ops.finish(o.id, failed, self.s.clock.now()).await.is_err() {
                return false;
            }
        }
        true
    }

    /// Undoes what `f` left and abandons the record; the client gets `f`'s error.
    async fn undo(&self, f: Failed) -> ApiError {
        let err = match f {
            Failed::Unresolved(err, code) => {
                tracing::warn!(
                    provider = %self.record.id,
                    code,
                    "registration left for the upkeep: the gateway's provider could not be identified"
                );
                err
            }
            f => {
                let (to, op, body, err) = self.plan(f).await;
                self.record_undo(to, op, body).await;
                err
            }
        };
        keyed::abandon(&self.api.inner.requests, &self.key).await;
        err
    }

    /// Writes the row's end, the op's and the record of an undone registration.
    async fn record_undo(&self, to: Settled, op: Option<(OpId, OpOutcome)>, body: EntryBody) {
        let r = &self.record;
        let deleted = to == Settled::Deleted;
        let now = self.s.clock.now();
        // An orphaned row is fortd's own observation; a removed one ends the caller's request.
        let by = if deleted {
            self.by.clone()
        } else {
            ActorRef::system()
        };
        let written = match draft(&by, now, body) {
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
        match written {
            // The gateway has no such provider: its profile is no longer served.
            Ok(()) if deleted => self.api.inner.catalog.without(&r.profile_id),
            Ok(()) => {}
            Err(e) => {
                tracing::warn!(provider = %r.id, error = %e, "failed registration not recorded");
            }
        }
    }

    /// Deletes the gateway's provider under its own op: `Ok(op)` once gone. Not gone, the op
    /// (if journaled) has already ended as failed, so the orphaned row ends none.
    async fn compensate(&self) -> Result<OpId, Option<OpId>> {
        let ws = &self.project.workspace;
        gateway_delete(
            &self.api,
            &self.s,
            &self.record,
            ws,
            "registration_compensation",
        )
        .await
        .map_err(|_| None)
    }
}
