//! The tool-secret RPCs of `ToolService` (design/10 §2.4, §6; M12a2) over `ToolSecrets`. Values
//! are never echoed, logged or returned (API-002, TLH-005): answers carry metadata only, and
//! errors fixed texts. Each put and delete is ledgered on `system` by [`SecretLedger`].

use std::sync::Arc;

use fort_core::ledger::payload::{EntryBody, ToolSecretDeleted, ToolSecretSet};
use fort_core::ledger::{Actor, LedgerDraft, StreamId, ToolsRecord, Via};
use fort_core::toolhost::{SecretMeta, SecretName};
use fort_core::{ActorRef, Clock, OrgId, ProjectId, TimestampMs};
use fort_proto::v1::{
    DeleteToolSecretRequest, DeleteToolSecretResponse, ListToolSecretsRequest,
    ListToolSecretsResponse, PutToolSecretRequest, PutToolSecretResponse,
};
use fort_store::repos::{ApiRequestRepo, ProjectRepo};
use fort_store::types::RequestKey;
use fort_toolhost::relay::ActiveIr;
use fort_toolhost::{SecretError, SecretRecords, ToolSecrets};
use tonic::{Request, Streaming};

use super::tool_requests::{Requests, Reserved};
use super::tool_secret_put::{Put, PutTarget, actor_of, read};
use fort_core::identity::AuthzTarget;

use crate::authz::{ResolvedScope, ScopeLookup, call_context};
use crate::convert::tool_secrets::meta;
use crate::error::ApiError;

/// What the secret RPCs run against; fortd's `wiring::api` (M08i) builds it.
#[derive(Clone)]
pub struct ToolSecretApi {
    secrets: Arc<dyn ToolSecrets>,
    ir: Arc<dyn ActiveIr>,
    projects: Arc<dyn ProjectRepo>,
    org: OrgId,
    /// `PutToolSecret`'s `request_id`s in flight, shared by every router built from these deps.
    requests: Arc<Requests<PutTarget, SecretMeta>>,
    /// Their records from earlier calls, which survive a restart (`api_requests`).
    records: Arc<dyn ApiRequestRepo>,
    /// The 24 h window of those records.
    clock: Arc<dyn Clock>,
}

/// The method `PutToolSecret` records under.
const PUT_METHOD: &str = "fort.v1.ToolService/PutToolSecret";
/// A record answers retries for this long (API-007).
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

impl ToolSecretApi {
    /// The deps, with an empty `request_id` record.
    #[allow(
        clippy::too_many_arguments,
        reason = "each dependency of the three RPCs"
    )]
    pub fn new(
        secrets: Arc<dyn ToolSecrets>,
        ir: Arc<dyn ActiveIr>,
        projects: Arc<dyn ProjectRepo>,
        records: Arc<dyn ApiRequestRepo>,
        clock: Arc<dyn Clock>,
        org: OrgId,
    ) -> Self {
        Self {
            secrets,
            ir,
            projects,
            org,
            requests: Arc::default(),
            records,
            clock,
        }
    }
}

impl std::fmt::Debug for ToolSecretApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolSecretApi")
            .field("org", &self.org)
            .finish_non_exhaustive()
    }
}

/// The production [`SecretRecords`]: `tool_secret_set` and `tool_secret_deleted` on `system`
/// (owner decision on PR #66), the actor taken from the call's `*_by`.
pub struct SecretLedger {
    clock: Arc<dyn Clock>,
}

impl SecretLedger {
    /// Records stamped by `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self { clock }
    }

    fn draft(&self, by: &ActorRef, body: EntryBody) -> Result<ToolsRecord, SecretError> {
        let actor = if let Some(principal_id) = by.principal_id() {
            Actor::Principal {
                principal_id,
                via: Via::Api,
                display: None,
            }
        } else if by.is_system() {
            Actor::System {}
        } else {
            let uid = by
                .as_str()
                .strip_prefix("break-glass:")
                .and_then(|u| u.parse().ok());
            // A plugin or anything else: nothing is written unrecorded.
            Actor::BreakGlass {
                uid: uid.ok_or(SecretError::Store)?,
            }
        };
        let stream = StreamId::new("system").map_err(|_| SecretError::Store)?;
        LedgerDraft::new(stream, self.clock.now(), actor, None, body)
            .map_err(|_| SecretError::Store)
    }
}

impl SecretRecords for SecretLedger {
    fn set(
        &self,
        p: &ProjectId,
        n: &SecretName,
        version: u32,
        by: &ActorRef,
    ) -> Result<ToolsRecord, SecretError> {
        // On `system`, the project is what says whose secret it is (SPA-311, payload version 2).
        let (project_id, name, by_ref) = (*p, n.clone(), by.clone());
        let body = ToolSecretSet {
            project_id,
            name,
            version,
            by: by_ref,
        };
        self.draft(by, EntryBody::ToolSecretSet(body.into()))
    }

    fn deleted(
        &self,
        p: &ProjectId,
        n: &SecretName,
        by: &ActorRef,
    ) -> Result<ToolsRecord, SecretError> {
        let (project_id, name, by_ref) = (*p, n.clone(), by.clone());
        let body = ToolSecretDeleted {
            project_id,
            name,
            by: by_ref,
        };
        self.draft(by, EntryBody::ToolSecretDeleted(body.into()))
    }
}

fn in_use() -> ApiError {
    ApiError::Precondition {
        reason: "secret_in_use",
        message: "the secret is used by a tool server of the active bundle",
    }
}

/// The store's errors as fixed answers: no value and no store text in any of them.
fn error(e: &SecretError) -> ApiError {
    match e {
        SecretError::NotFound => ApiError::NotFound,
        SecretError::InUse(_) => in_use(),
        SecretError::TooLarge => ApiError::TooLarge,
        SecretError::InvalidRegistry => ApiError::invalid(
            "chunk",
            r#"a registry secret is {"server","username","password"}"#,
        ),
        SecretError::NotImplemented { .. } => ApiError::RuntimeUnavailable,
        SecretError::KekUnavailable | SecretError::Decrypt | SecretError::Store => {
            ApiError::StoreBusy
        }
    }
}

fn api(a: Option<&ToolSecretApi>) -> Result<&ToolSecretApi, ApiError> {
    a.ok_or(ApiError::RuntimeUnavailable)
}

/// The project a PROJECT-scoped call was checked on.
fn target<T>(r: &Request<T>) -> Result<(ProjectId, ActorRef), ApiError> {
    let ctx = call_context(r)?;
    let caller = ctx.caller.as_deref().ok_or(ApiError::Internal)?;
    match ctx.scope {
        ResolvedScope::Target(AuthzTarget::Project(p)) => Ok((p, actor_of(caller))),
        _ => Err(ApiError::Internal),
    }
}

/// `ToolService.ListToolSecrets`: metadata only, by name.
pub(crate) async fn list(
    a: Option<&ToolSecretApi>,
    r: Request<ListToolSecretsRequest>,
) -> Result<ListToolSecretsResponse, ApiError> {
    let a = api(a)?;
    let (project, _) = target(&r)?;
    let mut all = a.secrets.list(&project).await.map_err(|e| error(&e))?;
    all.sort_by(|x, y| x.name.as_str().cmp(y.name.as_str()));
    Ok(ListToolSecretsResponse {
        secrets: all.iter().map(meta).collect(),
    })
}

/// `ToolService.PutToolSecret`: a new version; repeats of its `request_id` answer the same.
pub(crate) async fn put(
    deps: Option<&ToolSecretApi>,
    scopes: &dyn ScopeLookup,
    request: Request<Streaming<PutToolSecretRequest>>,
) -> Result<PutToolSecretResponse, ApiError> {
    let deps = api(deps)?;
    let (project, by) = target(&request)?;
    let put = read(request.into_inner(), project, scopes, &*deps.secrets, &by).await?;
    let done = match deps.requests.reserve(put.request_id, put.target.clone()) {
        Reserved::New(done) => done,
        Reserved::Repeat(outcome) => {
            let secret = Some(meta(&outcome.settled().await?));
            return Ok(PutToolSecretResponse { secret });
        }
        Reserved::Mismatch => return Err(ApiError::IdempotencyMismatch),
        Reserved::Full => {
            return Err(ApiError::Precondition {
                reason: "secret_requests_full",
                message: "too many secret writes in the last 24 hours; try again later",
            });
        }
    };
    // Its own task from here: a client that goes away mid-call (during the record lookup or the
    // put) neither stops it nor leaves its id held unsettled.
    let deps = deps.clone();
    let id = put.request_id;
    let write = tokio::spawn(async move {
        // A record from before a restart answers instead of a second write (owner decision on
        // #143); a mismatch or a failed lookup frees the id, since nothing was written.
        if let Some(r) = recorded(&deps, &put).await {
            if r.is_err() {
                deps.requests.forget(&id);
            }
            done.settle(r.clone());
            return r;
        }
        let target = put.target;
        let key = RequestKey {
            request_id: id,
            method: PUT_METHOD,
            fingerprint: target.print,
            key_id: target.key_id.clone(),
        };
        let written = deps
            .secrets
            .put_recorded(
                &target.project,
                &target.name,
                target.kind,
                put.value,
                &by,
                &key,
            )
            .await;
        let settled = written.as_ref().map(Clone::clone).map_err(error);
        // Any failure frees the id. The record commits in the write's own transaction, so a
        // retry finds it if the write landed (a read-back that failed after the commit) and
        // writes once if it did not; holding the error would refuse the retry the error invites.
        if settled.is_err() {
            deps.requests.forget(&id);
        }
        done.settle(settled.clone());
        settled
    });
    let m = write.await.map_err(|_| ApiError::Internal)??;
    Ok(PutToolSecretResponse {
        secret: Some(meta(&m)),
    })
}

/// The record of this `request_id` from an earlier call (before a restart): its result when the
/// payload is the same, `IdempotencyMismatch` when not, `None` when there is none.
async fn recorded(deps: &ToolSecretApi, put: &Put) -> Option<Result<SecretMeta, ApiError>> {
    let since = TimestampMs::from_millis(deps.clock.now().as_millis().saturating_sub(DAY_MS));
    let row = match deps.records.get(&put.request_id, since).await {
        Ok(row) => row?,
        Err(_) => return Some(Err(ApiError::StoreBusy)),
    };
    if row.method != PUT_METHOD {
        return Some(Err(ApiError::IdempotencyMismatch));
    }
    // Made under another KEK (rotated since): the payload cannot be compared, so nothing is
    // written and the client is told why, rather than shown a mismatch.
    if row.key_id != put.target.key_id {
        return Some(Err(ApiError::Precondition {
            reason: "request_unverifiable",
            message: "the tool-secrets key was rotated since this request_id was used; \
                      check ListToolSecrets and send a new request_id",
        }));
    }
    if row.fingerprint != put.target.print {
        return Some(Err(ApiError::IdempotencyMismatch));
    }
    Some(serde_json::from_str(&row.result_json).map_err(|_| ApiError::Internal))
}

/// True if a tool server of the active bundle, in `project`, uses `name`.
async fn used(a: &ToolSecretApi, project: ProjectId, name: &SecretName) -> Result<bool, ApiError> {
    let Some(ir) = a.ir.active_ir() else {
        return Ok(false);
    };
    let Some(p) = a.projects.resolve(&a.org, &project.to_string()).await? else {
        return Ok(false);
    };
    let Some(servers) = ir.projects.get(&p.name).map(|p| &p.tool_servers) else {
        return Ok(false);
    };
    let uses = |t: &fort_core::policy_ir::ToolServerIr| {
        t.registry_auth.as_ref() == Some(name) || t.credentials.iter().any(|c| &c.secret == name)
    };
    Ok(servers.values().any(uses))
}

/// `ToolService.DeleteToolSecret`: refused while a tool server of the active bundle uses it.
pub(crate) async fn delete(
    a: Option<&ToolSecretApi>,
    r: Request<DeleteToolSecretRequest>,
) -> Result<DeleteToolSecretResponse, ApiError> {
    let a = api(a)?;
    let (project, by) = target(&r)?;
    let name = SecretName::new(&r.get_ref().name)
        .map_err(|_| ApiError::invalid("name", "not a valid secret name"))?;
    if used(a, project, &name).await? {
        return Err(in_use());
    }
    a.secrets
        .delete(&project, &name, &by)
        .await
        .map_err(|e| error(&e))?;
    Ok(DeleteToolSecretResponse {})
}
