//! `ProviderService`: model providers (design/08 §2.3, M10c). Lists are filtered to the caller's
//! projects (API-004) and no response carries a secret (API-002). Register, rotate and delete
//! are `provider_register`, `provider_rotate` and `provider_delete`. With no [`ProviderApi`] every RPC
//! answers `UNAVAILABLE`, never success or an empty list.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use fort_core::identity::{AuthzTarget, ProjectSet};
use fort_core::ledger::DurableSink;
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{Actor, LedgerDraft, StreamId, SystemRecord, Via};
use fort_core::policy_ir::AgentIr;
use fort_core::provider::ProviderName;
use fort_core::{ActorRef, ProjectId, TimestampMs};
use fort_proto::v1::provider_service_server::ProviderService;
use fort_proto::v1::{
    DeleteProviderRequest, DeleteProviderResponse, GetProviderRequest, GetProviderResponse,
    ListProvidersRequest, ListProvidersResponse, RegisterProviderRequest, RegisterProviderResponse,
    RotateProviderRequest, RotateProviderResponse,
};
use fort_store::repos::RuntimeOpRepo;
use fort_store::types::{Desired, ProviderQuery, ProviderRow};
use prost::Message as _;
use tokio::sync::{Mutex, OwnedMutexGuard, watch};
use tonic::{Request, Response, Status, Streaming};

use super::provider_catalog::Catalog;
use super::request_backlog::RequestBacklog;
use super::state::Services;
use crate::authz::{ResolvedScope, call_context, decode::fingerprint};
use crate::convert::provider::provider;
use crate::error::ApiError;
use crate::pagination::{PageCursor, page_size_u32};

const LIST: &str = "/fort.v1.ProviderService/ListProviders";
/// How long a delete OpenShell refused waits for the detach before its one retry (§3.4).
const DETACH_WAIT: Duration = Duration::from_mins(1);
/// `ListProviders`' largest page (design/08 §2.3).
const MAX_PAGE: u32 = 500;

/// The gateway's verdict on the served profiles (M10c C5), set by the upkeep's lint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LintState {
    /// The gateway has not answered yet: provider writes answer `UNAVAILABLE`.
    Unknown,
    /// The gateway accepts the catalogue.
    Ready {
        /// `supports_stable_placeholder`: without it, API-key kinds are refused.
        stable_placeholder: bool,
    },
    /// The gateway rejected these served profile ids: provider writes are refused.
    Rejected {
        /// The profile ids.
        ids: Vec<String>,
    },
}

/// One lock per provider.
type Locks = HashMap<(ProjectId, ProviderName), Arc<Mutex<()>>>;

/// One write at a time per provider (M10c C7): `try_lock` or `ABORTED provider_busy`.
#[derive(Default)]
pub(crate) struct ProviderLocks(std::sync::Mutex<Locks>);

impl ProviderLocks {
    /// The provider's lock, or `ProviderBusy` while another write holds it. Unheld entries are
    /// dropped on the way, so the map stays as small as the writes in flight.
    pub(crate) fn try_lock(
        &self,
        project: ProjectId,
        name: &ProviderName,
    ) -> Result<OwnedMutexGuard<()>, ApiError> {
        let mut map = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        map.retain(|_, m| Arc::strong_count(m) > 1);
        let lock = map.entry((project, name.clone())).or_default().clone();
        lock.try_lock_owned().map_err(|_| ApiError::ProviderBusy)
    }
}

/// What `ProviderService` runs against besides M08h's services; fortd's wiring builds it.
#[derive(Clone)]
pub struct ProviderApi {
    pub(crate) inner: Arc<ProviderInner>,
}

pub(crate) struct ProviderInner {
    /// The served profile catalogue.
    pub(crate) catalog: Arc<Catalog>,
    /// The gateway's lint verdict (C5).
    pub(crate) lint: watch::Receiver<LintState>,
    /// The op journal (RTM-006).
    pub(crate) ops: Arc<dyn RuntimeOpRepo>,
    /// The request records (API-007), the backlog M08h2 uses.
    pub(crate) requests: Arc<RequestBacklog>,
    /// C7's per-provider locks.
    pub(crate) locks: ProviderLocks,
    /// How long a refused delete waits for the reconciler to detach (§3.4, 60 s).
    pub(crate) detach_wait: Duration,
    /// The ledger's waiting writer: a gateway delete's intent is durable before the call
    /// (RTM-011).
    pub(crate) sink: Arc<dyn DurableSink>,
    /// `[ledger]`'s durable write timeout, for each intent.
    pub(crate) durable_timeout: Duration,
}

impl std::fmt::Debug for ProviderApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderApi").finish_non_exhaustive()
    }
}

impl ProviderApi {
    /// The service over the catalogue, the lint verdict, the op journal and the request records.
    pub fn new(
        catalog: Arc<Catalog>,
        lint: watch::Receiver<LintState>,
        ops: Arc<dyn RuntimeOpRepo>,
        requests: Arc<RequestBacklog>,
        sink: Arc<dyn DurableSink>,
        durable_timeout: Duration,
    ) -> Self {
        let inner = ProviderInner {
            catalog,
            lint,
            ops,
            requests,
            locks: ProviderLocks::default(),
            detach_wait: DETACH_WAIT,
            sink,
            durable_timeout,
        };
        Self {
            inner: Arc::new(inner),
        }
    }

    /// [`Self::new`] with another detach wait (tests).
    #[must_use]
    pub fn with_detach_wait(self, wait: Duration) -> Self {
        let i = &self.inner;
        let inner = ProviderInner {
            catalog: i.catalog.clone(),
            lint: i.lint.clone(),
            ops: i.ops.clone(),
            requests: i.requests.clone(),
            locks: ProviderLocks::default(),
            detach_wait: wait,
            sink: i.sink.clone(),
            durable_timeout: i.durable_timeout,
        };
        Self {
            inner: Arc::new(inner),
        }
    }
}

/// A `system` record by `by` at `at`; an actor that is neither a principal, fortd nor
/// break-glass writes nothing (fail closed).
pub(super) fn draft(
    by: &ActorRef,
    at: TimestampMs,
    body: EntryBody,
) -> Result<SystemRecord, ApiError> {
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
        Actor::BreakGlass {
            uid: uid.ok_or(ApiError::Internal)?,
        }
    };
    let stream = StreamId::new("system").map_err(|_| ApiError::Internal)?;
    LedgerDraft::new(stream, at, actor, None, body).map_err(|_| ApiError::Internal)
}

/// `<project>/<agent>` of every agent of the active bundle whose intent names each provider, by
/// `(project, provider)`. A spec that does not decode names nothing here (it is logged).
pub(super) async fn references(
    s: &Services,
) -> Result<BTreeMap<(ProjectId, ProviderName), Vec<String>>, ApiError> {
    let mut out: BTreeMap<_, Vec<String>> = BTreeMap::new();
    for a in s.deps.agents.desired_all().await? {
        if a.desired != Desired::Present {
            continue;
        }
        let Ok(ir) = serde_json::from_str::<AgentIr>(&a.spec_json) else {
            tracing::warn!(agent = %a.agent.id, "agent spec does not decode");
            continue;
        };
        let shown = format!(
            "{}/{}",
            a.agent.project_name.as_str(),
            a.agent.name.as_str()
        );
        for p in ir.runtime.providers {
            out.entry((a.agent.project_id, p))
                .or_default()
                .push(shown.clone());
        }
    }
    for v in out.values_mut() {
        v.sort();
    }
    Ok(out)
}

/// The `ProviderService` handlers.
#[derive(Clone, Debug, Default)]
pub struct ProviderServiceApi {
    api: Option<ProviderApi>,
    services: Option<Arc<Services>>,
}

impl ProviderServiceApi {
    /// The handlers over `api` and M08h's `services`; either missing answers `UNAVAILABLE`.
    pub(crate) fn new(api: Option<ProviderApi>, services: Option<Arc<Services>>) -> Self {
        Self { api, services }
    }

    fn parts(&self) -> Result<(&ProviderApi, &Arc<Services>), ApiError> {
        match (&self.api, &self.services) {
            (Some(a), Some(s)) => Ok((a, s)),
            _ => Err(ApiError::RuntimeUnavailable),
        }
    }
}

/// A project's name; a project no longer live is `NOT_FOUND`.
async fn project_name(s: &Services, p: ProjectId) -> Result<String, ApiError> {
    let project = s.deps.projects.resolve(&s.deps.org, &p.to_string()).await?;
    Ok(project.ok_or(ApiError::NotFound)?.name.as_str().to_owned())
}

/// The rows `set` may see, in the store's order (project name, name), with their project names.
async fn visible(
    s: &Services,
    set: &ProjectSet,
    filter: &str,
) -> Result<Vec<(String, ProviderRow)>, ApiError> {
    let project = if filter.is_empty() {
        None
    } else {
        let p = s.scopes.project(filter).await?.ok_or(ApiError::NotFound)?;
        // The name may name another project since the layer checked it (re-created).
        if !set.contains(&p) {
            return Err(ApiError::Forbidden(Vec::new()));
        }
        Some(p)
    };
    let q = ProviderQuery {
        org: s.deps.org.clone(),
        project,
        status: None,
    };
    let mut names: HashMap<ProjectId, Option<String>> = HashMap::new();
    let mut out = Vec::new();
    for row in s.deps.providers.rows(q).await? {
        let p = row.record.project_id;
        if !set.contains(&p) {
            continue;
        }
        if let Entry::Vacant(slot) = names.entry(p) {
            let found = s.deps.projects.resolve(&s.deps.org, &p.to_string()).await?;
            slot.insert(found.map(|f| f.name.as_str().to_owned()));
        }
        // A provider of a project that is no longer live is not listed.
        if let Some(Some(name)) = names.get(&p) {
            out.push((name.clone(), row));
        }
    }
    Ok(out)
}

async fn list(
    s: &Services,
    r: Request<ListProvidersRequest>,
) -> Result<ListProvidersResponse, ApiError> {
    let ResolvedScope::List(set) = &call_context(&r)?.scope else {
        return Err(ApiError::Internal);
    };
    let req = r.get_ref();
    let size = usize::try_from(page_size_u32(req.page_size, MAX_PAGE)).unwrap_or(usize::MAX);
    let fp = fingerprint("fort.v1.ListProvidersRequest", &req.encode_to_vec())?;
    let after = match PageCursor::decode(&req.page_token, LIST, fp)? {
        None => None,
        Some(last) => {
            let (p, n) = last.split_once('/').ok_or(ApiError::PageTokenInvalid)?;
            Some((p.to_owned(), n.to_owned()))
        }
    };
    let rows = visible(s, set, &req.project).await?;
    let key = |(p, row): &(String, ProviderRow)| (p.clone(), row.record.name.as_str().to_owned());
    let mut rest = rows
        .iter()
        .filter(|r| after.as_ref().is_none_or(|a| key(r) > *a));
    let page: Vec<_> = rest.by_ref().take(size).collect();
    let more = rest.next().is_some();
    let refs = references(s).await?;
    let mut providers = Vec::with_capacity(page.len());
    for (p, row) in &page {
        let by = refs.get(&(row.record.project_id, row.record.name.clone()));
        providers.push(provider(row, p, by.cloned().unwrap_or_default())?);
    }
    let next_page_token = match page.last() {
        Some(last) if more => {
            let (p, n) = key(last);
            PageCursor {
                method: LIST.to_owned(),
                fingerprint: fp,
                last_key: format!("{p}/{n}"),
            }
            .encode()
        }
        _ => String::new(),
    };
    Ok(ListProvidersResponse {
        providers,
        next_page_token,
    })
}

async fn get(
    s: &Services,
    r: Request<GetProviderRequest>,
) -> Result<GetProviderResponse, ApiError> {
    let ResolvedScope::Target(AuthzTarget::Project(project)) = call_context(&r)?.scope else {
        return Err(ApiError::Internal);
    };
    let name = ProviderName::new(&r.get_ref().name)
        .map_err(|_| ApiError::invalid("name", "not a valid provider name"))?;
    let row = s.deps.providers.get_by_name(&project, &name).await?;
    let row = row.ok_or(ApiError::NotFound)?;
    let shown = project_name(s, project).await?;
    let refs = references(s)
        .await?
        .remove(&(project, name))
        .unwrap_or_default();
    Ok(GetProviderResponse {
        provider: Some(provider(&row, &shown, refs)?),
    })
}

#[tonic::async_trait]
impl ProviderService for ProviderServiceApi {
    async fn list_providers(
        &self,
        request: Request<ListProvidersRequest>,
    ) -> Result<Response<ListProvidersResponse>, Status> {
        let (_, s) = self.parts()?;
        Ok(Response::new(list(s, request).await?))
    }

    async fn get_provider(
        &self,
        request: Request<GetProviderRequest>,
    ) -> Result<Response<GetProviderResponse>, Status> {
        let (_, s) = self.parts()?;
        Ok(Response::new(get(s, request).await?))
    }

    async fn register_provider(
        &self,
        request: Request<Streaming<RegisterProviderRequest>>,
    ) -> Result<Response<RegisterProviderResponse>, Status> {
        let (api, s) = self.parts()?;
        let done = super::provider_register::register(api, s, request).await?;
        Ok(Response::new(done))
    }

    async fn rotate_provider(
        &self,
        request: Request<Streaming<RotateProviderRequest>>,
    ) -> Result<Response<RotateProviderResponse>, Status> {
        let (api, s) = self.parts()?;
        let done = super::provider_rotate::rotate(api, s, request).await?;
        Ok(Response::new(done))
    }

    async fn delete_provider(
        &self,
        request: Request<DeleteProviderRequest>,
    ) -> Result<Response<DeleteProviderResponse>, Status> {
        let (api, s) = self.parts()?;
        let done = super::provider_delete::delete(api, s, request).await?;
        Ok(Response::new(done))
    }
}

#[cfg(test)]
#[path = "provider_tests.rs"]
pub(super) mod tests;
