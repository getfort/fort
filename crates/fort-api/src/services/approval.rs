//! `ApprovalService`: approvals and step-up challenges (design/03 §2.7, design/06 §3.15). Lists
//! and watches are filtered to the caller's projects (API-004); arguments are escaped (APR-008)
//! and raw bytes come only on request (APR-017). A decision is taken only by fortd's own poller
//! after the IdP returns tokens: no client call completes one (APR-001); `approval_stepup.rs`.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;

use fort_config::DaemonConfig;
use fort_core::approval::{Approval, ApprovalDecisionRecord};
use fort_core::identity::PermissionCheck;
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::stepup::OidcStepUp;
use fort_core::{AgentId, ApprovalId, Clock, OrgId, PrincipalId};
use fort_proto::v1::approval_service_server::ApprovalService;
use fort_proto::v1::{
    BeginDecisionRequest, BeginDecisionResponse, CancelChallengeRequest, CancelChallengeResponse,
    GetApprovalRequest, GetApprovalResponse, GetChallengeRequest, GetChallengeResponse,
    ListApprovalsRequest, ListApprovalsResponse, WatchApprovalsRequest, WatchApprovalsResponse,
};
use fort_store::repos::{AgentRepo, ApprovalRepo, IdentityRepo, StepUpRepo};
use fort_warden_approvals::ApprovalBook;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tonic::codegen::BoxStream;
use tonic::{Request, Response, Status};

use super::approval_list::LIST_BUDGET;
use super::approval_poller::Pollers;
use super::approval_stepup::{BeginRate, Nonce};
use super::approval_watch::{Watch, pump};
use crate::authz::ScopeLookup;
use crate::convert::approval::{Names, approval};
use crate::convert::common::parse_id;
use crate::error::ApiError;
use crate::{ApiDeps, ApiMetrics};

/// What `ApprovalService` runs against; fortd's `wiring::api` (M08i) builds it.
#[derive(Clone)]
pub struct ApprovalParts {
    /// The org (single in v0).
    pub org: OrgId,
    /// The approval book: prechecks, decisions and the event feed.
    pub book: Arc<ApprovalBook>,
    /// Approvals and their decisions.
    pub approvals: Arc<dyn ApprovalRepo>,
    /// Step-up challenges.
    pub step_ups: Arc<dyn StepUpRepo>,
    /// Agent names.
    pub agents: Arc<dyn AgentRepo>,
    /// Principals: the challenger's OIDC identity, display names.
    pub identity: Arc<dyn IdentityRepo>,
    /// The OIDC device flow (M07c).
    pub oidc: Arc<dyn OidcStepUp>,
    /// `StepUpStarted` for the Slack echo (design/03 §3.7).
    pub notifier: Arc<dyn ApprovalNotifier>,
    /// Where the pollers and the watch pump run; fortd waits on it at shutdown.
    pub tasks: TaskTracker,
    /// fortd's shutdown.
    pub shutdown: CancellationToken,
}

/// The service's shared state: one poller registry, begin-rate record, watch hub and watcher
/// count for every router (the TCP listener and the admin socket) built from these deps.
#[derive(Clone)]
pub struct ApprovalApi {
    pub(crate) inner: Arc<Inner>,
}

pub(crate) struct Inner {
    pub(crate) parts: ApprovalParts,
    pub(crate) config: Arc<DaemonConfig>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) authz: Arc<dyn PermissionCheck>,
    pub(crate) pollers: Pollers,
    pub(crate) rate: BeginRate,
    pub(crate) nonce: Nonce,
    pub(crate) watch: Watch,
    /// The largest `ListApprovals` body (tests lower it).
    pub(crate) list_budget: AtomicUsize,
    /// The begin comments of open local challenges (M25c).
    pub(crate) local_comments: super::approval_local::LocalComments,
}

impl std::fmt::Debug for ApprovalApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalApi")
            .field("org", &self.inner.parts.org)
            .finish_non_exhaustive()
    }
}

impl ApprovalApi {
    /// The service over `parts`, with its watch pump running on `parts.tasks`.
    pub fn new(parts: ApprovalParts, deps: &ApiDeps) -> Self {
        let events = parts.book.subscribe();
        Self::with_events(parts, deps, events, Nonce::system())
    }

    /// [`Self::new`] over an event feed and nonce source of the caller's (tests).
    pub(crate) fn with_events(
        parts: ApprovalParts,
        deps: &ApiDeps,
        events: broadcast::Receiver<ApprovalEvent>,
        nonce: Nonce,
    ) -> Self {
        let api = &deps.config.api;
        let metrics: Arc<ApiMetrics> = deps.metrics.clone();
        let watch = Watch::new(api, &deps.config.approvals, metrics);
        let pollers = Pollers::new(parts.tasks.clone(), parts.shutdown.child_token());
        let inner = Arc::new(Inner {
            parts,
            config: deps.config.clone(),
            clock: deps.clock.clone(),
            authz: deps.authz.clone(),
            pollers,
            rate: BeginRate::default(),
            nonce,
            watch,
            list_budget: AtomicUsize::new(LIST_BUDGET),
            local_comments: super::approval_local::LocalComments::default(),
        });
        let pumped = Arc::clone(&inner);
        inner
            .parts
            .tasks
            .spawn(async move { pump(pumped, events).await });
        Self { inner }
    }

    /// Roles, bindings or principals changed (M07e3): every open `WatchApprovals` ends
    /// retryably and its client resumes from a fresh, re-filtered snapshot.
    pub(crate) fn rescope_watches(&self) {
        self.inner.watch.rescope();
    }

    /// Cancels every poller and waits for them (fortd's shutdown, M08i).
    pub async fn drain(&self) {
        self.inner.pollers.drain().await;
    }
}

/// The names one read has looked up, so a read showing many approvals of the same agent or
/// decider looks each up once. It lives for that read only: the next read looks up afresh.
#[derive(Default)]
pub(crate) struct NameCache {
    agents: HashMap<AgentId, String>,
    principals: HashMap<PrincipalId, Option<String>>,
}

impl Inner {
    /// The names `a` shows: its agent's and its deciders'. A store error refuses.
    pub(crate) async fn names(
        &self,
        a: &Approval,
        decisions: &[ApprovalDecisionRecord],
    ) -> Result<Names, ApiError> {
        self.names_with(a, decisions, &mut NameCache::default())
            .await
    }

    /// [`Inner::names`], reusing and filling `cache`.
    pub(crate) async fn names_with(
        &self,
        a: &Approval,
        decisions: &[ApprovalDecisionRecord],
        cache: &mut NameCache,
    ) -> Result<Names, ApiError> {
        let agent = if let Some(n) = cache.agents.get(&a.agent_id) {
            n.clone()
        } else {
            let row = self.parts.agents.get(a.agent_id).await?;
            let n = row.map(|r| r.agent.name.to_string()).unwrap_or_default();
            cache.agents.insert(a.agent_id, n.clone());
            n
        };
        let mut principals = HashMap::new();
        for p in decisions.iter().filter_map(|d| d.principal_id) {
            let display = if let Some(d) = cache.principals.get(&p) {
                d.clone()
            } else {
                let row = self.parts.identity.get_principal(&p).await?;
                let d = row.map(|r| r.display);
                cache.principals.insert(p, d.clone());
                d
            };
            if let Some(d) = display {
                principals.insert(p, d);
            }
        }
        Ok(Names { agent, principals })
    }

    /// `id` as the API shows it, read now; `None` when it is gone.
    pub(crate) async fn show(
        &self,
        id: ApprovalId,
        raw: bool,
    ) -> Result<Option<fort_proto::v1::Approval>, ApiError> {
        let Some((a, decisions)) = self.parts.approvals.get(id).await? else {
            return Ok(None);
        };
        Ok(Some(self.render(&a, &decisions, raw).await?))
    }

    pub(crate) async fn render(
        &self,
        a: &Approval,
        decisions: &[ApprovalDecisionRecord],
        raw: bool,
    ) -> Result<fort_proto::v1::Approval, ApiError> {
        self.render_with(a, decisions, raw, &mut NameCache::default())
            .await
    }

    /// [`Inner::render`], with the names from `cache`.
    pub(crate) async fn render_with(
        &self,
        a: &Approval,
        decisions: &[ApprovalDecisionRecord],
        raw: bool,
        cache: &mut NameCache,
    ) -> Result<fort_proto::v1::Approval, ApiError> {
        let names = self.names_with(a, decisions, cache).await?;
        let limit = usize::try_from(self.config.approvals.render.api_max_bytes).unwrap_or(16_384);
        Ok(approval(a, decisions, &names, raw, limit))
    }
}

/// The `ApprovalService` handlers.
#[derive(Clone, Default)]
pub struct ApprovalServiceApi {
    api: Option<ApprovalApi>,
    scopes: Option<Arc<dyn ScopeLookup>>,
}

impl std::fmt::Debug for ApprovalServiceApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApprovalServiceApi")
            .field("api", &self.api)
            .finish_non_exhaustive()
    }
}

impl ApprovalServiceApi {
    /// The handlers over `api` (`None`: every RPC answers `UNAVAILABLE`).
    pub(crate) fn new(api: Option<ApprovalApi>, scopes: Arc<dyn ScopeLookup>) -> Self {
        Self {
            api,
            scopes: Some(scopes),
        }
    }

    pub(crate) fn scopes(&self) -> Option<&Arc<dyn ScopeLookup>> {
        self.scopes.as_ref()
    }

    /// The wired service; unwired, it fails closed and says the service is not up.
    pub(crate) fn api(&self) -> Result<&Arc<Inner>, ApiError> {
        self.api
            .as_ref()
            .map(|a| &a.inner)
            .ok_or(ApiError::ShuttingDown)
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one filtered walk of the store's pages"
    )]
    async fn get(&self, r: Request<GetApprovalRequest>) -> Result<GetApprovalResponse, ApiError> {
        let api = self.api()?;
        let req = r.get_ref();
        let id: ApprovalId = parse_id("approval_id", &req.approval_id)?;
        let approval = api.show(id, req.raw).await?.ok_or(ApiError::NotFound)?;
        Ok(GetApprovalResponse {
            approval: Some(approval),
        })
    }
}

#[tonic::async_trait]
impl ApprovalService for ApprovalServiceApi {
    async fn list_approvals(
        &self,
        request: Request<ListApprovalsRequest>,
    ) -> Result<Response<ListApprovalsResponse>, Status> {
        Ok(Response::new(self.list(request).await?))
    }

    async fn get_approval(
        &self,
        request: Request<GetApprovalRequest>,
    ) -> Result<Response<GetApprovalResponse>, Status> {
        Ok(Response::new(self.get(request).await?))
    }

    type WatchApprovalsStream = BoxStream<WatchApprovalsResponse>;

    async fn watch_approvals(
        &self,
        request: Request<WatchApprovalsRequest>,
    ) -> Result<Response<Self::WatchApprovalsStream>, Status> {
        Ok(Response::new(self.watch(request).await?))
    }

    async fn begin_decision(
        &self,
        request: Request<BeginDecisionRequest>,
    ) -> Result<Response<BeginDecisionResponse>, Status> {
        Ok(Response::new(self.begin(request).await?))
    }

    async fn get_challenge(
        &self,
        request: Request<GetChallengeRequest>,
    ) -> Result<Response<GetChallengeResponse>, Status> {
        Ok(Response::new(self.get_challenge(request).await?))
    }

    async fn cancel_challenge(
        &self,
        request: Request<CancelChallengeRequest>,
    ) -> Result<Response<CancelChallengeResponse>, Status> {
        Ok(Response::new(self.cancel_challenge(request).await?))
    }
}
