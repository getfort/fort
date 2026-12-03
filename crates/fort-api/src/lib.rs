//! The Fort API: tonic services over `fort-proto`, the authz tower layer, and (later) the
//! `doctor --probe` runner (design/06 §2, §3.18; design/16).
//!
//! [`router`] registers every `fort.v1` service behind [`authz::AuthzLayer`] (M08g), which
//! authenticates, decodes and authorises every call before a handler runs; [`server`] serves it
//! on the TLS listener and the admin socket with per-RPC deadlines. Handlers still answer
//! `UNIMPLEMENTED` until the cards that own each service land (M05e, M08h, M10c, M12a2, M16a,
//! M16b); `ToolService`'s tool-server RPCs are M12d's, `LedgerService` is M06g's,
//! `IdentityService` is M07e3's.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod admin_socket;
pub mod authz;
pub mod convert;
mod drain;
pub mod error;
pub mod pagination;
pub mod probe;
pub mod server;
pub mod services;
pub mod watch;

use std::sync::Arc;
use std::time::Duration;

use fort_authn::Authenticator;
use fort_config::DaemonConfig;
use fort_config::daemon::ApiConfig;
use fort_core::Clock;
use fort_core::identity::PermissionCheck;
use fort_core::ledger::DecisionSink;
use fort_proto::v1::agent_service_server::{AgentService, AgentServiceServer};
use fort_proto::v1::approval_service_server::{ApprovalService, ApprovalServiceServer};
use fort_proto::v1::identity_service_server::{IdentityService, IdentityServiceServer};
use fort_proto::v1::ledger_service_server::{LedgerService, LedgerServiceServer};
use fort_proto::v1::local_admin_service_server::{LocalAdminService, LocalAdminServiceServer};
use fort_proto::v1::policy_service_server::{PolicyService, PolicyServiceServer};
use fort_proto::v1::project_service_server::{ProjectService, ProjectServiceServer};
use fort_proto::v1::provider_service_server::{ProviderService, ProviderServiceServer};
use fort_proto::v1::system_service_server::{SystemService, SystemServiceServer};
use fort_proto::v1::tool_service_server::{ToolService, ToolServiceServer};
use tokio::sync::watch as tokio_watch;
use tonic::service::Routes;
use tower::Layer;

pub use drain::Drain;
pub use error::ApiError;
pub use services::agent_feed::AgentEvent;
pub use services::apply::{recover_staged, rehash_desired, rehash_tool_servers};
pub use services::apply_confirm::LocalApplyConfirmService;
pub use services::apply_dns::SystemDns;
pub use services::apply_stepup::ApplyStepUpApi;
pub use services::approval::{ApprovalApi, ApprovalParts};
pub use services::http::{
    ApiMetrics, LEASE_ALLOWANCE_HEADER, MetricsSource, Readiness, ReadyDetails,
};
pub use services::identity::IdentityApi;
pub use services::ledger::LedgerApi;
pub use services::local_admin::LocalAdminApi;
pub use services::local_confirm::LocalConfirmService;
pub use services::provider::{LintState, ProviderApi};
pub use services::provider_catalog::{Catalog, CatalogError};
pub use services::provider_hosts::{HostsDeps, ProviderHosts};
pub use services::provider_lint::{LintLoop, ProfileLinter, ProfileVerdict};
pub use services::provider_upkeep::Upkeep;
pub use services::request_backlog::RequestBacklog;
pub use services::state::{
    ApplyTrigger, ProjectSetListener, RuntimeStatus, RuntimeStatusSource, ServiceDeps,
    ServiceTasks, ServicesHandle,
};
pub use services::tool::{LineSource, ToolApi, ToolLogs, ToolOps};
pub use services::tool_secrets::{SecretLedger, ToolSecretApi};

use authz::denials::DenialLog;
use authz::{AuthzLayer, AuthzService, Entry, ScopeLookup, Shared};
use services::agent::AgentServiceApi;
use services::approval::ApprovalServiceApi;
use services::identity::IdentityServiceApi;
use services::ledger::LedgerServiceApi;
use services::policy::PolicyServiceApi;
use services::project::ProjectServiceApi;
use services::provider::ProviderServiceApi;
use services::state::Services;
use services::system::SystemServiceApi;
use services::tool::ToolServiceApi;

/// `RunProbe`'s server deadline when `[probe] run_timeout_secs` is its default (design/16 §5);
/// [`ApiDeps::new`] takes the configured value.
pub const DEFAULT_PROBE_RUN_TIMEOUT: Duration = Duration::from_mins(4);

/// The largest response of every service but `PolicyService` (design/06 §2.1).
pub const RESPONSE_LIMIT: usize = 4 * 1024 * 1024;

/// What the services run against, built by fortd's `wiring::api`. The service cards add the
/// repositories, sinks and engines their handlers need.
#[derive(Clone)]
pub struct ApiDeps {
    /// `fortd.toml`.
    pub config: Arc<DaemonConfig>,
    /// Resolves callers (design/05 §2.8).
    pub authn: Arc<dyn Authenticator>,
    /// Decides permissions (RBAC-002).
    pub authz: Arc<dyn PermissionCheck>,
    /// Finds the project behind an id.
    pub scopes: Arc<dyn ScopeLookup>,
    /// The time.
    pub clock: Arc<dyn Clock>,
    /// `/readyz`; fortd sends `Ready` after start-up step 13.
    pub readiness: Arc<tokio_watch::Sender<Readiness>>,
    /// The API's metrics.
    pub metrics: Arc<ApiMetrics>,
    /// Other crates' metrics, appended to `/metrics`.
    pub extra_metrics: Vec<Arc<dyn MetricsSource>>,
    /// `RunProbe`'s server deadline (`probe.run_timeout_secs`).
    pub probe_run_timeout: Duration,
    /// Counts and ledgers denials (`api_access_denied`).
    pub denials: Arc<DenialLog>,
    /// `ToolService`'s tool servers (M12d); `None` until fortd's `wiring::api` (M08i) sets it,
    /// and then those RPCs answer `UNAVAILABLE`.
    pub tools: Option<ToolApi>,
    /// The policy, project, agent and system services' shared state (M08h); `None` until
    /// [`ApiDeps::with_services`], and then those RPCs answer `UNIMPLEMENTED` as before.
    services: Option<Arc<Services>>,
    /// `ToolService`'s tool secrets (M12a2); `None` until fortd's `wiring::api` (M08i) sets it,
    /// and then those RPCs answer `UNAVAILABLE`.
    pub tool_secrets: Option<ToolSecretApi>,
    /// `ApprovalService` (M05e); `None` until fortd's `wiring::api` (M08i) sets it, and then
    /// every approval RPC answers `UNAVAILABLE`.
    pub approvals: Option<ApprovalApi>,
    /// The apply step-up challenges (M08h3): with `approvals` set too, [`ApiDeps::with_services`]
    /// builds the `BeginApplyStepUp`, `GetApplyStepUp` and `CancelApplyStepUp` handlers; without
    /// either, those RPCs answer `UNAVAILABLE` and nothing begins.
    pub apply_step_ups: Option<Arc<dyn fort_store::repos::ApplyStepUpRepo>>,
    /// The local accounts (M08h5): with local sign-in on, `BeginApplyStepUp` can name a local
    /// approver and the apply path re-checks that approver at use. `None`: no local approver is
    /// ever valid.
    pub local_accounts: Option<Arc<dyn fort_store::repos::LocalAccountRepo>>,
    apply_step_up: Option<ApplyStepUpApi>,
    /// `LedgerService`'s ledger (M06g); `None` until fortd's `wiring::api` (M08i) sets it, and
    /// then every `LedgerService` RPC answers `UNAVAILABLE`.
    pub ledger: Option<LedgerApi>,
    /// `LocalAdminService` (M25d, root only); `None` unless `auth.local.enabled`, and then every
    /// RPC answers `FAILED_PRECONDITION local_accounts_off` after the root check.
    pub local_admin: Option<LocalAdminApi>,
    /// `IdentityService` (M07e3); `None` until fortd's `wiring::api` (M08i) sets it, and then
    /// every identity RPC answers `UNAVAILABLE`. Once set, `authz` must be its service's
    /// `permission_check()`, so a disabled principal holds nothing at the layer and in the
    /// agent hub (set it before [`ApiDeps::with_services`], which copies `authz`).
    pub identity: Option<IdentityApi>,
    /// What `/readyz` also reports; none by default.
    pub ready_details: ReadyDetails,
    /// `ProviderService` (M10c); `None` until fortd's wiring sets it, and then every provider
    /// RPC answers `UNAVAILABLE`.
    pub providers: Option<ProviderApi>,
    /// Shutdown's drain of the detached mutations and long streams of every router built from
    /// these deps (M08i2): fortd calls [`ServicesHandle::drain_mutations`].
    pub drain: Drain,
}

impl std::fmt::Debug for ApiDeps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiDeps")
            .field("probe_run_timeout", &self.probe_run_timeout)
            .finish_non_exhaustive()
    }
}

impl ApiDeps {
    /// Deps with fresh metrics, readiness `Starting`, and denials ledgered into `sink`.
    #[allow(
        clippy::similar_names,
        reason = "authn and authz are the design's names"
    )]
    pub fn new(
        config: Arc<DaemonConfig>,
        authn: Arc<dyn Authenticator>,
        authz: Arc<dyn PermissionCheck>,
        scopes: Arc<dyn ScopeLookup>,
        sink: Arc<dyn DecisionSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        // The OpenShell version this build pins, from the config fortd runs with (M26a).
        let openshell = format!("v{}", config.openshell.expected_gateway_version);
        let metrics = Arc::new(ApiMetrics::new(
            env!("CARGO_PKG_VERSION"),
            &openshell,
            clock.now(),
        ));
        // `RunProbe`'s server deadline is the run's own budget (design/16 §5).
        let probe_run_timeout = Duration::from_secs(u64::from(config.probe.run_timeout_secs));
        let per_minute = config.api.access_denied_ledger_per_minute;
        let denials = Arc::new(DenialLog::new(
            sink,
            clock.clone(),
            per_minute,
            metrics.clone(),
        ));
        Self {
            config,
            authn,
            authz,
            scopes,
            clock,
            readiness: Arc::new(tokio_watch::channel(Readiness::Starting).0),
            metrics,
            extra_metrics: Vec::new(),
            probe_run_timeout,
            denials,
            tools: None,
            services: None,
            drain: Drain::default(),
            tool_secrets: None,
            approvals: None,
            apply_step_ups: None,
            local_accounts: None,
            apply_step_up: None,
            ledger: None,
            local_admin: None,
            identity: None,
            providers: None,
            ready_details: ReadyDetails::default(),
        }
    }

    /// The deps whose `/readyz` also reports `details` (the reconciler's step allowance).
    #[must_use]
    pub fn with_ready_details(mut self, details: ReadyDetails) -> Self {
        self.ready_details = details;
        self
    }

    /// The deps with the M08h services over `services`. It builds the one shared state, so
    /// every router built from these deps (the TCP listener and the admin socket) shares one
    /// apply mutex, one set of flags, one agent hub and one stats cursor.
    #[must_use]
    pub fn with_services(mut self, services: ServiceDeps) -> Self {
        let shared = Services::new(
            services,
            self.config.clone(),
            self.scopes.clone(),
            self.authz.clone(),
            self.clock.clone(),
            self.metrics.clone(),
            self.readiness.subscribe(),
            self.drain.clone(),
            self.apply_step_ups.clone(),
            self.local_accounts.clone(),
        );
        let shared = Arc::new(shared);
        // The apply step-up shares the approval service's device flow, nonce and begin rate, so
        // it exists only when both are set (set them before this call).
        if let (Some(repo), Some(approvals)) = (&self.apply_step_ups, &self.approvals) {
            self.apply_step_up = Some(ApplyStepUpApi::new(repo.clone(), approvals, shared.clone()));
        }
        self.services = Some(shared);
        self
    }

    /// The apply confirmation backend (M08h5) over the apply step-up API, the challenge provider
    /// and the local session verifier; `None` until [`ApiDeps::with_services`] has built the
    /// apply step-up API (it needs the approvals and the apply repo set first). fortd gives this
    /// backend its own provider, with its own attempt table: sharing the approvals' provider
    /// would free the other backend's still-waiting challenges. Only the login budgets stay
    /// shared, through the one `LocalAuth`.
    pub fn local_apply_confirmation(
        &self,
        provider: Arc<fort_authn::local::LocalChallengeProvider>,
        sessions: Arc<dyn fort_authn::local::LocalSessionVerifier>,
    ) -> Option<Arc<dyn fort_authn::local::LocalApplyConfirmation>> {
        let api = self.apply_step_up.as_ref()?;
        Some(Arc::new(LocalApplyConfirmService::new(
            api, provider, sessions,
        )))
    }

    /// A handle on the shared services, once [`ApiDeps::with_services`] has run.
    pub fn services_handle(&self) -> Option<ServicesHandle> {
        self.services.clone().map(ServicesHandle)
    }
}

/// The served router: every service behind the authz layer. Both the TCP listener and the
/// admin socket serve this (design/06 §2.6).
pub type Router = AuthzService<Routes>;

/// The `fort.v1` services this router registers, by full name.
pub const SERVICES: [&str; 10] = [
    "fort.v1.AgentService",
    "fort.v1.ApprovalService",
    "fort.v1.IdentityService",
    "fort.v1.LedgerService",
    "fort.v1.LocalAdminService",
    "fort.v1.PolicyService",
    "fort.v1.ProjectService",
    "fort.v1.ProviderService",
    "fort.v1.SystemService",
    "fort.v1.ToolService",
];

fn bytes(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// Registers every `fort.v1` service behind [`AuthzLayer`], as `api.listen` and the admin
/// socket serve them.
pub fn router(deps: &ApiDeps) -> Router {
    router_for(deps, Entry::Network)
}

/// The same router for the console's in-process API (CON-009): the same services, layer and
/// checks, which also accept a fort-authn verified local caller (design/18 §3).
pub fn console_router(deps: &ApiDeps) -> Router {
    router_for(deps, Entry::Console)
}

fn router_for(deps: &ApiDeps, entry: Entry) -> Router {
    let services = deps.services.clone();
    let tool = ToolServiceApi::new(
        deps.tools.clone(),
        deps.tool_secrets.clone(),
        deps.scopes.clone(),
        services.clone(),
        deps.drain.clone(),
    );
    let approval = ApprovalServiceApi::new(deps.approvals.clone(), deps.scopes.clone());
    let ledger = LedgerServiceApi::new(deps.ledger.clone(), deps.scopes.clone());
    let identity = IdentityServiceApi::new(
        deps.identity.clone(),
        deps.scopes.clone(),
        deps.services_handle(),
        deps.approvals.clone(),
        deps.denials.clone(),
        deps.drain.clone(),
    );
    let provider = ProviderServiceApi::new(deps.providers.clone(), services.clone());
    let local_admin = services::local_admin::LocalAdminServiceApi::new(
        deps.local_admin.clone(),
        deps.denials.clone(),
    );
    let routes = routes(
        &deps.config.api,
        tool,
        approval,
        ledger,
        identity,
        provider,
        local_admin,
        services,
        deps.apply_step_up.clone(),
    );
    AuthzLayer::new(Arc::new(shared(deps, entry))).layer(routes)
}

/// What the layer checks against, from `deps`.
pub(crate) fn shared(deps: &ApiDeps, entry: Entry) -> Shared {
    let api = &deps.config.api;
    Shared {
        entry,
        authn: deps.authn.clone(),
        authz: deps.authz.clone(),
        scopes: deps.scopes.clone(),
        denials: deps.denials.clone(),
        metrics: deps.metrics.clone(),
        request_limit: bytes(api.max_request_bytes),
        bundle_limit: bytes(api.max_bundle_bytes),
    }
}

/// A generated service server whose message size limits can be set.
pub trait Limited: Sized {
    /// With these decoding (request) and encoding (response) limits.
    #[must_use]
    fn with_limits(self, decode: usize, encode: usize) -> Self;
}

macro_rules! limited {
    ($($server:ident: $svc:ident),* $(,)?) => {$(
        impl<T: $svc> Limited for $server<T> {
            fn with_limits(self, decode: usize, encode: usize) -> Self {
                self.max_decoding_message_size(decode).max_encoding_message_size(encode)
            }
        }
    )*};
}

limited!(
    AgentServiceServer: AgentService,
    ApprovalServiceServer: ApprovalService,
    IdentityServiceServer: IdentityService,
    LedgerServiceServer: LedgerService,
    LocalAdminServiceServer: LocalAdminService,
    PolicyServiceServer: PolicyService,
    ProjectServiceServer: ProjectService,
    ProviderServiceServer: ProviderService,
    SystemServiceServer: SystemService,
    ToolServiceServer: ToolService,
);

/// `server` with the request limit (`api.max_request_bytes`) and the 4 MiB response limit.
pub fn limited<S: Limited>(server: S, api: &ApiConfig) -> S {
    server.with_limits(bytes(api.max_request_bytes), RESPONSE_LIMIT)
}

/// `PolicyService`: requests up to `api.max_bundle_bytes`, and responses up to that + 1 MiB so
/// `GetActiveBundle` can return any accepted bundle's source (owner decision on #105).
pub fn policy_server<T: PolicyService>(svc: T, api: &ApiConfig) -> PolicyServiceServer<T> {
    let bundle = bytes(api.max_bundle_bytes);
    PolicyServiceServer::new(svc).with_limits(bundle, bundle.saturating_add(1024 * 1024))
}

/// Every service, without the authz layer; only [`router`] (and tests) may use it.
#[allow(
    clippy::too_many_arguments,
    reason = "one argument per service the router wires; M08i collapses them into one struct"
)]
fn routes(
    api: &ApiConfig,
    tool: ToolServiceApi,
    approval: ApprovalServiceApi,
    ledger: LedgerServiceApi,
    identity: IdentityServiceApi,
    provider: ProviderServiceApi,
    local_admin: services::local_admin::LocalAdminServiceApi,
    services: Option<Arc<Services>>,
    apply_step_up: Option<ApplyStepUpApi>,
) -> Routes {
    let agent = AgentServiceApi::new(services.clone());
    let policy = PolicyServiceApi::new(services.clone(), apply_step_up);
    let project = ProjectServiceApi::new(services.clone());
    let system = SystemServiceApi::new(services);
    Routes::new(limited(AgentServiceServer::new(agent), api))
        .add_service(limited(ApprovalServiceServer::new(approval), api))
        .add_service(limited(IdentityServiceServer::new(identity), api))
        .add_service(limited(LedgerServiceServer::new(ledger), api))
        .add_service(limited(LocalAdminServiceServer::new(local_admin), api))
        .add_service(policy_server(policy, api))
        .add_service(limited(ProjectServiceServer::new(project), api))
        .add_service(limited(ProviderServiceServer::new(provider), api))
        .add_service(limited(SystemServiceServer::new(system), api))
        .add_service(limited(ToolServiceServer::new(tool), api))
}

#[cfg(test)]
mod lib_tests;
