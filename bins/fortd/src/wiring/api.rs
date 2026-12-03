//! The API (design/05, design/06 §3.2 steps 7, 8b and 11; M08i2): sign-in and identity first
//! (step 7, nothing served), then `ApiDeps` with its services once the book, `Stops` and the
//! gate exist (step 8b), then the API, admin and metrics listeners (step 11), which serve only
//! after the serve barrier.

use std::sync::Arc;

use fort_authn::tokens::{LocalTokens, Pepper, PepperState};
use fort_authn::{AdminPeers, Authenticators, FailureLimiter, SlackLinks};
use fort_authn::{OidcAuthenticator, OidcDeviceFlow, OidcSettings};
use fort_authz::service::{AuthnCaches, IdentityDeps};
use fort_authz::{Authorizer, IdentityService};
use fort_config::DaemonConfig;
use fort_core::OrgId;
use fort_core::clock::Clock;
use fort_core::identity::PermissionCheck;
use fort_core::ledger::DurableSink;
use fort_store::repos::{IdentityRepo, LedgerOutboxRepo};
use fort_store::sqlite::SqliteStore;
use fort_warden_policy::PolicyEngine;
use tokio::task::JoinHandle;
use tokio_util::task::TaskTracker;

use super::WiringError;
use crate::startup::StartFailure;

/// Sign-in and identity, built at step 7, before the book.
pub(crate) struct IdentityParts {
    /// The authenticator chain: OIDC, tokens, the admin socket's peers.
    pub(crate) authn: Arc<Authenticators>,
    /// The admin socket's peer check (one `Arc`, shared with `authn`).
    pub(crate) admin: Arc<AdminPeers>,
    /// The identity service; `permission_check()` feeds the book and `ApiDeps.authz`.
    pub(crate) service: Arc<IdentityService>,
    /// The step-up device flow for the approval service.
    pub(crate) step_up: Arc<OidcDeviceFlow>,
    /// The issuers' key-refresh tasks, aborted at shutdown step 5.
    pub(crate) refresh: Vec<JoinHandle<()>>,
    /// The resolved issuer settings, with the console audience when the console is on.
    pub(crate) oidc: OidcSettings,
    /// The Slack links, one instance for the identity service and Slack: its link codes live
    /// in memory, so a code `BeginSlackLink` issued is the one a Slack press completes.
    pub(crate) slack: Arc<SlackLinks>,
    /// Local sign-in, when `auth.local.enabled` (design/18).
    pub(crate) local: Option<Arc<fort_authn::local::LocalAuth>>,
}

impl IdentityParts {
    pub(crate) fn permission_check(&self) -> Arc<dyn PermissionCheck> {
        self.service.permission_check()
    }
}

fn failed(step: &'static str) -> StartFailure {
    StartFailure { step, exit: 1 }
}

/// What step 7 needs.
pub(crate) struct IdentityInputs<'a> {
    pub(crate) cfg: &'a DaemonConfig,
    pub(crate) store: &'a SqliteStore,
    pub(crate) engine: Arc<dyn PolicyEngine>,
    pub(crate) sink: Arc<dyn DurableSink>,
    pub(crate) clock: Arc<dyn Clock>,
}

/// Step 7: the authenticators and the identity service, with nothing served.
pub(crate) async fn identity(i: IdentityInputs<'_>) -> Result<IdentityParts, StartFailure> {
    let store = Arc::new(i.store.clone());
    let store = IdentityStore {
        repo: store.clone(),
        outbox: store.clone(),
        local: store,
    };
    identity_over(i.cfg, store, i.engine, i.sink, i.clock).await
}

/// The store as the two traits step 7 uses (a fake in tests, SPA-322).
struct IdentityStore {
    repo: Arc<dyn IdentityRepo>,
    outbox: Arc<dyn LedgerOutboxRepo>,
    local: Arc<dyn fort_store::repos::LocalAccountRepo>,
}

/// [`identity`] over `store`.
#[allow(clippy::too_many_lines, reason = "design/06 §3.2 step 7, in order")]
async fn identity_over(
    cfg: &DaemonConfig,
    store: IdentityStore,
    engine: Arc<dyn PolicyEngine>,
    sink: Arc<dyn DurableSink>,
    clock: Arc<dyn Clock>,
) -> Result<IdentityParts, StartFailure> {
    let org = OrgId::default();
    let repo = store.repo;
    let mut settings = OidcSettings::from_config(&cfg.auth).map_err(|e| {
        tracing::error!(error = %e, "[auth] issuers are unusable");
        StartFailure {
            step: "identity",
            exit: crate::startup::EX_CONFIG,
        }
    })?;
    // The console's audience, before the authenticator is built from them (design/17 §2.3).
    fort_console::console_audience(&cfg.console, &cfg.auth, &mut settings);
    let oidc = OidcAuthenticator::new(settings.clone(), repo.clone(), clock.clone(), org.clone())
        .map_err(|e| {
        tracing::error!(error = %e, "OIDC authenticator not built");
        StartFailure {
            step: "identity",
            exit: crate::startup::EX_CONFIG,
        }
    })?;
    // design/05 §4's outage grace (SPA-322): safe because this `Arc` is also in
    // `IdentityDeps.caches` below, so `DisablePrincipal` evicts it before returning.
    let oidc = Arc::new(oidc.with_outage_cache());
    // Neither `Authenticators::new` nor `IdentityService::start` fetches the issuer keys; an
    // empty key cache would answer `Unavailable` for ever.
    let refresh = oidc.spawn_refresh();
    let step_up = OidcDeviceFlow::new(&oidc, &cfg.auth, &cfg.step_up).map_err(|e| {
        tracing::error!(error = %e, "step-up device flow not built");
        StartFailure {
            step: "identity",
            exit: crate::startup::EX_CONFIG,
        }
    })?;
    // `keys/token.pepper` under the configured keys directory (TOKEN_PEPPER's in production).
    let pepper_path = cfg.daemon.keys_dir.join("token.pepper");
    let pepper = Pepper::load_or_create(&pepper_path, repo.as_ref(), &org)
        .await
        .unwrap_or_else(|e| {
            tracing::error!(error = %e, "token pepper unusable; token sign-in is disabled");
            PepperState::Disabled
        });
    // One argon2 pool for local tokens and local passwords together (design/18 §2).
    let workers = super::local::workers(cfg);
    let tokens = Arc::new(LocalTokens::with_workers(
        repo.clone(),
        clock.clone(),
        pepper,
        workers.clone(),
    ));
    let local_accounts = cfg.auth.local.enabled.then(|| store.local.clone());
    let local = super::local::build(cfg, store.local, repo.clone(), clock.clone(), workers)?;
    let fort_gid = fort_authn::peercred::effective_gid().map_err(|_| failed("identity"))?;
    let admin = Arc::new(AdminPeers::new(fort_gid, sink, clock.clone()));
    let limiter = FailureLimiter::new(cfg.auth.failed_auth_limit, clock.clone());
    let authn = Arc::new(Authenticators::new(
        Some(oidc.clone()),
        Some(tokens.clone()),
        Some(admin.clone()),
        limiter,
    ));
    // One `Arc<OidcAuthenticator>` for both, so `DisablePrincipal`'s eviction reaches the cache
    // that serves sign-ins during an outage (SPA-322).
    // `LocalAuth` too, so a disable ends local sessions before it returns (AUTH-016).
    let mut caches: Vec<Arc<dyn AuthnCaches>> = vec![tokens.clone(), oidc];
    if let Some(l) = &local {
        caches.push(l.clone());
    }
    let slack = Arc::new(SlackLinks::new(repo.clone(), clock.clone()));
    let service = Arc::new(IdentityService::new(IdentityDeps {
        org,
        repo: repo.clone(),
        outbox: store.outbox,
        authz: Arc::new(Authorizer::new(engine)),
        tokens,
        slack: slack.clone(),
        caches,
        clock,
        auth: cfg.auth.clone(),
        local: local_accounts,
    }));
    Ok(IdentityParts {
        authn,
        admin,
        service,
        step_up: Arc::new(step_up),
        refresh,
        oidc: settings,
        slack,
        local,
    })
}

/// Every collaborator `ApiDeps` and its services are built from (step 8b).
pub(crate) struct ApiInputs<'a> {
    pub(crate) cfg: Arc<DaemonConfig>,
    pub(crate) store: &'a SqliteStore,
    pub(crate) identity: &'a IdentityParts,
    pub(crate) writer: Arc<fort_ledger::writer::LedgerWriter>,
    pub(crate) ledger_repo: Arc<dyn fort_store::repos::LedgerRepo>,
    pub(crate) ledger_key: Arc<fort_ledger::keys::LedgerKey>,
    pub(crate) ledger_schema_version: u32,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) book: Arc<fort_warden_approvals::ApprovalBook>,
    pub(crate) stops: Arc<fort_warden_approvals::Stops>,
    pub(crate) notifier: Arc<dyn fort_core::notify::ApprovalNotifier>,
    pub(crate) registry: Arc<dyn fort_core::gate::GateRegistry>,
    pub(crate) tools: &'a super::toolhost::ToolHostParts,
    pub(crate) providers: &'a super::providers::ProviderWiring,
    pub(crate) profiles: Arc<dyn fort_core::provider::ProviderProfiles>,
    pub(crate) runtime: Arc<dyn fort_core::runtime::Runtime>,
    pub(crate) runtime_status: Arc<dyn fort_api::RuntimeStatusSource>,
    pub(crate) reconcile: Arc<super::reconciler::Deferred>,
    pub(crate) forbidden: Arc<fort_toolhost::forbidden::ForbiddenCache>,
    pub(crate) engine: Arc<dyn PolicyEngine>,
    pub(crate) boot_time: fort_core::TimestampMs,
    pub(crate) extra_metrics: Vec<Arc<dyn fort_api::MetricsSource>>,
    pub(crate) tasks: TaskTracker,
    pub(crate) shutdown: tokio_util::sync::CancellationToken,
}

/// `ApiDeps` with its services, and the services' handle.
pub(crate) struct ApiParts {
    pub(crate) deps: fort_api::ApiDeps,
    pub(crate) handle: fort_api::ServicesHandle,
    pub(crate) backlog: Arc<fort_api::RequestBacklog>,
}

/// How long an API record may wait for its commit.
const DURABLE: std::time::Duration = std::time::Duration::from_secs(10);

/// Step 8b: `ApiDeps` and the services, once the book, `Stops` and the gate exist.
#[allow(
    clippy::too_many_lines,
    reason = "one deps struct per service, every field listed"
)]
pub(crate) fn build(i: ApiInputs<'_>) -> Result<ApiParts, StartFailure> {
    use fort_api::authz::{RepoScopeLookup, ScopeRepos};
    let (org, s) = (OrgId::default(), Arc::new(i.store.clone()));
    let scopes = RepoScopeLookup::new(
        org.clone(),
        ScopeRepos {
            projects: s.clone(),
            agents: s.clone(),
            tool_servers: s.clone(),
            approvals: s.clone(),
            step_ups: s.clone(),
            identity: s.clone(),
        },
    );
    let mut deps = fort_api::ApiDeps::new(
        i.cfg.clone(),
        i.identity.authn.clone(),
        i.identity.permission_check(),
        Arc::new(scopes),
        i.writer.clone(),
        i.clock.clone(),
    );
    deps.extra_metrics = i.extra_metrics;
    // One request backlog for every keyed mutation, so an outage-held record is seen by all of
    // them (#166): agent controls, providers and tool secrets.
    let backlog = Arc::new(fort_api::RequestBacklog::new(s.clone(), i.clock.clone()));
    let ir: Arc<dyn fort_toolhost::relay::ActiveIr> = Arc::new(i.registry.clone());
    if let Some(docker) = &i.tools.docker {
        deps.tools = Some(fort_api::ToolApi::new(
            org.clone(),
            s.clone(),
            s.clone(),
            ir.clone(),
            docker.clone(),
            i.clock.clone(),
        ));
    }
    if let Some(secrets) = &i.tools.secrets {
        deps.tool_secrets = Some(fort_api::ToolSecretApi::new(
            secrets.clone(),
            ir,
            s.clone(),
            backlog.clone(),
            i.clock.clone(),
            org.clone(),
        ));
    }
    deps.ledger = Some(fort_api::LedgerApi {
        repo: i.ledger_repo.clone(),
        sink: i.writer.clone(),
        heads: s.clone(),
        key: i.ledger_key,
        clock: i.clock.clone(),
        durable_timeout: DURABLE,
        ledger_schema_version: i.ledger_schema_version,
    });
    deps.identity = Some(fort_api::IdentityApi {
        service: i.identity.service.clone(),
    });
    deps.local_admin = super::local_admin::build(
        i.identity.local.as_ref(),
        &i.identity.service,
        &s,
        &org,
        &i.clock,
    );
    deps.providers = Some(
        i.providers
            .api(s.clone(), backlog.clone(), i.writer.clone(), DURABLE),
    );
    let approvals = fort_api::ApprovalParts {
        org: org.clone(),
        book: i.book,
        approvals: s.clone(),
        step_ups: s.clone(),
        agents: s.clone(),
        identity: s.clone(),
        oidc: i.identity.step_up.clone(),
        notifier: i.notifier,
        tasks: i.tasks,
        shutdown: i.shutdown,
    };
    deps.approvals = Some(fort_api::ApprovalApi::new(approvals, &deps));
    // The apply step-up shares the approval service's device flow, nonce and begin rate.
    deps.apply_step_ups = Some(s.clone());
    // A local approver is read from the local accounts, which exist only with local sign-in.
    deps.local_accounts = i.identity.local.is_some().then(|| s.clone() as _);
    let services = fort_api::ServiceDeps {
        identity: s.clone(),
        org,
        bundles: s.clone(),
        tool_servers: s.clone(),
        projects: s.clone(),
        agents: s.clone(),
        sandboxes: s.clone(),
        tool_secrets: s.clone(),
        providers: s.clone(),
        profiles: i.profiles,
        approvals: s.clone(),
        ledger: i.ledger_repo,
        ledger_health: i.writer.clone(),
        stops: i.stops,
        gate: i.registry,
        reconcile: i.reconcile,
        project_set: i.identity.service.clone(),
        forbidden: i.forbidden,
        engine: i.engine,
        runtime: i.runtime,
        runtime_status: i.runtime_status,
        dns: Arc::new(fort_api::SystemDns::from_config(&i.cfg.policy)),
        boot_time: i.boot_time,
        api_requests: backlog.clone(),
        stop_records: s,
    };
    let deps = deps.with_services(services);
    let handle = deps
        .services_handle()
        .ok_or_else(|| failed("api_services"))?;
    Ok(ApiParts {
        deps,
        handle,
        backlog,
    })
}

/// The API, admin and metrics listeners, bound at step 11 and served after the barrier.
pub(crate) struct ApiListeners {
    api: tokio::net::TcpListener,
    acceptor: tokio_rustls::TlsAcceptor,
    admin: tokio::net::UnixListener,
    /// `None` when `metrics.enabled = false`: nothing is bound or served.
    metrics: Option<tokio::net::TcpListener>,
}

fn key(reason: String) -> WiringError {
    WiringError::Key {
        component: "api",
        reason,
    }
}

fn io(what: &str, e: &std::io::Error) -> WiringError {
    WiringError::Failed {
        component: "api",
        reason: format!("{what}: {e}"),
    }
}

/// Step 11: the API's TLS and the three listeners. A stale admin socket left by a run that
/// crashed is removed first: `fortd.lock` is held, so no other fortd can be serving it, as the
/// interceptor does for its own sockets. Anything else at that path is never removed.
pub(crate) async fn bind(cfg: &DaemonConfig) -> Result<ApiListeners, WiringError> {
    use std::os::unix::fs::{FileTypeExt as _, PermissionsExt as _};
    let acceptor = fort_api::server::load_tls(&cfg.api, &cfg.api.ca_cert)
        .map_err(|e| key(format!("API TLS: {e}")))?;
    let api = tokio::net::TcpListener::bind(cfg.api.listen)
        .await
        .map_err(|e| io("api.listen", &e))?;
    let path = &cfg.api.admin_socket;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => {
            std::fs::remove_file(path).map_err(|e| io("stale admin socket", &e))?;
        }
        Ok(_) => {
            return Err(key(format!(
                "{} exists and is not a socket; it is left as it is",
                path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io("api.admin_socket", &e)),
    }
    let admin = tokio::net::UnixListener::bind(path).map_err(|e| io("api.admin_socket", &e))?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))
        .map_err(|e| io("api.admin_socket mode", &e))?;
    let metrics = if cfg.metrics.enabled {
        let l = tokio::net::TcpListener::bind(cfg.metrics.listen).await;
        Some(l.map_err(|e| io("metrics.listen", &e))?)
    } else {
        None
    };
    Ok(ApiListeners {
        api,
        acceptor,
        admin,
        metrics,
    })
}

/// Serves the three listeners on `tasks`, each only once the barrier is released.
pub(crate) fn serve(
    deps: &fort_api::ApiDeps,
    l: ApiListeners,
    peers: Arc<AdminPeers>,
    barrier: &tokio::sync::watch::Receiver<bool>,
    shutdown: &tokio_util::sync::CancellationToken,
    tasks: &TaskTracker,
) {
    let (d, b, s) = (deps.clone(), barrier.clone(), shutdown.clone());
    tasks.spawn(async move {
        if super::released(b).await
            && let Err(e) = fort_api::server::serve_api(&d, l.api, l.acceptor, s).await
        {
            tracing::error!(error = %e, "API server stopped");
        }
    });
    let (d, b, s) = (deps.clone(), barrier.clone(), shutdown.clone());
    tasks.spawn(async move {
        if super::released(b).await
            && let Err(e) = fort_api::server::serve_admin(&d, l.admin, peers, s).await
        {
            tracing::error!(error = %e, "admin socket server stopped");
        }
    });
    let Some(metrics) = l.metrics else {
        return;
    };
    let (d, b, s) = (deps.clone(), barrier.clone(), shutdown.clone());
    tasks.spawn(async move {
        if super::released(b).await
            && let Err(e) = fort_api::server::serve_metrics(&d, metrics, s).await
        {
            tracing::error!(error = %e, "metrics server stopped");
        }
    });
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
