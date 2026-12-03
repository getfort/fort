//! Start-up steps 6–10 (design/06 §3.2): everything is built, nothing binds or serves. The
//! engine, the runtime adapter and the tool host (6), identity (7), the book and `Stops` (8),
//! the gate and the API services (8b), staged-apply recovery (9) and the active bundle (10).

use std::sync::Arc;
use std::time::Duration;

use fort_api::{MetricsSource, Readiness};
use fort_config::DaemonConfig;
use fort_console::ConsoleMetrics;
use fort_core::gate::GateRegistry;
use fort_core::runtime::{Runtime, SandboxIndex};
use fort_core::write_intent::WriteIntents;
use fort_openshell::client::{ClientConfig, ClientError, OpenShellRuntime};
use fort_openshell::profiles::Templates;
use fort_reconciler::config_drift::ConfigDriftDeps;
use fort_reconciler::control::RestrictionControl;
use fort_reconciler::{ReconcilerBeat, RuntimeStatus};
use fort_store::sqlite::SqliteStore;
use fort_toolhost::ToolhostDeployInputs;
use fort_toolhost::forbidden::ForbiddenCache;
use fort_warden_cedar::CedarEngine;
use fort_warden_gate::Gate;
use fort_warden_policy::PolicyEngine;
use tokio::sync::watch;

use super::bundle::{self, BundleCtx, BundleState};
use super::{EX_CONFIG, StartFailure, StartOptions, failed, ok, wiring_failed};
use crate::keys::Keys;
use crate::tasks::Groups;
use crate::wiring::api::{self, ApiInputs, ApiParts, IdentityInputs, IdentityParts};
use crate::wiring::approvals::{self, ApprovalInputs, ApprovalParts, Notifier};
use crate::wiring::console::ConsoleSource;
use crate::wiring::disk::{DISK_EVERY, DiskMetric, statvfs_reader};
use crate::wiring::gate::{self, GateInputs};
use crate::wiring::identity_health::AuthzMetric;
use crate::wiring::jwks::JwksMetric;
use crate::wiring::ledger::LedgerParts;
use crate::wiring::providers::ProviderWiring;
use crate::wiring::reconciler::{
    self, AllowanceMetric, Deferred, DriftMetric, StatusMetrics, StatusSource,
};
use crate::wiring::store::Stores;
use crate::wiring::toolhost::{self, ToolHostInputs, ToolHostParts};

/// The JWKS check's period: it polls `info()` at it until the gateway answers.
pub(super) const POLL_EVERY: Duration = Duration::from_secs(10);
/// The config-drift check's period (design/06 §3.5.3).
const DRIFT_EVERY: Duration = Duration::from_mins(1);

pub(super) struct Inputs<'a> {
    pub(super) cfg: Arc<DaemonConfig>,
    pub(super) opts: &'a StartOptions,
    pub(super) stores: &'a Stores,
    pub(super) keys: &'a Keys,
    pub(super) ledger: &'a LedgerParts,
}

/// The console's counters, made once and shared by the metrics page and the console (SPA-541):
/// `Some` only while the console is on.
fn console_counters(cfg: &DaemonConfig) -> Option<Arc<ConsoleMetrics>> {
    cfg.console
        .enabled
        .then(|| Arc::new(ConsoleMetrics::default()))
}

/// The metrics page's source for `counters`, if there are any.
fn console_source(counters: Option<&Arc<ConsoleMetrics>>) -> Option<Arc<dyn MetricsSource>> {
    counters.map(|m| Arc::new(ConsoleSource(m.clone())) as Arc<dyn MetricsSource>)
}

/// What steps 6–10 built, for steps 11–14.
pub(super) struct Built {
    pub(super) groups: Groups,
    pub(super) store: Arc<SqliteStore>,
    pub(super) intents: Arc<WriteIntents>,
    pub(super) runtime: Arc<OpenShellRuntime>,
    pub(super) controlled_runtime: Arc<dyn Runtime>,
    pub(super) restriction_control: Arc<RestrictionControl>,
    /// Built over the control before the runtime is wrapped; the reconciler holds it strongly,
    /// the control only weakly.
    pub(super) status: Arc<RuntimeStatus>,
    pub(super) tools: ToolHostParts,
    pub(super) identity: IdentityParts,
    pub(super) approvals: ApprovalParts,
    pub(super) notifier: Notifier,
    pub(super) deferred: Arc<Deferred>,
    /// The reconciler's progress, for the watchdog and the start-up cleanup (OPS-012).
    pub(super) reconciler_beat: ReconcilerBeat,
    pub(super) gate: Arc<Gate>,
    /// The JWKS check's signals on `/metrics`; `serve` hands it the running monitor's (SPA-467).
    pub(super) jwks_metric: Arc<JwksMetric>,
    /// The console's counters, made here so the metrics page and the console share them; `None`
    /// while the console is off (SPA-541).
    pub(super) console_metrics: Option<Arc<ConsoleMetrics>>,
    pub(super) providers: ProviderWiring,
    pub(super) api: ApiParts,
    pub(super) index: Arc<SandboxIndex>,
    pub(super) bundle_ctx: BundleCtx,
    pub(super) bundle: BundleState,
    /// `GatewayLint.ready`: `Ready` once start-up completes, whatever `/readyz` says.
    pub(super) started: watch::Sender<Readiness>,
}

#[allow(clippy::too_many_lines, reason = "design/06 §3.2 steps 6–10, in order")]
pub(super) async fn build(i: Inputs<'_>) -> Result<Built, StartFailure> {
    let (cfg, clock) = (i.cfg, i.opts.clock.clone());
    let groups = Groups::new();
    let store = Arc::new(i.stores.store.clone());
    let writer = i.ledger.writer.clone();
    // 6. The engine, the forbidden cache, the runtime adapter and the tool host.
    let engine: Arc<dyn PolicyEngine> = Arc::new(CedarEngine);
    #[cfg(test)]
    let engine = match &i.opts.engine_wrap {
        Some(wrap) => wrap(engine),
        None => engine,
    };
    let forbidden: Arc<ForbiddenCache> = toolhost::forbidden_cache(&cfg, None);
    let ttl = cfg.interceptor.intent_ttl.get();
    let capacity = usize::try_from(cfg.interceptor.intent_capacity).unwrap_or(usize::MAX);
    let intents = Arc::new(WriteIntents::new(ttl, capacity, clock.clone()));
    let inputs = Arc::new(ToolhostDeployInputs::new(store.clone(), forbidden.clone()));
    // The reconciler's progress record exists before anything starts, so the start-up cleanup
    // (before `Reconciler::spawn`) is on the watchdog's books too (OPS-012, M08i3).
    let reconciler_beat = ReconcilerBeat::new(clock.clone());
    let page = {
        let beat = reconciler_beat.clone();
        Arc::new(move || beat.startup_tick())
    };
    let runtime = ClientConfig::from_config(&cfg)
        .and_then(|c| OpenShellRuntime::new(c, inputs, intents.clone()))
        .map(|r| r.with_page_progress(page))
        .map_err(|e| runtime_failed(&e))?;
    let runtime = Arc::new(runtime);
    let tools = toolhost::build(ToolHostInputs {
        config: cfg.clone(),
        tool_servers: store.clone(),
        projects: store.clone(),
        bundles: store.clone(),
        secret_repo: store.clone(),
        secret_records: Arc::new(fort_api::SecretLedger::new(clock.clone())),
        ledger: writer.clone(),
        clock: clock.clone(),
        docker: i.opts.docker.clone(),
        health: i.opts.health.clone(),
    })
    .await;
    let bg = &groups.background;
    let restriction_control = RestrictionControl::new(groups.control.token.clone());
    let as_runtime: Arc<dyn Runtime> = restriction_control.wrap_runtime(runtime.clone());
    let status = RuntimeStatus::new(clock.clone(), restriction_control.clone());
    ok("runtime");
    // 7. Identity.
    let identity = api::identity(IdentityInputs {
        cfg: &cfg,
        store: &i.stores.store,
        engine: engine.clone(),
        sink: writer.clone(),
        clock: clock.clone(),
    })
    .await?;
    ok("identity");
    // 8. The book and `Stops`, bound to each other.
    let notifier = approvals::notifier(&cfg);
    let deferred = Arc::new(Deferred::default());
    let approvals = approvals::build(ApprovalInputs {
        cfg: &cfg,
        store: &i.stores.store,
        permissions: identity.permission_check(),
        notifier: notifier.any.clone(),
        clock: clock.clone(),
        ledger: writer.clone(),
        reconcile: deferred.clone(),
    })?;
    ok("approvals");
    // 8b. The gate, not yet bound, then the API's dependencies and services.
    let gate = gate::build(
        &cfg,
        GateInputs {
            engine: engine.clone(),
            book: approvals.book.clone(),
            stops: approvals.stops.clone(),
            ledger: writer.clone(),
            attest: i.keys.attest.clone(),
            clock: clock.clone(),
        },
    );
    let templates = Templates::new_with(cfg.providers.allow_insecure_http);
    crate::wiring::providers::warn_short_refresh_wait(&cfg.providers);
    let providers = ProviderWiring::build(store.as_ref(), &templates)
        .await
        .map_err(|e| wiring_failed("providers", &e))?;
    let drift = reconciler::drift(
        ConfigDriftDeps {
            install_record: cfg.daemon.data_dir.join("install.json"),
            ledger: writer.clone(),
            clock: clock.clone(),
            interval: DRIFT_EVERY,
        },
        &bg.tracker,
        bg.token.clone(),
    );
    let registry: Arc<dyn GateRegistry> = gate.clone();
    // The state and ledger volumes' free bytes, polled by fortd (OPS-017); nothing renders
    // them with the metrics listener off, so then nothing polls.
    let dir_of = |db: &std::path::Path| db.parent().unwrap_or(db).to_owned();
    let disk = DiskMetric::new(
        &dir_of(&cfg.store.state_db),
        &dir_of(&cfg.store.ledger_db),
        statvfs_reader(),
    );
    if cfg.metrics.enabled {
        disk.spawn(DISK_EVERY, &bg.tracker, bg.token.clone());
    }
    let jwks_metric = Arc::new(JwksMetric::default());
    let allowance = crate::watchdog::step_allowance(&cfg);
    let console_metrics = console_counters(&cfg);
    let mut extra_metrics: Vec<Arc<dyn MetricsSource>> = vec![
        Arc::new(DriftMetric(drift)),
        Arc::new(AllowanceMetric(allowance)),
        Arc::new(StatusMetrics(status.clone())),
        jwks_metric.clone(),
        disk.clone(),
        Arc::new(AuthzMetric(identity.service.clone())),
    ];
    extra_metrics.extend(console_source(console_metrics.as_ref()));
    let mut api = api::build(ApiInputs {
        cfg: cfg.clone(),
        store: &i.stores.store,
        identity: &identity,
        writer: writer.clone(),
        ledger_repo: i.ledger.repo.clone(),
        ledger_key: i.keys.ledger.clone(),
        ledger_schema_version: i.ledger.schema_version,
        clock: clock.clone(),
        book: approvals.book.clone(),
        stops: approvals.stops.clone(),
        notifier: notifier.any.clone(),
        registry: registry.clone(),
        tools: &tools,
        providers: &providers,
        profiles: Arc::new(templates),
        runtime: as_runtime.clone(),
        runtime_status: Arc::new(StatusSource(status.clone())),
        reconcile: deferred.clone(),
        forbidden: forbidden.clone(),
        engine: engine.clone(),
        boot_time: clock.now(),
        extra_metrics,
        tasks: groups.ingress.tracker.clone(),
        shutdown: groups.ingress.token.clone(),
    })?;
    api.deps = api.deps.with_ready_details(fort_api::ReadyDetails {
        reconciler_lease_allowance: Some(allowance),
    });
    crate::watchdog::log_allowance(&cfg);
    ok("api_services");
    // 9. A staged apply left by a crash is finished or aborted (R53).
    let recovered = fort_api::recover_staged(&api.handle).await;
    let recovered = recovered.map_err(|e| failed("recover_staged", &e))?;
    tracing::info!(step = "recover_staged", recovered, "start-up step done");
    // 10. The stops, the book, the roles and the active bundle.
    let index = Arc::new(SandboxIndex::new());
    let bundle_ctx = BundleCtx {
        cfg: cfg.clone(),
        store: store.clone(),
        stops: approvals.stops.clone(),
        book: approvals.book.clone(),
        identity: identity.service.clone(),
        registry,
        forbidden,
        index: index.clone(),
        handle: api.handle.clone(),
        clock,
    };
    let bundle = bundle::load(&bundle_ctx).await?;
    ok("bundle");
    Ok(Built {
        groups,
        store,
        intents,
        runtime,
        controlled_runtime: as_runtime.clone(),
        restriction_control,
        status,
        tools,
        identity,
        approvals,
        notifier,
        deferred,
        reconciler_beat,
        gate,
        jwks_metric,
        console_metrics,
        providers,
        api,
        index,
        bundle_ctx,
        bundle,
        started: watch::channel(Readiness::Starting).0,
    })
}

/// Unusable gateway TLS material exits 78 (OPS-018); anything else 1.
fn runtime_failed(e: &ClientError) -> StartFailure {
    let exit = if matches!(e, ClientError::Tls { .. } | ClientError::Config { .. }) {
        EX_CONFIG
    } else {
        1
    };
    tracing::error!(step = "runtime", error = %e, "fortd cannot start");
    StartFailure {
        step: "runtime",
        exit,
    }
}
