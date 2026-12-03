//! Wires the providers component (design/08 §2.5, §6.2; M10c): the served provider-profile
//! catalogue. Start-up composition (M08i) builds it with [`ProviderWiring::build`] before the
//! interceptor is wired, so the shell and the provider service share one catalogue; after
//! READY=1 the gateway lints it and the verdict opens provider writes (E6), and the provider
//! upkeep recovers, cleans up and polls (M10c3).

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_api::{
    Catalog, LintLoop, LintState, ProfileLinter, ProfileVerdict, ProviderApi, Readiness,
    RequestBacklog, ServicesHandle, Upkeep,
};
use fort_config::providers::{ProvidersConfig, REFRESH_SWEEP_FLOOR_SECS};
use fort_core::OrgId;
use fort_core::ledger::DurableSink;
use fort_core::provider::{ProfileCatalogSource, ProviderKind, ProviderProfiles, RenderedProfile};
use fort_openshell::OpenShellRuntime;
use fort_openshell::client::LintFinding;
use fort_openshell::profiles::lint;
use fort_openshell::profiles::sentinel::sentinel;
use fort_store::repos::{ProviderRepo, RuntimeOpRepo};
use fort_store::types::ProviderQuery;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{Deps, WiringError};

/// The start-up warning for a refresh wait shorter than OpenShell's refresh sweep (SPA-625):
/// `providers.refresh_ready_timeout_secs` is kept in 5..=300 so no config is refused, but under
/// [`REFRESH_SWEEP_FLOOR_SECS`] a registration or refresh rotation can time out and be undone.
/// At the other end, from 120 s up the CLI's default deadline (`--timeout` + 3 min) can end
/// before the server does, so such a config needs a larger `--timeout` (design/08 §2.2).
pub(crate) fn refresh_wait_warning(cfg: &ProvidersConfig) -> Option<String> {
    let secs = cfg.refresh_ready_timeout_secs;
    (secs < REFRESH_SWEEP_FLOOR_SECS).then(|| {
        format!(
            "providers.refresh_ready_timeout_secs is {secs} s: OpenShell refreshes \
             provider credentials on a 60 s sweep, so a provider add or rotate can time out \
             and be undone; set it to at least {REFRESH_SWEEP_FLOOR_SECS} s"
        )
    })
}

/// Logs [`refresh_wait_warning`] once at start-up, when there is one.
pub(crate) fn warn_short_refresh_wait(cfg: &ProvidersConfig) {
    if let Some(w) = refresh_wait_warning(cfg) {
        let secs = cfg.refresh_ready_timeout_secs;
        tracing::warn!(refresh_ready_timeout_secs = secs, "{w}");
    }
}

/// The providers component: the catalogue the interceptor serves and the provider service
/// changes, and the gateway's verdict on it.
#[derive(Clone)]
#[allow(dead_code)] // built by startup.rs (M08i)
pub(crate) struct ProviderWiring {
    /// The catalogue.
    pub(crate) catalog: Arc<Catalog>,
    /// The lint verdict (C5); its receivers go to the API.
    lint: Arc<watch::Sender<LintState>>,
    /// The gateway lint after READY=1; set by composition with the runtime adapter.
    pub(crate) gateway: Option<GatewayLint>,
    /// The provider upkeep (M10c3); set by composition with the API's services.
    pub(crate) upkeep: Option<UpkeepWiring>,
}

/// What the provider upkeep needs.
#[derive(Clone)]
#[allow(dead_code)] // built by startup.rs (M08i)
pub(crate) struct UpkeepWiring {
    /// The provider service ([`ProviderWiring::api`]), whose locks the upkeep shares.
    pub(crate) api: ProviderApi,
    /// M08h's services.
    pub(crate) services: ServicesHandle,
}

/// What the lint after READY=1 needs.
#[derive(Clone)]
#[allow(dead_code)] // built by startup.rs (M08i)
pub(crate) struct GatewayLint {
    /// The runtime adapter.
    pub(crate) runtime: Arc<OpenShellRuntime>,
    /// fortd's readiness: the gateway is started only after READY=1.
    pub(crate) ready: watch::Receiver<Readiness>,
    /// fortd's shutdown.
    pub(crate) shutdown: CancellationToken,
}

/// `LintProviderProfiles` through the adapter (E6 (a)). The verdict carries ids only; the
/// reasons are logged here (SPA-493), since a rejected catalogue refuses every provider write
/// and the operator must be able to see why. A profile has no secrets, so the gateway's text
/// about it is safe to log (SEC-002).
struct Linter(Arc<OpenShellRuntime>);

/// The longest reason logged, in characters.
const REASON_MAX: usize = 300;

/// The gateway's text as one log field: control characters become spaces, and it is cut at
/// [`REASON_MAX`] characters (with `…` when it was cut).
fn clean(text: &str) -> String {
    let flat: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let flat = flat.trim();
    let mut out: String = flat.chars().take(REASON_MAX).collect();
    if flat.chars().count() > REASON_MAX {
        out.push('…');
    }
    out
}

fn log_finding(f: &LintFinding) {
    tracing::error!(
        profile = %f.profile_id,
        field = %f.field,
        severity = %f.severity,
        reason = %clean(&f.message),
        "provider lint finding"
    );
}

#[async_trait]
impl ProfileLinter for Linter {
    async fn lint(&self, profiles: &[RenderedProfile]) -> Option<ProfileVerdict> {
        match self.0.lint_profiles(profiles).await {
            Ok(l) => {
                l.findings.iter().for_each(log_finding);
                Some(ProfileVerdict {
                    stable_placeholder: l.supports_stable_placeholder,
                    rejected: l.rejected,
                })
            }
            Err(e) => {
                tracing::debug!(error = %e, "provider profile lint: no answer yet");
                None
            }
        }
    }
}

#[allow(dead_code)] // called by startup.rs (M08i)
fn failed(reason: impl std::fmt::Display) -> WiringError {
    WiringError::Failed {
        component: "providers",
        reason: reason.to_string(),
    }
}

#[allow(dead_code)] // called by startup.rs (M08i)
impl ProviderWiring {
    /// The catalogue of every stored provider, `deleting` ones too (their OpenShell provider may
    /// still exist), re-rendered with `templates`, plus the sentinel. Before READY=1 the gateway
    /// cannot be asked, so the sentinel and every profile pass the local lint (E6); a lint
    /// failure, a row that no longer renders or a drifted hash means fortd does not start.
    pub(crate) async fn build(
        rows: &dyn ProviderRepo,
        templates: &dyn ProviderProfiles,
    ) -> Result<Self, WiringError> {
        let q = ProviderQuery {
            org: OrgId::default(),
            project: None,
            status: None,
        };
        let records = rows.list(q).await.map_err(failed)?;
        let sentinel = sentinel();
        // C6: the sentinel is linted as openai-compatible, whose host rule only needs a host.
        lint(&sentinel, ProviderKind::OpenaiCompatible)
            .map_err(|e| failed(format!("sentinel profile: {e}")))?;
        let catalog = Catalog::build(&records, templates, sentinel).map_err(failed)?;
        let served = catalog.snapshot();
        for r in &records {
            let p = served.profiles.iter().find(|p| p.id == r.profile_id);
            let p = p.ok_or_else(|| failed(format!("provider {}: not served", r.id)))?;
            lint(p, r.kind).map_err(|e| failed(format!("provider {}: {e}", r.id)))?;
        }
        Ok(Self {
            catalog: Arc::new(catalog),
            lint: Arc::new(watch::channel(LintState::Unknown).0),
            gateway: None,
            upkeep: None,
        })
    }

    /// The provider service over this catalogue and verdict (`ApiDeps.providers`).
    pub(crate) fn api(
        &self,
        ops: Arc<dyn RuntimeOpRepo>,
        requests: Arc<RequestBacklog>,
        sink: Arc<dyn DurableSink>,
        durable_timeout: Duration,
    ) -> ProviderApi {
        ProviderApi::new(
            self.catalog.clone(),
            self.lint.subscribe(),
            ops,
            requests,
            sink,
            durable_timeout,
        )
    }

    /// What the interceptor wiring serves (`InterceptorWiring::profiles`).
    pub(crate) fn profiles(&self) -> Arc<dyn ProfileCatalogSource> {
        self.catalog.clone()
    }
}

/// Spawns the gateway lint and the upkeep; both wait for READY=1, since the gateway starts
/// after it (the catalogue is built by composition).
pub(crate) fn spawn(deps: &Deps, tasks: &TaskTracker) -> Result<(), WiringError> {
    let Some(w) = deps.providers.clone() else {
        return Err(WiringError::NotImplemented {
            component: "providers",
        });
    };
    let Some(g) = w.gateway else {
        return Ok(());
    };
    let task = LintLoop::new(w.catalog, Arc::new(Linter(g.runtime)), w.lint);
    tasks.spawn(after_ready(g.ready.clone(), g.shutdown.clone(), {
        let shutdown = g.shutdown.clone();
        async move { task.run(shutdown).await }
    }));
    if let Some(u) = w.upkeep {
        let upkeep = Arc::new(Upkeep::new(u.api, &u.services));
        tasks.spawn(after_ready(
            g.ready,
            g.shutdown.clone(),
            upkeep_loops(upkeep, g.shutdown),
        ));
    }
    Ok(())
}

/// Start-up recovery (RTM-006), then the cleanup and status loops until shutdown.
async fn upkeep_loops(upkeep: Arc<Upkeep>, shutdown: CancellationToken) {
    if let Err(e) = upkeep.recover_at_start().await {
        tracing::warn!(error = %e, "provider recovery at start did not finish; cleanup retries");
    }
    tokio::join!(
        upkeep.clone().cleanup_loop(shutdown.clone()),
        upkeep.status_loop(shutdown),
    );
}

/// Waits for READY=1, then runs `work` (unless shutdown comes first).
async fn after_ready(
    mut ready: watch::Receiver<Readiness>,
    shutdown: CancellationToken,
    work: impl Future<Output = ()>,
) {
    let reached = tokio::select! {
        () = shutdown.cancelled() => false,
        r = ready.wait_for(|r| *r == Readiness::Ready) => r.is_ok(),
    };
    if reached {
        work.await;
    }
}

#[cfg(test)]
#[path = "providers_tests.rs"]
mod tests;
