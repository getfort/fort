//! Wires the operator console (design/17 §2.1, §3.9; M22b). The console serves the API through
//! fort-api's console entry inside the same `DeadlineLayer` as `api.listen`, so its calls get
//! the same routes, deadlines, size limits and permission rules (API-009, CON-009); only that
//! entry accepts a verified local caller (design/18 §3). Daemon composition (M08i) builds `ConsoleWiring`
//! after the API is bound; until then an enabled console reports itself unwired and no console
//! port is opened. A disabled console spawns nothing.
//!
//! `spawn` returns only after the listener's start is durably recorded (design/17 §6): a refused
//! bind, an unusable TLS file or an unrecorded start is a start-up error.

use std::sync::Arc;

use fort_api::ApiDeps;
use fort_api::server::DeadlineLayer;
use fort_authn::{Authenticator, OidcSettings};
use fort_config::DaemonConfig;
use fort_console::{
    ApiService, ConsoleDeps, ConsoleError, ConsoleMetrics, Limits, console_service, load_tls,
};
use fort_core::clock::Clock;
use fort_core::ledger::DurableSink;
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tower::Layer as _;

use super::{Deps, WiringError};

/// The console's counters as one of the metrics page's sources (SPA-541). A wrapper, because the
/// trait and `ConsoleMetrics` are both foreign to fortd.
pub(crate) struct ConsoleSource(pub(crate) Arc<ConsoleMetrics>);

impl fort_api::MetricsSource for ConsoleSource {
    fn render(&self) -> String {
        self.0.render()
    }
}

/// What the console needs from the rest of fortd. M08i calls `fort_console::console_audience`
/// on the `OidcSettings` before building the authenticator from them (design/17 §2.3).
#[derive(Clone)]
pub(crate) struct ConsoleWiring {
    /// The API's dependencies, as `serve_api` gets them.
    pub(crate) api: ApiDeps,
    /// The API's authenticator chain.
    pub(crate) verifier: Arc<dyn Authenticator>,
    /// The resolved issuer settings, with the console audience already set.
    pub(crate) oidc: OidcSettings,
    pub(crate) ledger: Arc<dyn DurableSink>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) metrics: Arc<ConsoleMetrics>,
    /// Local sign-in, when `auth.local.enabled`.
    pub(crate) local: Option<Arc<fort_authn::local::LocalAuth>>,
    /// The local confirmation backend (design/18 §4); `Some` only with `local` and the approval
    /// service, so with local off the confirm routes are absent.
    pub(crate) confirm: Option<Arc<dyn fort_authn::local::LocalConfirmation>>,
    /// The apply pre-approval backend (design/18 §4, M08h5); `Some` only with `local` and the
    /// apply step-up service.
    pub(crate) apply_confirm: Option<Arc<dyn fort_authn::local::LocalApplyConfirmation>>,
    /// The `ingress` group's cancellation (design/06 §3.1).
    pub(crate) shutdown: CancellationToken,
    /// fortd's serve barrier: the listener binds and its start is recorded at `launch`; it
    /// serves once it reads `true`.
    pub(crate) serve: tokio::sync::watch::Receiver<bool>,
}

fn failed(reason: impl Into<String>) -> WiringError {
    WiringError::Failed {
        component: "console",
        reason: reason.into(),
    }
}

/// Unusable TLS or client-secret material exits 78, anything else 1 (OPS-018; coordinator
/// decision `M08i2-r6 1a`).
fn console_error(e: &ConsoleError) -> WiringError {
    match e {
        ConsoleError::Tls(_) | ConsoleError::ClientSecret(_) => WiringError::Key {
            component: "console",
            reason: e.to_string(),
        },
        _ => failed(e.to_string()),
    }
}

/// The console's own API entry (design/18 §3): the same routes, layer and deadline as
/// `api.listen`, which alone accepts a verified local caller.
pub(crate) fn console_api(api: &ApiDeps) -> ApiService {
    let deadline = DeadlineLayer::new(
        api.config.api.clone(),
        api.probe_run_timeout,
        api.metrics.clone(),
    );
    tower::util::BoxCloneService::new(deadline.layer(fort_api::server::console_routes(api)))
}

/// Builds the console and spawns it on `tasks`, if it is enabled.
pub(crate) fn spawn(deps: &Deps, tasks: &TaskTracker) -> Result<(), WiringError> {
    if !deps.config.console.enabled {
        return Ok(());
    }
    let Some(w) = deps.console.as_ref() else {
        return Err(WiringError::NotImplemented {
            component: "console",
        });
    };
    launch(w, &deps.config, tasks)
}

/// Builds, binds and starts the console, waits for its durable start, then serves it on `tasks`.
pub(crate) fn launch(
    w: &ConsoleWiring,
    config: &DaemonConfig,
    tasks: &TaskTracker,
) -> Result<(), WiringError> {
    let deps = ConsoleDeps {
        config: config.console.clone(),
        auth: config.auth.clone(),
        oidc: w.oidc.clone(),
        verifier: w.verifier.clone(),
        ledger: w.ledger.clone(),
        clock: w.clock.clone(),
        metrics: w.metrics.clone(),
        local: w.local.clone(),
        confirm: w.confirm.clone(),
        apply_confirm: w.apply_confirm.clone(),
    };
    let svc = console_service(deps, console_api(&w.api)).map_err(|e| console_error(&e))?;
    let tls = load_tls(&config.console).map_err(|e| console_error(&e))?;
    let listen = config.console.listen;
    // The API's HTTP/2 stream cap, as `api.listen` serves it (design/17 §2.1).
    let limits = Limits::new(config.api.max_concurrent_streams);
    let std = std::net::TcpListener::bind(listen)
        .map_err(|e| failed(format!("cannot bind console.listen {listen}: {e}")))?;
    std.set_nonblocking(true)
        .map_err(|e| failed(format!("console.listen {listen}: {e}")))?;
    // The start is awaited here, so a failure stops fortd's start-up. That blocks this thread,
    // which only the multi-threaded runtime allows; anything else fails closed.
    let handle = Handle::try_current()
        .map_err(|_| failed("console start needs the multi-threaded runtime"))?;
    if handle.runtime_flavor() != RuntimeFlavor::MultiThread {
        return Err(failed("console start needs the multi-threaded runtime"));
    }
    let running = tokio::task::block_in_place(|| {
        handle.block_on(async {
            let listener = tokio::net::TcpListener::from_std(std)?;
            fort_console::start(svc, listener, tls, limits).await
        })
    })
    .map_err(|e| failed(e.to_string()))?;
    let shutdown = w.shutdown.clone();
    let barrier = w.serve.clone();
    tasks.spawn(async move {
        if super::released(barrier).await
            && let Err(e) = running.run(shutdown).await
        {
            tracing::error!(error = %e, "console listener stopped with an error");
        }
    });
    Ok(())
}

#[cfg(test)]
#[path = "console_tests.rs"]
mod tests;
