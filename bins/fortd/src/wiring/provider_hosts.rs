//! The ledger ingest's provider host lookup (design/04 §3.6, design/08 §3.9, SPA-465): builds
//! `fort_api::ProviderHosts` over the store and the shipped templates, and refreshes it every
//! 2 s until shutdown. The first refresh runs as soon as the task starts, which is before the
//! serve barrier opens; until then the snapshot is empty and `summary.provider` is omitted.

use std::sync::Arc;
use std::time::Duration;

use fort_api::{HostsDeps, ProviderHosts};
use fort_config::DaemonConfig;
use fort_core::OrgId;
use fort_core::provider::ProviderHostLookup;
use fort_openshell::profiles::Templates;
use fort_store::sqlite::SqliteStore;
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;

use crate::tasks::Group;

/// How often the snapshot is checked against the store.
pub(crate) const REFRESH_EVERY: Duration = Duration::from_secs(2);

/// Builds the lookup, spawns its refresh loop on `group` and returns it for `OtlpWiring`.
pub(crate) fn spawn(
    cfg: &DaemonConfig,
    store: Arc<SqliteStore>,
    group: &Group,
) -> Arc<dyn ProviderHostLookup> {
    let hosts = Arc::new(ProviderHosts::new(HostsDeps {
        org: OrgId::default(),
        bundles: store.clone(),
        agents: store.clone(),
        providers: store,
        profiles: Arc::new(Templates::new_with(cfg.providers.allow_insecure_http)),
    }));
    let refreshed = hosts.clone();
    group.tracker.spawn(refresh_loop(
        move || {
            let hosts = refreshed.clone();
            async move { hosts.refresh().await }
        },
        REFRESH_EVERY,
        group.token.clone(),
    ));
    hosts
}

/// Runs `refresh` now and then every `every` until `token` is cancelled.
pub(crate) async fn refresh_loop<F, Fut>(mut refresh: F, every: Duration, token: CancellationToken)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    let mut tick = tokio::time::interval(every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            () = token.cancelled() => return,
            _ = tick.tick() => {}
        }
        tokio::select! {
            () = token.cancelled() => return,
            () = refresh() => {}
        }
    }
}

#[cfg(test)]
#[path = "provider_hosts_tests.rs"]
mod tests;
