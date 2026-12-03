//! The [`ToolHost`] over Docker (design/10 §3.4): one actor per tool server (`actor.rs`) owns
//! its state machine; every status change goes to [`ToolHost::subscribe`] and, best effort, to
//! `ToolServerRepo::set_status`. One Docker events stream feeds every actor (`events.rs`).
//! `adopt` is `adopt.rs`.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{Actor, DurableSink, LedgerRecord, StreamRef};
use fort_core::policy_ir::ProjectName;
use fort_core::runtime::ApplyId;
use fort_core::toolhost::ToolServerStatus;
use fort_core::toolhost::{SpecHash, ToolHostErrorKind, ToolServerId, ToolServerName};
use fort_core::{BundleHash, Clock, OrgId, ProjectId};
use fort_store::repos::{BundleRepo, ProjectRepo, ToolServerRepo};
use fort_store::types::{Desired, MAX_PAGE_LIMIT, Page, ToolServerQuery, ToolServerRecord};
use tokio::sync::{Mutex as AsyncMutex, broadcast, mpsc, oneshot, watch};

use crate::ToolhostConfig;
use crate::actor::{self, Msg};
use crate::container::Docker;
use crate::endpoints::EndpointTable;
use crate::events::{self, Routes};
use crate::health::HealthProbe;
use crate::host::{EndpointLookup, ToolHost, ToolHostError};
use crate::network::ensure_network;
use crate::secrets::{Kek, ToolSecrets};
use crate::spec::ToolServerSpec;

const LEDGER_TIMEOUT: Duration = Duration::from_secs(5);
const EVENTS: usize = 256;

/// Everything the tool host runs against; `fortd` wires the real ones (M12b3c).
pub struct ToolHostDeps {
    /// The Docker API.
    pub docker: Arc<dyn Docker>,
    /// Tool secrets (credentials, registry auth, their versions).
    pub secrets: Arc<dyn ToolSecrets>,
    /// Seals relay tokens.
    pub kek: Arc<dyn Kek>,
    /// Tool-server rows: the desired set, status, rev and the sealed relay token.
    pub tool_servers: Arc<dyn ToolServerRepo>,
    /// Project names.
    pub projects: Arc<dyn ProjectRepo>,
    /// The active bundle's hash.
    pub bundles: Arc<dyn BundleRepo>,
    /// The `tools:<id>` streams.
    pub ledger: Arc<dyn DurableSink>,
    /// Time of ledger and store facts.
    pub clock: Arc<dyn Clock>,
    /// Health checks.
    pub health: Arc<dyn HealthProbe>,
    /// `[toolhost]`.
    pub config: ToolhostConfig,
}

/// Where the row, the project name and the bundle hash came from (design/10 §3.2, §3.4).
#[derive(Clone)]
pub(crate) struct Context {
    pub project_name: ProjectName,
    pub bundle_hash: BundleHash,
    pub row_rev: u32,
    /// The `doctor --probe` run, for a `fort-probe` tool server's labels.
    pub probe_id: Option<String>,
}

/// State every actor shares with the host.
pub(crate) struct Shared {
    pub deps: ToolHostDeps,
    pub endpoints: EndpointTable,
    pub(crate) startup: Arc<crate::startup::cache::StartupBook>,
    events: broadcast::Sender<ToolServerStatus>,
    /// Held while `fort-tools` is checked, so concurrent first deploys share one attempt.
    network_ok: AsyncMutex<bool>,
    /// Container id → actor, for the events router.
    pub routes: Arc<Routes>,
    /// The events subscription is proven; until then every health check inspects first.
    events_up: Arc<AtomicBool>,
    router: Once,
    /// Closed when the host is dropped; ends the router.
    pub(crate) stop: watch::Receiver<()>,
}

impl Shared {
    /// `fort-tools` verified (or created) before the first container; only a success is cached.
    pub async fn network(&self) -> Result<(), ToolHostError> {
        let mut ok = self.network_ok.lock().await;
        if !*ok {
            let r = ensure_network(&*self.deps.docker, &self.deps.config).await;
            r.map_err(|_| ToolHostError::Network)?;
            *ok = true;
        }
        Ok(())
    }

    /// Starts the one events router, on the first container create.
    pub fn watch_events(&self) {
        self.startup.start(self.stop.clone());
        self.router.call_once(|| {
            let (docker, routes) = (self.deps.docker.clone(), self.routes.clone());
            let run = events::run(docker, routes, self.events_up.clone(), self.stop.clone());
            tokio::spawn(run);
        });
    }

    pub fn events_up(&self) -> bool {
        self.events_up.load(Ordering::Acquire)
    }

    /// Records `s` as the server's status, broadcasts it, and stores it best effort; the same
    /// status twice is one event. `store = false` keeps it out of the row (adoption with an
    /// unknown restart count must not overwrite the row's).
    pub async fn publish(
        &self,
        s: ToolServerStatus,
        store: bool,
        attempt: Option<crate::startup::cache::AttemptKey>,
    ) {
        if !self.startup.publish(s.clone(), attempt) {
            return;
        }
        let _ = self.events.send(s.clone());
        if !store {
            return;
        }
        let (repo, now) = (&self.deps.tool_servers, self.deps.clock.now());
        if repo.set_status(&s.id, &s, now).await.is_err() {
            tracing::warn!(tool_server = %s.id, "tool server status not stored");
        }
    }

    /// Appends one entry to `tools:<id>`, best effort: none of them gates enforcement.
    pub async fn record(&self, id: ToolServerId, body: EntryBody) {
        let (now, ledger) = (self.deps.clock.now(), &self.deps.ledger);
        let rec = LedgerRecord::new(
            StreamRef::Tools(id),
            now,
            Actor::System {},
            None,
            body,
            None,
        );
        let ok = match rec {
            Ok(rec) => ledger.record_durable(rec, LEDGER_TIMEOUT).await.is_ok(),
            Err(_) => false,
        };
        if !ok {
            tracing::warn!(tool_server = %id, "tool server ledger entry not recorded");
        }
    }

    /// The row, project and bundle of `spec`: the active bundle's, or for a `fort-probe` tool
    /// server the probe bundle its spec names (design/16 §3.2). A spec whose `probe` disagrees
    /// with its project (a probe project without a run, or a run outside it) is refused.
    pub async fn context(&self, spec: &ToolServerSpec) -> Result<Context, ToolHostError> {
        let d = &self.deps;
        let store = |_| ToolHostError::Store;
        let rows = self.rows_of(spec).await?;
        let row = rows.into_iter().find(|r| r.id == spec.id);
        let org = row
            .as_ref()
            .map_or_else(OrgId::default, |r| r.org_id.clone());
        let id = spec.project.to_string();
        let project = d.projects.resolve(&org, &id).await.map_err(store)?;
        let project = project
            .filter(|p| p.id == spec.project)
            .ok_or(ToolHostError::Store)?;
        if project.name.is_probe() != spec.probe.is_some() {
            return Err(ToolHostError::Store);
        }
        let row = row
            .filter(|r| r.project_id == spec.project && r.name == spec.name)
            .ok_or(ToolHostError::Store)?;
        if !wanted(&row, spec) {
            return Err(ToolHostError::NotWanted); // a stale ensure, restart or retry
        }
        let (bundle_hash, probe_id) = if let Some(run) = spec.probe {
            (run.bundle_hash, Some(run.probe_id.to_string()))
        } else {
            let active = d.bundles.active(&org).await.map_err(store)?;
            (active.ok_or(ToolHostError::Store)?.bundle_hash, None)
        };
        Ok(Context {
            project_name: project.name,
            bundle_hash,
            row_rev: row.rev,
            probe_id,
        })
    }

    /// `NotWanted` unless `spec`'s row still asks for it, read now (design/10 §3: before a
    /// create, and after one); a read failure is `Store`.
    pub(crate) async fn still_wanted(&self, spec: &ToolServerSpec) -> Result<(), ToolHostError> {
        let rows = self.rows_of(spec).await?;
        let row = rows.iter().find(|r| r.id == spec.id);
        if row.is_some_and(|r| wanted(r, spec)) {
            Ok(())
        } else {
            Err(ToolHostError::NotWanted)
        }
    }

    /// The rows `spec` is looked up in: the active ones, or its probe project's.
    async fn rows_of(&self, spec: &ToolServerSpec) -> Result<Vec<ToolServerRecord>, ToolHostError> {
        match spec.probe {
            None => self
                .deps
                .tool_servers
                .desired_all()
                .await
                .map_err(|_| ToolHostError::Store),
            Some(_) => self.probe_rows(spec).await,
        }
    }

    /// The live rows of a probe spec's project (`desired_all` leaves `fort-probe` out).
    async fn probe_rows(
        &self,
        spec: &ToolServerSpec,
    ) -> Result<Vec<ToolServerRecord>, ToolHostError> {
        let q = ToolServerQuery {
            org: OrgId::default(),
            project: Some(spec.project),
            include_deleted: false,
            page: Page::first(MAX_PAGE_LIMIT),
        };
        let page = self.deps.tool_servers.list(q).await;
        Ok(page.map_err(|_| ToolHostError::Store)?.items)
    }
}

/// The row still asks for `spec`: present, and its stored spec decodes to exactly `spec`, as the
/// reconciler decodes it (fort-api is the only builder).
pub(crate) fn wanted(row: &ToolServerRecord, spec: &ToolServerSpec) -> bool {
    row.desired == Desired::Present
        && serde_json::from_str::<ToolServerSpec>(&row.spec_json).is_ok_and(|s| s == *spec)
}

/// The spec hash with the versions of the credentials it injects (design/10 §2.2, §3.5), from
/// `ToolSecrets::list` (metadata only, never `reveal`).
pub(crate) async fn desired_hash(
    secrets: &dyn ToolSecrets,
    spec: &ToolServerSpec,
) -> Result<SpecHash, ToolHostError> {
    let metas = secrets
        .list(&spec.project)
        .await
        .map_err(|_| ToolHostError::SecretStore)?;
    let mut versions = Vec::with_capacity(spec.credentials.len());
    for c in &spec.credentials {
        let meta = metas.iter().find(|m| m.name == c.secret);
        let meta = meta.ok_or_else(|| ToolHostError::SecretMissing(c.secret.clone()))?;
        versions.push((c.secret.clone(), meta.version));
    }
    Ok(spec.spec_hash(&versions))
}

/// The error kind recorded for `e` (no free text reaches the ledger or the API).
pub(crate) fn kind_of(e: &ToolHostError) -> ToolHostErrorKind {
    use ToolHostErrorKind as K;
    match e {
        ToolHostError::DockerUnavailable => K::DockerUnavailable,
        ToolHostError::DockerTimeout => K::DockerTimeout,
        ToolHostError::PullFailed => K::PullFailed,
        ToolHostError::DigestMismatch => K::DigestMismatch,
        ToolHostError::RegistryAuth => K::RegistryAuth,
        ToolHostError::RootImage => K::RootImage,
        ToolHostError::SecretMissing(_) => K::SecretMissing,
        ToolHostError::SecretStore => K::SecretStore,
        ToolHostError::HealthTimeout => K::HealthTimeout,
        ToolHostError::Network => K::Network,
        ToolHostError::ResourceLimit => K::ResourceLimit,
        // `NotWanted` is never recorded (design/10 §3); mapped only to stay total.
        ToolHostError::Store | ToolHostError::NotWanted | ToolHostError::NotImplemented { .. } => {
            K::Store
        }
    }
}

/// The Docker-backed [`ToolHost`].
pub struct DockerToolHost {
    pub(crate) shared: Arc<Shared>,
    actors: Mutex<HashMap<ToolServerId, mpsc::Sender<Msg>>>,
    _stop: watch::Sender<()>,
}

impl DockerToolHost {
    /// A host with no tool server yet.
    pub fn new(deps: ToolHostDeps) -> Self {
        let (events, _) = broadcast::channel(EVENTS);
        let (stop_tx, stop) = watch::channel(());
        Self {
            shared: Arc::new(Shared {
                deps,
                endpoints: EndpointTable::default(),
                startup: crate::startup::cache::StartupBook::new(),
                events,
                network_ok: AsyncMutex::new(false),
                routes: Arc::default(),
                events_up: Arc::default(),
                router: Once::new(),
                stop,
            }),
            actors: Mutex::default(),
            _stop: stop_tx,
        }
    }

    /// The endpoint table, for the relay's `serving()` (M12c).
    pub(crate) fn endpoints(&self) -> &EndpointTable {
        &self.shared.endpoints
    }

    /// `ToolService.RestartTool`: a rolling replace of the serving spec, recorded with cause
    /// `operator` when the old rev drains (owner decision on #137). `None` when there is nothing
    /// to restart: no actor, nothing serving, or a replace already running.
    pub async fn restart(
        &self,
        id: &ToolServerId,
    ) -> Result<Option<ToolServerStatus>, ToolHostError> {
        self.call(*id, false, Msg::Restart)
            .await
            .unwrap_or(Ok(None))
    }

    /// One round trip to the actor of `id` (spawned once, if `spawn`); a lost actor fails closed.
    pub(crate) async fn call<T>(
        &self,
        id: ToolServerId,
        spawn: bool,
        msg: impl FnOnce(oneshot::Sender<Result<T, ToolHostError>>) -> Msg,
    ) -> Option<Result<T, ToolHostError>> {
        let tx = {
            let mut actors = self.actors.lock().unwrap_or_else(PoisonError::into_inner);
            if spawn {
                let new = || actor::spawn(self.shared.clone(), id);
                actors.entry(id).or_insert_with(new).clone()
            } else {
                actors.get(&id)?.clone()
            }
        };
        let (reply, rx) = oneshot::channel();
        let sent = tx.send(msg(reply)).await.is_ok();
        let lost = Err(ToolHostError::DockerUnavailable);
        Some(rx.await.ok().filter(|_| sent).unwrap_or(lost))
    }
}

#[async_trait]
impl ToolHost for DockerToolHost {
    async fn ensure(&self, spec: &ToolServerSpec) -> Result<ToolServerStatus, ToolHostError> {
        let msg = |reply| Msg::Ensure(Box::new(spec.clone()), reply);
        let lost = Err(ToolHostError::DockerUnavailable);
        self.call(spec.id, true, msg).await.unwrap_or(lost)
    }

    async fn remove(&self, id: &ToolServerId) -> Result<(), ToolHostError> {
        self.shared.startup.clear(id);
        self.call(*id, false, Msg::Remove).await.unwrap_or(Ok(()))
    }

    /// Lists by label, so it works after a restart; fails closed (`probe.rs`).
    async fn remove_probe(&self, probe_id: &ApplyId) -> Result<u32, ToolHostError> {
        crate::probe::remove(&self.shared, probe_id).await
    }

    async fn status(&self, id: &ToolServerId) -> Option<ToolServerStatus> {
        self.shared.startup.view(id).map(|v| v.status)
    }

    async fn adopt(
        &self,
        desired: &[ToolServerSpec],
    ) -> Result<Vec<ToolServerStatus>, ToolHostError> {
        crate::adopt::adopt_all(self, desired).await
    }

    fn endpoint(&self, project: &ProjectId, name: &ToolServerName) -> EndpointLookup {
        self.shared.endpoints.lookup(project, name)
    }

    fn subscribe(&self) -> broadcast::Receiver<ToolServerStatus> {
        self.shared.events.subscribe()
    }
}

impl Drop for DockerToolHost {
    fn drop(&mut self) {
        self.shared.startup.close();
    }
}
