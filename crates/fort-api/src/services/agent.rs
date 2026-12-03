//! `AgentService`: agents, watch, stop, release and restart (design/06 §2.3). Lists and watches
//! return only agents in the caller's projects (API-004); a list stops only at a store page
//! boundary, so no row is skipped. Stop, release and restart are M08h2.

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use fort_core::identity::{AuthzTarget, Caller, Permission, ProjectSet};
use fort_core::{AgentId, ProjectId};
use fort_proto::v1::agent_service_server::AgentService;
use fort_proto::v1::watch_agents_response::Event;
use fort_proto::v1::{
    GetAgentRequest, GetAgentResponse, Heartbeat, ListAgentsRequest, ListAgentsResponse,
    ReleaseAgentRequest, ReleaseAgentResponse, ReleaseAllRequest, ReleaseAllResponse,
    RestartAgentRequest, RestartAgentResponse, SnapshotEnd, StopAgentRequest, StopAgentResponse,
    StopAllRequest, StopAllResponse, WatchAgentsRequest, WatchAgentsResponse,
};
use fort_store::types::{AgentQuery, AgentRecord, Page};
use prost::Message as _;
use tokio::sync::mpsc;
use tonic::codegen::BoxStream;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use super::agent_feed::{AgentEvent, Filter, key, live_index, records, scoped, show};
use super::not_implemented;
use super::project::{next_token, page_error, resume_at};
use super::state::Services;
use super::{agent_control, agent_restart};
use crate::authz::{ResolvedScope, RulePermission, call_context, decode::fingerprint};
use crate::convert::agent::status;
use crate::convert::common::{parse_id, ts};
use crate::error::ApiError;
use crate::pagination::page_size;
use crate::watch::{Subscription, WatchItem};

const LIST: &str = "/fort.v1.AgentService/ListAgents";

/// The `AgentService` handlers.
#[derive(Clone, Debug, Default)]
pub struct AgentServiceApi {
    services: Option<Arc<Services>>,
}

/// The request's `project` filter as an id; it must be in the caller's set (the name may name
/// another project since the layer checked it).
async fn filter_project(
    s: &Services,
    set: &ProjectSet,
    name: &str,
) -> Result<Option<ProjectId>, ApiError> {
    if name.is_empty() {
        return Ok(None);
    }
    let p = s.scopes.project(name).await?.ok_or(ApiError::NotFound)?;
    if !set.contains(&p) {
        return Err(ApiError::Forbidden(Vec::new()));
    }
    Ok(Some(p))
}

/// Counts an open `WatchAgents` stream for the feed's period while it lives.
struct Watching(Arc<Services>);

impl Watching {
    fn new(s: &Arc<Services>) -> Self {
        s.watchers.fetch_add(1, Ordering::SeqCst);
        s.feed.notify_one();
        Self(s.clone())
    }
}

impl Drop for Watching {
    fn drop(&mut self) {
        self.0.watchers.fetch_sub(1, Ordering::SeqCst);
    }
}

type Tx = mpsc::Sender<Result<WatchAgentsResponse, Status>>;

/// One open watch: its scope, the ids the client holds and the last resume token it got.
struct Watch {
    s: Arc<Services>,
    caller: Arc<Caller>,
    perm: Permission,
    filter: Filter,
    set: ProjectSet,
    known: HashMap<AgentId, ProjectId>,
    last: String,
    tx: Tx,
    _watching: Watching,
}

impl Watch {
    /// Sends `event` with the current token; `false` once the client is gone.
    async fn send(&self, event: Event) -> bool {
        let resp = WatchAgentsResponse {
            resume_token: self.last.clone(),
            event: Some(event),
        };
        self.tx.send(Ok(resp)).await.is_ok()
    }

    /// An upsert or removal, recorded in the known set.
    async fn item(&mut self, e: AgentEvent) -> bool {
        match e {
            AgentEvent::Upsert(a) => {
                if let (Ok(id), Ok(p)) = (a.id.parse(), a.project_id.parse()) {
                    self.known.insert(id, p);
                }
                self.send(Event::Upsert(a)).await
            }
            AgentEvent::Removed { id, .. } => {
                self.known.remove(&id);
                self.send(Event::RemovedAgentId(id.to_string())).await
            }
        }
    }

    /// Re-checks the caller's scope: removals for the agents now out of it, upserts for the
    /// agents newly in it (the feed publishes changes only), all with the last token from before
    /// the rescope, which the hub has already invalidated (sweep 3 item 16).
    async fn rescope(&mut self, sub: &mut Subscription<AgentEvent>) -> Result<bool, ApiError> {
        let new = self.s.authz.allowed_projects(&self.caller, self.perm);
        sub.set_visible(self.filter.visible(new.clone()));
        let gone: Vec<AgentId> = (self.known.iter())
            .filter(|(id, p)| !self.filter.admits(&new, **id, **p))
            .map(|(id, _)| *id)
            .collect();
        for id in gone {
            self.known.remove(&id);
            if !self.send(Event::RemovedAgentId(id.to_string())).await {
                return Ok(false);
            }
        }
        let fresh = match (&self.set, &new) {
            (_, ProjectSet::All) => ProjectSet::All,
            (ProjectSet::All, ProjectSet::Some(_)) => ProjectSet::Some(BTreeSet::new()),
            (ProjectSet::Some(old), ProjectSet::Some(n)) => {
                ProjectSet::Some(n.difference(old).copied().collect())
            }
        };
        let added = scoped(&self.s, &self.filter.targets(&fresh), &self.filter, &new).await?;
        self.set = new;
        for e in added {
            let known = key(&e).is_some_and(|(id, _)| self.known.contains_key(&id));
            if !known && !self.item(e).await {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The watch until it ends. The drain ends it whatever it is waiting on, a full channel
    /// included (a client that stopped reading); its last status is sent only if there is room
    /// for it (gate 3 round 4). Whichever branch ended the watch, if the drain has started by
    /// then the client is told so: `events` also returns on the drain's cancellation, and a
    /// cancellation landing between the two checks of one poll would otherwise end the stream
    /// with no status, a clean end where `UNAVAILABLE` is promised (SPA-633).
    async fn pump(self, sub: Subscription<AgentEvent>) {
        let (closing, last) = (self.s.drain.closing(), self.tx.clone());
        tokio::select! {
            biased;
            () = closing.cancelled() => {}
            () = self.events(sub) => {}
        }
        closing_status(&closing, &last);
    }

    async fn events(mut self, mut sub: Subscription<AgentEvent>) {
        let closing = self.s.drain.closing();
        loop {
            let next = tokio::select! {
                biased;
                () = closing.cancelled() => return,
                () = self.tx.closed() => return,
                next = sub.next() => next,
            };
            let open = match next {
                None => return,
                Some(Err(e)) => {
                    let _ = self.tx.send(Err(e.into())).await;
                    return;
                }
                Some(Ok(WatchItem::Snapshot(e))) => self.item(e).await,
                Some(Ok(WatchItem::SnapshotEnd { resume })) => {
                    self.last = resume;
                    self.send(Event::SnapshotEnd(SnapshotEnd {})).await
                }
                Some(Ok(WatchItem::Delta { item, resume })) => {
                    self.last = resume;
                    self.item(item).await
                }
                Some(Ok(WatchItem::Heartbeat)) => {
                    let server_time = Some(ts(self.s.clock.now()));
                    self.send(Event::Heartbeat(Heartbeat { server_time })).await
                }
                Some(Ok(WatchItem::Rescope)) => match self.rescope(&mut sub).await {
                    Ok(open) => open,
                    Err(e) => {
                        let _ = self.tx.send(Err(e.into())).await;
                        return;
                    }
                },
            };
            if !open {
                return;
            }
        }
    }
}

/// A stream's last word once the drain has started (the watch's and the tool logs'): `ShuttingDown` (`UNAVAILABLE`), sent only
/// if there is room for it; nothing while the drain has not started.
pub(super) fn closing_status<T>(
    closing: &tokio_util::sync::CancellationToken,
    last: &mpsc::Sender<Result<T, tonic::Status>>,
) {
    if closing.is_cancelled() {
        let _ = last.try_send(Err(ApiError::ShuttingDown.into()));
    }
}

impl AgentServiceApi {
    /// The handlers over `services` (`None`: every M08h RPC answers `UNIMPLEMENTED`, as before).
    pub(crate) fn new(services: Option<Arc<Services>>) -> Self {
        Self { services }
    }

    async fn list(
        s: &Services,
        r: Request<ListAgentsRequest>,
    ) -> Result<ListAgentsResponse, ApiError> {
        let ResolvedScope::List(set) = &call_context(&r)?.scope else {
            return Err(ApiError::Internal);
        };
        let req = r.get_ref();
        let size = page_size(req.page_size)?;
        let fp = fingerprint("fort.v1.ListAgentsRequest", &req.encode_to_vec())?;
        let mut states = Vec::with_capacity(req.states.len());
        for raw in &req.states {
            states.push(
                status(*raw)
                    .ok_or_else(|| ApiError::invalid("states", "must be a known agent state"))?,
            );
        }
        let mut after = resume_at(&req.page_token, LIST, fp)?;
        let project = match filter_project(s, set, &req.project).await? {
            Some(p) => Some(p),
            None => match set {
                ProjectSet::Some(ids) if ids.is_empty() => {
                    return Ok(ListAgentsResponse::default());
                }
                ProjectSet::Some(ids) if ids.len() == 1 => ids.first().copied(),
                _ => None,
            },
        };
        let one_state = match states.as_slice() {
            [one] => Some(*one),
            _ => None,
        };
        let mut rows = Vec::new();
        // Each store page asks only for what is still missing, so the page ends on a store page
        // boundary and the next token skips no row the filters would have kept.
        let next = loop {
            let need = size.saturating_sub(u32::try_from(rows.len()).unwrap_or(u32::MAX));
            let q = AgentQuery {
                org: s.deps.org.clone(),
                project,
                status: one_state,
                include_deleted: req.include_deleted,
                page: Page { limit: need, after },
            };
            let page = s.deps.agents.list(q).await.map_err(page_error)?;
            let kept = |a: &AgentRecord| {
                set.contains(&a.agent.project_id)
                    && (states.is_empty() || states.contains(&a.status))
            };
            rows.extend(page.items.into_iter().filter(kept));
            match page.next {
                Some(n) if rows.len() < usize::try_from(size).unwrap_or(usize::MAX) => {
                    after = Some(n);
                }
                next => break next,
            }
        };
        let live = live_index(s).await?;
        let agents: Result<Vec<_>, _> = rows.iter().map(|a| show(s, a, &live)).collect();
        Ok(ListAgentsResponse {
            agents: agents?,
            next_page_token: next_token(LIST, fp, next.as_ref()),
        })
    }

    async fn get(s: &Services, r: Request<GetAgentRequest>) -> Result<GetAgentResponse, ApiError> {
        // AGENT-scoped: the layer checked the agent's project.
        let ResolvedScope::Target(AuthzTarget::Project(p)) = call_context(&r)?.scope else {
            return Err(ApiError::Internal);
        };
        let id: AgentId = parse_id("agent_id", &r.get_ref().agent_id)?;
        let rec = s.deps.agents.get(id).await?.ok_or(ApiError::NotFound)?;
        if rec.agent.project_id != p {
            return Err(ApiError::NotFound);
        }
        let live = s.deps.sandboxes.live_for_agent(id).await?;
        let agent = crate::convert::agent::agent(&rec, live.as_ref(), s.deps.stops.is_stopped(id))?;
        Ok(GetAgentResponse { agent: Some(agent) })
    }

    async fn watch(
        s: &Arc<Services>,
        r: Request<WatchAgentsRequest>,
    ) -> Result<BoxStream<WatchAgentsResponse>, ApiError> {
        let ctx = call_context(&r)?;
        let (ResolvedScope::List(set), RulePermission::Perm(perm)) =
            (&ctx.scope, ctx.rule.permission)
        else {
            return Err(ApiError::Internal);
        };
        let set = set.clone();
        let caller = ctx.caller.clone().ok_or(ApiError::Internal)?;
        let req = r.get_ref();
        let filter = Filter {
            project: filter_project(s, &set, &req.project).await?,
            ids: agent_ids(&req.agent_ids)?,
        };
        let watching = Watching::new(s);
        // The layer's scope was read before this subscription existed, so a rescope in between
        // would be missed (gate 3 round 4). The projects are read again once the subscription
        // is registered: inside the snapshot read (which runs after it), or right after it on a
        // resume, and that set filters everything this watch yields.
        let fresh: Arc<std::sync::Mutex<Option<ProjectSet>>> = Arc::default();
        let snapshot = {
            let (fresh, filter, caller) = (fresh.clone(), &filter, &caller);
            async move {
                let set = s.authz.allowed_projects(caller, perm);
                let rows = scoped(s, &filter.targets(&set), filter, &set).await;
                *fresh.lock().map_err(|_| ApiError::Internal)? = Some(set);
                rows
            }
        };
        let mut sub = s
            .hub
            .subscribe(&req.resume_token, snapshot, filter.visible(set.clone()))
            .await?;
        let read = fresh.lock().map_err(|_| ApiError::Internal)?.take();
        let snapshot_read = read.is_some();
        let set = read.unwrap_or_else(|| s.authz.allowed_projects(&caller, perm));
        sub.set_visible(filter.visible(set.clone()));
        let targets = filter.targets(&set);
        let mut known = HashMap::new();
        let mut last = String::new();
        if !snapshot_read {
            // A valid resume: the client kept what its earlier connection got, or gets it in the
            // replayed deltas; only the ids are read, nothing is sent.
            for r in records(s, &targets, &filter, &set, true).await? {
                known.insert(r.agent.id, r.agent.project_id);
            }
            last.clone_from(&req.resume_token);
        }
        let (tx, rx) = mpsc::channel(16);
        let watch = Watch {
            s: s.clone(),
            caller,
            perm,
            filter,
            set,
            known,
            last,
            tx,
            _watching: watching,
        };
        tokio::spawn(watch.pump(sub));
        Ok(Box::pin(ReceiverStream::new(rx)))
    }
}

/// The request's `agent_ids` (empty: every agent); a malformed one is `INVALID_ARGUMENT`.
fn agent_ids(raw: &[String]) -> Result<BTreeSet<AgentId>, ApiError> {
    raw.iter().map(|id| parse_id("agent_ids", id)).collect()
}

#[tonic::async_trait]
impl AgentService for AgentServiceApi {
    async fn list_agents(
        &self,
        request: Request<ListAgentsRequest>,
    ) -> Result<Response<ListAgentsResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("AgentService.ListAgents");
        };
        Ok(Response::new(Self::list(s, request).await?))
    }

    async fn get_agent(
        &self,
        request: Request<GetAgentRequest>,
    ) -> Result<Response<GetAgentResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("AgentService.GetAgent");
        };
        Ok(Response::new(Self::get(s, request).await?))
    }

    type WatchAgentsStream = BoxStream<WatchAgentsResponse>;

    async fn watch_agents(
        &self,
        request: Request<WatchAgentsRequest>,
    ) -> Result<Response<Self::WatchAgentsStream>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("AgentService.WatchAgents");
        };
        Ok(Response::new(Self::watch(s, request).await?))
    }

    async fn restart_agent(
        &self,
        request: Request<RestartAgentRequest>,
    ) -> Result<Response<RestartAgentResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("AgentService.RestartAgent");
        };
        // On the drain, as every mutation is (gate 3 round 3).
        let (drain, s) = (s.drain.clone(), Arc::clone(s));
        let restart = drain.spawned(async move { agent_restart::restart_agent(&s, request).await });
        Ok(Response::new(restart.await?))
    }

    async fn stop_agent(
        &self,
        request: Request<StopAgentRequest>,
    ) -> Result<Response<StopAgentResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("AgentService.StopAgent");
        };
        Ok(Response::new(agent_control::stop_agent(s, request).await?))
    }

    async fn stop_all(
        &self,
        request: Request<StopAllRequest>,
    ) -> Result<Response<StopAllResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("AgentService.StopAll");
        };
        Ok(Response::new(agent_control::stop_all(s, request).await?))
    }

    async fn release_agent(
        &self,
        request: Request<ReleaseAgentRequest>,
    ) -> Result<Response<ReleaseAgentResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("AgentService.ReleaseAgent");
        };
        Ok(Response::new(
            agent_control::release_agent(s, request).await?,
        ))
    }

    async fn release_all(
        &self,
        request: Request<ReleaseAllRequest>,
    ) -> Result<Response<ReleaseAllResponse>, Status> {
        let Some(s) = &self.services else {
            return not_implemented("AgentService.ReleaseAll");
        };
        Ok(Response::new(agent_control::release_all(s, request).await?))
    }
}
