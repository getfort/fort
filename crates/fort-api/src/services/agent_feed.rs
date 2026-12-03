//! The agent feed (API-008, design/06 §3.15): scans the agents and their live sandboxes, and
//! publishes each changed `Agent` and each removal to the shared hub. Every publish goes through
//! its one last-sent map.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_core::identity::ProjectSet;
use fort_core::{AgentId, ProjectId};
use fort_proto::v1::Agent;
use fort_store::types::{AgentQuery, AgentRecord, Page, SandboxRecord};
use tokio::sync::broadcast::error::RecvError;
use tokio_util::sync::CancellationToken;

use super::state::Services;
use crate::convert::agent::agent;
use crate::error::ApiError;

/// The store page a scan reads.
pub(crate) const SCAN_PAGE: u32 = 500;
/// The scan period while a `WatchAgents` stream is open.
const BUSY: Duration = Duration::from_secs(1);
/// The scan period otherwise: a client that resumes later still needs the changes in the ring.
const IDLE: Duration = Duration::from_secs(5);

/// The agent hub's item.
#[derive(Clone, Debug, PartialEq)]
#[allow(
    clippy::large_enum_variant,
    reason = "an upsert is the common item; boxing it would change the shared item type"
)]
pub enum AgentEvent {
    /// The agent as it is now.
    Upsert(Agent),
    /// The agent left the store (soft-deleted).
    Removed {
        /// Its id.
        id: AgentId,
        /// Its project, for the visibility filter.
        project_id: ProjectId,
    },
}

/// Every live sandbox, by agent (one read per scan or list, never one per agent).
pub(crate) async fn live_index(s: &Services) -> Result<HashMap<AgentId, SandboxRecord>, ApiError> {
    let rows = s.deps.sandboxes.live_all().await?;
    Ok(rows.into_iter().map(|r| (r.agent_id, r)).collect())
}

/// `r` as the API shows it now: its live sandbox and the stop covering it.
pub(crate) fn show(
    s: &Services,
    r: &AgentRecord,
    live: &HashMap<AgentId, SandboxRecord>,
) -> Result<Agent, ApiError> {
    let id = r.agent.id;
    agent(r, live.get(&id), s.deps.stops.is_stopped(id))
}

/// What one tick read: every live agent (with its message, unless its spec does not decode),
/// every soft-deleted one, and whether every page was read.
struct Scan {
    agents: Vec<(AgentId, ProjectId, Option<Agent>)>,
    deleted: Vec<(AgentId, ProjectId)>,
    complete: bool,
}

/// Every agent record, deleted ones included, page by page, and whether every page was read.
async fn all_records(s: &Services) -> (Vec<AgentRecord>, bool) {
    let mut out = Vec::new();
    let mut after = None;
    loop {
        let q = AgentQuery {
            org: s.deps.org.clone(),
            project: None,
            status: None,
            include_deleted: true,
            page: Page {
                limit: SCAN_PAGE,
                after,
            },
        };
        let Ok(page) = s.deps.agents.list(q).await else {
            // A missing page is not a deletion: this scan removes nothing.
            tracing::warn!("agent feed: reading the agents failed part-way");
            return (out, false);
        };
        out.extend(page.items);
        match page.next {
            Some(n) => after = Some(n),
            None => return (out, true),
        }
    }
}

/// `r` as the feed publishes it; `None` (logged without its contents) when its spec does not
/// decode, so one bad row never stops the others.
fn shown(s: &Services, r: &AgentRecord, live: &HashMap<AgentId, SandboxRecord>) -> Option<Agent> {
    let shown = show(s, r, live).ok();
    if shown.is_none() {
        let agent_id = r.agent.id;
        tracing::warn!(%agent_id, "agent feed: the agent's spec does not decode; skipped");
    }
    shown
}

/// One full scan; `None` when the live sandboxes cannot be read (a tick without them would
/// publish wrong sandbox fields).
async fn scan(s: &Services) -> Option<Scan> {
    let Ok(live) = live_index(s).await else {
        tracing::warn!("agent feed: reading the live sandboxes failed; tick skipped");
        return None;
    };
    let (rows, complete) = all_records(s).await;
    let (gone, rows): (Vec<_>, Vec<_>) = rows.iter().partition(|r| r.deleted_at.is_some());
    let agents = rows
        .iter()
        .map(|r| (r.agent.id, r.agent.project_id, shown(s, r, &live)))
        .collect();
    let deleted = gone
        .iter()
        .map(|r| (r.agent.id, r.agent.project_id))
        .collect();
    Some(Scan {
        agents,
        deleted,
        complete,
    })
}

/// The feed's state: the last message published per agent, and the deleted agents whose
/// removal is published.
#[derive(Default)]
pub(crate) struct Feed {
    last: HashMap<AgentId, (ProjectId, Agent)>,
    /// Soft-deleted agents already removed. A deleted agent not in it gets a removal even when
    /// the feed never saw it alive: a watch's own snapshot may have shown it (gate 3 round 2).
    tombstoned: HashSet<AgentId>,
}

impl Feed {
    /// A feed whose last-sent map is seeded from one scan, without publishing it, so the first
    /// tick does not flood the hub and disconnect every early watcher (sweep 3 item 22).
    pub(crate) async fn seeded(services: &Arc<Services>) -> Self {
        let mut feed = Self::default();
        let Some(scan) = scan(services).await else {
            return feed;
        };
        for (id, project, shown) in scan.agents {
            if let Some(a) = shown {
                feed.last.insert(id, (project, a));
            }
        }
        feed.tombstoned = scan.deleted.into_iter().map(|(id, _)| id).collect();
        feed
    }

    /// One scan: publishes every changed agent, a removal for each newly deleted one, and, after
    /// a complete scan, a removal for every agent gone.
    pub(crate) async fn tick(&mut self, s: &Services) {
        let Some(scan) = scan(s).await else {
            return;
        };
        let mut seen = HashSet::with_capacity(scan.agents.len());
        for (id, project, shown) in scan.agents {
            seen.insert(id);
            let Some(a) = shown else {
                continue;
            };
            if self.last.get(&id).is_none_or(|(_, sent)| *sent != a) {
                s.hub.publish(AgentEvent::Upsert(a.clone()));
                self.last.insert(id, (project, a));
            }
        }
        for (id, project_id) in scan.deleted {
            if self.tombstoned.insert(id) {
                self.last.remove(&id);
                s.hub.publish(AgentEvent::Removed { id, project_id });
            }
        }
        if !scan.complete {
            return;
        }
        let gone: Vec<AgentId> = self
            .last
            .keys()
            .filter(|id| !seen.contains(*id))
            .copied()
            .collect();
        for id in gone {
            if let Some((project_id, _)) = self.last.remove(&id) {
                s.hub.publish(AgentEvent::Removed { id, project_id });
            }
        }
    }

    /// Runs until `cancel`: a scan on every stop change, on a wake-up through `services.feed`,
    /// and every 1 s while a `WatchAgents` stream is open (else every 5 s).
    pub(crate) async fn run(mut self, services: Arc<Services>, cancel: CancellationToken) {
        let mut stops = services.deps.stops.subscribe();
        let mut stops_open = true;
        loop {
            let busy = services.watchers.load(Ordering::SeqCst) > 0;
            let period = if busy { BUSY } else { IDLE };
            tokio::select! {
                () = cancel.cancelled() => return,
                r = stops.recv(), if stops_open => {
                    // Lagging behind only means several changes: one scan covers them all.
                    if matches!(r, Err(RecvError::Closed)) {
                        stops_open = false;
                    }
                }
                () = services.feed.notified() => {}
                () = tokio::time::sleep(period) => {}
            }
            self.tick(&services).await;
        }
    }
}

/// The watch scans: what a watch shows: the caller's projects, the request's project and its `agent_ids`.
#[derive(Clone)]
pub(crate) struct Filter {
    /// The request's project.
    pub(crate) project: Option<ProjectId>,
    /// The request's `agent_ids` (empty: every agent).
    pub(crate) ids: BTreeSet<AgentId>,
}

pub(crate) type Visible = Arc<dyn Fn(&AgentEvent) -> bool + Send + Sync>;

pub(crate) fn key(e: &AgentEvent) -> Option<(AgentId, ProjectId)> {
    match e {
        AgentEvent::Upsert(a) => Some((a.id.parse().ok()?, a.project_id.parse().ok()?)),
        AgentEvent::Removed { id, project_id } => Some((*id, *project_id)),
    }
}

impl Filter {
    pub(crate) fn admits(&self, set: &ProjectSet, id: AgentId, p: ProjectId) -> bool {
        set.contains(&p)
            && self.project.is_none_or(|x| x == p)
            && (self.ids.is_empty() || self.ids.contains(&id))
    }

    /// The one predicate for the snapshot, resumed deltas and every later update.
    pub(crate) fn visible(&self, set: ProjectSet) -> Visible {
        let f = self.clone();
        Arc::new(move |e| key(e).is_some_and(|(id, p)| f.admits(&set, id, p)))
    }

    /// The projects a scoped scan reads within `set`: one query per project, or all at once.
    pub(crate) fn targets(&self, set: &ProjectSet) -> Vec<Option<ProjectId>> {
        match (self.project, set) {
            (Some(p), _) => set.contains(&p).then_some(Some(p)).into_iter().collect(),
            (None, ProjectSet::All) => vec![None],
            (None, ProjectSet::Some(ids)) => ids.iter().copied().map(Some).collect(),
        }
    }
}

/// Every agent record of `targets` that `filter` admits within `set`: live ones, plus the
/// soft-deleted ones when `deleted` (a resumed watch's membership: the client may still hold an
/// agent deleted while it was away, gate 3 round 6).
pub(crate) async fn records(
    s: &Services,
    targets: &[Option<ProjectId>],
    filter: &Filter,
    set: &ProjectSet,
    deleted: bool,
) -> Result<Vec<AgentRecord>, ApiError> {
    let mut out = Vec::new();
    for target in targets {
        let mut after = None;
        loop {
            let q = AgentQuery {
                org: s.deps.org.clone(),
                project: *target,
                status: None,
                include_deleted: deleted,
                page: Page {
                    limit: SCAN_PAGE,
                    after,
                },
            };
            let page = s.deps.agents.list(q).await?;
            let admitted = |r: &AgentRecord| filter.admits(set, r.agent.id, r.agent.project_id);
            out.extend(page.items.into_iter().filter(admitted));
            match page.next {
                Some(n) => after = Some(n),
                None => break,
            }
        }
    }
    Ok(out)
}

/// The scoped scan a snapshot and a rescope read, as messages.
pub(crate) async fn scoped(
    s: &Services,
    targets: &[Option<ProjectId>],
    filter: &Filter,
    set: &ProjectSet,
) -> Result<Vec<AgentEvent>, ApiError> {
    let rows = records(s, targets, filter, set, false).await?;
    let live = live_index(s).await?;
    let shown: Result<Vec<_>, _> = rows.iter().map(|r| show(s, r, &live)).collect();
    Ok(shown?.into_iter().map(AgentEvent::Upsert).collect())
}
