//! `WatchApprovals` (design/06 §3.15): a snapshot of every approval the caller may see, then
//! changes, through the M08g hub. Authorisation is checked live at delivery (API-004): a
//! revoked binding hides the next row, and a granted one is caught up within a heartbeat.
//! Resume tokens carry the scope they covered, so a resume after any scope change reads a fresh
//! snapshot; a lost update ends every stream so that no client stays on a stale view.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use fort_config::approvals::ApprovalsConfig;
use fort_config::daemon::ApiConfig;
use fort_core::approval::{Approval, ChallengeState};
use fort_core::identity::{AuthzTarget, Caller, Permission, ProjectSet};
use fort_core::notify::ApprovalEvent;
use fort_core::{ApprovalId, ProjectId};
use fort_proto::v1::watch_approvals_response::Event;
use fort_proto::v1::{self as pb, WatchApprovalsRequest, WatchApprovalsResponse};
use fort_store::types::{ApprovalFilter, Page};
use sha2::{Digest, Sha256};
use tokio::sync::{broadcast, mpsc};
use tonic::codegen::BoxStream;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Status};

use super::approval::{ApprovalServiceApi, Inner, NameCache};
use crate::ApiMetrics;
use crate::authz::{ResolvedScope, call_context};
use crate::convert::common::ts;
use crate::error::ApiError;
use crate::watch::{WatchHub, WatchItem};

/// Rows per store page of a snapshot or a catch-up.
const PAGE: u32 = 500;

/// Tries of one approval's lookup before the pump calls it a gap.
const TRIES: u32 = 3;

/// One approval on the hub.
#[derive(Clone, Debug)]
pub(crate) struct Watched {
    project: ProjectId,
    approval: Arc<pb::Approval>,
}

/// The hub and the watcher count.
pub(crate) struct Watch {
    hub: WatchHub<Watched>,
    watchers: Arc<AtomicU32>,
    max: u32,
}

impl Watch {
    pub(crate) fn new(api: &ApiConfig, approvals: &ApprovalsConfig, m: Arc<ApiMetrics>) -> Self {
        let buffer = usize::try_from(api.watch_buffer).unwrap_or(256);
        let hub = WatchHub::new(buffer, api.watch_heartbeat.get(), "WatchApprovals", m);
        Self {
            hub,
            watchers: Arc::default(),
            max: approvals.max_watchers,
        }
    }

    /// An identity change (M07e3): every open stream ends as on a lost update and resumes from
    /// a fresh snapshot filtered by its caller's scope then.
    pub(crate) fn rescope(&self) {
        self.hub.rescope();
    }
}

/// A watcher's place; freed when its stream ends.
struct Slot(Arc<AtomicU32>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Watch {
    fn slot(&self) -> Result<Slot, ApiError> {
        let taken = self.watchers.fetch_add(1, Ordering::SeqCst);
        let slot = Slot(Arc::clone(&self.watchers));
        if taken >= self.max {
            return Err(ApiError::Exhausted {
                reason: "max_watchers",
                retry_after: Some(5),
            });
        }
        Ok(slot)
    }
}

/// `id` as the hub carries it; `Ok(None)` when it is gone.
async fn watched(
    inner: &Inner,
    id: ApprovalId,
    cache: &mut NameCache,
) -> Result<Option<Watched>, ApiError> {
    let Some((a, decisions)) = inner.parts.approvals.get(id).await? else {
        return Ok(None);
    };
    let approval = Arc::new(inner.render_with(&a, &decisions, false, cache).await?);
    Ok(Some(Watched {
        project: a.project_id,
        approval,
    }))
}

/// Publishes every approval change of the book. A lag or a lookup that keeps failing means an
/// update was lost: `rescope` refuses every older resume token and ends every stream.
pub(crate) async fn pump(inner: Arc<Inner>, events: broadcast::Receiver<ApprovalEvent>) {
    let shutdown = inner.parts.shutdown.clone();
    tokio::select! {
        () = shutdown.cancelled() => {}
        () = publish(&inner, events) => {}
    }
}

#[allow(
    clippy::cognitive_complexity,
    reason = "one match over the book's events"
)]
async fn publish(inner: &Inner, mut events: broadcast::Receiver<ApprovalEvent>) {
    let hub = &inner.watch.hub;
    loop {
        let id = match events.recv().await {
            Ok(ApprovalEvent::Opened(a)) => a.id,
            Ok(ApprovalEvent::Decided { approval, .. }) => {
                end_stale(inner, approval.id).await;
                approval.id
            }
            Ok(ApprovalEvent::Expired(id) | ApprovalEvent::Refused { id, .. }) => {
                end_stale(inner, id).await;
                id
            }
            Ok(ApprovalEvent::StepUpStarted { approval, .. }) => {
                end_stale(inner, approval).await;
                continue; // no row changes
            }
            Ok(ApprovalEvent::GrantConsumed { .. }) => continue,
            Ok(ApprovalEvent::Resync) | Err(broadcast::error::RecvError::Lagged(_)) => {
                tracing::warn!("approval feed lagged; watchers re-read");
                hub.rescope();
                continue;
            }
            Err(broadcast::error::RecvError::Closed) => return,
        };
        let mut tries = 0;
        loop {
            tries += 1;
            match watched(inner, id, &mut NameCache::default()).await {
                Ok(Some(w)) => {
                    hub.publish(w);
                    break;
                }
                Ok(None) => break,
                Err(_) if tries < TRIES => tokio::time::sleep(Duration::from_millis(100)).await,
                Err(_) => {
                    tracing::warn!(approval = %id, "approval update lost; watchers re-read");
                    hub.rescope();
                    break;
                }
            }
        }
    }
}

/// Cancels the pollers on approval `id` whose challenge the store no longer has as waiting: a
/// stop, a refusal, an expiry or a supersede ended it. A decision completes only the deciding
/// challenge, so another approver's waiting step-up keeps its poller. On a read error the
/// poller stays, and it ends at its challenge's expiry as before.
async fn end_stale(inner: &Inner, id: ApprovalId) {
    for c in inner.pollers.on_approval(id) {
        let row = inner.parts.step_ups.get(c).await;
        if matches!(row, Ok(Some(ch)) if ch.state != ChallengeState::Waiting) {
            inner.pollers.cancel(c);
        }
    }
}

/// `set` narrowed to the requested project.
fn narrowed(set: ProjectSet, project: Option<ProjectId>) -> ProjectSet {
    match project {
        None => set,
        Some(p) => ProjectSet::Some(set.contains(&p).then_some(p).into_iter().collect()),
    }
}

/// The scope a resume token was issued under: `seen`, less the projects whose rows were hidden.
fn fingerprint(seen: &ProjectSet, hidden: &BTreeSet<ProjectId>) -> String {
    let mut h = Sha256::new();
    match seen {
        ProjectSet::All => h.update(b"all"),
        ProjectSet::Some(ids) => {
            for p in ids {
                h.update(format!("{p},"));
            }
        }
    }
    h.update(b"|");
    for p in hidden {
        h.update(format!("{p},"));
    }
    h.finalize().iter().take(8).fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Every approval in `targets` (`None`: all), in any state, that `keep` admits.
async fn read(
    inner: &Inner,
    targets: &[Option<ProjectId>],
    keep: impl Fn(&Approval) -> bool,
) -> Result<Vec<Watched>, ApiError> {
    let (mut out, mut cache) = (Vec::new(), NameCache::default());
    for project in targets {
        let filter = ApprovalFilter {
            org: inner.parts.org.clone(),
            project: *project,
            agent: None,
            state: None,
        };
        let mut page = Page::first(PAGE);
        loop {
            let rows = inner.parts.approvals.list(&filter, page.clone()).await?;
            for a in rows.items.iter().filter(|a| keep(a)) {
                if let Some(w) = watched(inner, a.id, &mut cache).await? {
                    out.push(w);
                }
            }
            match rows.next {
                Some(n) => page.after = Some(n),
                None => break,
            }
        }
    }
    Ok(out)
}

/// One stream's scope state.
struct Scope {
    caller: Arc<Caller>,
    project: Option<ProjectId>,
    seen: ProjectSet,
    hidden: Arc<Mutex<BTreeSet<ProjectId>>>,
    hub_token: String,
    /// The delivery filter of the subscription, so catch-up rows are checked the same way.
    visible: Filter,
    /// A catch-up is being delivered: no token may claim its coverage yet.
    catching_up: bool,
}

/// What a catch-up's tokens carry: it never equals a fingerprint, so a resume with one reads a
/// fresh snapshot.
const CATCHING_UP: &str = "catching-up";

impl Scope {
    fn hidden(&self) -> BTreeSet<ProjectId> {
        self.hidden
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn token(&self) -> String {
        if self.catching_up {
            return format!("{}~{CATCHING_UP}", self.hub_token);
        }
        format!(
            "{}~{}",
            self.hub_token,
            fingerprint(&self.seen, &self.hidden())
        )
    }

    /// Sends the approvals newly visible since the last read: of projects granted since, and of
    /// projects whose rows a revocation hid and that are allowed again. Each row passes the
    /// live delivery check; until the last is sent no token claims the new scope. `false` when
    /// the stream ended (the client went, or a store error was sent).
    async fn catch_up(&mut self, inner: &Inner, tx: &Tx) -> bool {
        let allowed = inner
            .authz
            .allowed_projects(&self.caller, Permission::ApprovalsRead);
        let now = narrowed(allowed, self.project);
        // Taken now: a row hidden while this is delivered is caught up next time.
        let hidden =
            std::mem::take(&mut *self.hidden.lock().unwrap_or_else(PoisonError::into_inner));
        let targets: Vec<Option<ProjectId>> = match (&now, &self.seen) {
            (ProjectSet::All, ProjectSet::All) => hidden.iter().map(|p| Some(*p)).collect(),
            (ProjectSet::All, ProjectSet::Some(_)) => vec![None],
            (ProjectSet::Some(ids), seen) => ids
                .iter()
                .filter(|p| !seen.contains(p) || hidden.contains(p))
                .map(|p| Some(*p))
                .collect(),
        };
        if !targets.is_empty() {
            let keep = |a: &Approval| now.contains(&a.project_id);
            let Ok(rows) = read(inner, &targets, keep).await else {
                let _ = tx.send(Err(ApiError::StoreBusy.into())).await;
                return false;
            };
            self.catching_up = true;
            for w in rows.iter().filter(|w| (self.visible)(w)) {
                if tx.send(Ok(upsert(w, self.token()))).await.is_err() {
                    return false;
                }
            }
        }
        self.seen = now;
        self.catching_up = false;
        true
    }
}

type Filter = Arc<dyn Fn(&Watched) -> bool + Send + Sync>;

/// Whether a row may reach `caller` now (API-004): in the requested project, and
/// `approvals:read` on its project at this moment; a row refused by authorisation marks its
/// project in `hidden`.
fn delivery_filter(
    inner: &Inner,
    caller: &Arc<Caller>,
    project: Option<ProjectId>,
    hidden: &Arc<Mutex<BTreeSet<ProjectId>>>,
) -> Filter {
    let (authz, caller, hidden) = (inner.authz.clone(), caller.clone(), hidden.clone());
    Arc::new(move |w: &Watched| {
        if project.is_some_and(|p| p != w.project) {
            return false;
        }
        let target = AuthzTarget::Project(w.project);
        let ok = authz.check(&caller, Permission::ApprovalsRead, target);
        if !ok {
            let mut h = hidden.lock().unwrap_or_else(PoisonError::into_inner);
            h.insert(w.project);
        }
        ok
    })
}

fn upsert(w: &Watched, resume_token: String) -> WatchApprovalsResponse {
    WatchApprovalsResponse {
        resume_token,
        event: Some(Event::Upsert((*w.approval).clone())),
    }
}

type Tx = mpsc::Sender<Result<WatchApprovalsResponse, Status>>;

impl ApprovalServiceApi {
    pub(crate) async fn watch(
        &self,
        r: Request<WatchApprovalsRequest>,
    ) -> Result<BoxStream<WatchApprovalsResponse>, ApiError> {
        let inner = Arc::clone(self.api()?);
        let ctx = call_context(&r)?;
        let ResolvedScope::List(set) = ctx.scope.clone() else {
            return Err(ApiError::Internal);
        };
        let caller = ctx.caller.clone().ok_or(ApiError::Internal)?;
        let req = r.into_inner();
        let project = self.requested(&set, &req.project).await?;
        let slot = inner.watch.slot()?;
        let seen = narrowed(set, project);
        let hidden: Arc<Mutex<BTreeSet<ProjectId>>> = Arc::default();
        let resume = match req.resume_token.split_once('~') {
            Some((hub, fp)) if fp == fingerprint(&seen, &BTreeSet::new()) => hub.to_owned(),
            _ => String::new(),
        };
        let visible = delivery_filter(&inner, &caller, project, &hidden);
        let targets = [project];
        let keep = |a: &Approval| seen.contains(&a.project_id);
        let snapshot = read(&inner, &targets, keep);
        let sub = inner
            .watch
            .hub
            .subscribe(&resume, snapshot, visible.clone())
            .await?;
        let scope = Scope {
            caller,
            project,
            seen,
            hidden,
            hub_token: String::new(),
            visible,
            catching_up: false,
        };
        let (tx, rx) = mpsc::channel(16);
        let shutdown = inner.parts.shutdown.clone();
        let task = Arc::clone(&inner);
        inner.parts.tasks.spawn(async move {
            let _slot = slot;
            tokio::select! {
                () = shutdown.cancelled() => {
                    // Never waits: a client that stopped reading must not hold up shutdown.
                    let _ = tx.try_send(Err(ApiError::ShuttingDown.into()));
                }
                () = stream(&task, sub, scope, &tx) => {}
            }
        });
        Ok(Box::pin(ReceiverStream::new(rx)))
    }

    /// The requested project, checked against the caller's set (the name may name another
    /// project since the layer checked it); `None` for every project.
    pub(crate) async fn requested(
        &self,
        set: &ProjectSet,
        name: &str,
    ) -> Result<Option<ProjectId>, ApiError> {
        if name.is_empty() {
            return Ok(None);
        }
        let scopes = self.scopes().ok_or(ApiError::Internal)?;
        let p = scopes.project(name).await?.ok_or(ApiError::NotFound)?;
        if !set.contains(&p) {
            return Err(ApiError::Forbidden(Vec::new()));
        }
        Ok(Some(p))
    }
}

/// Sends the subscription's items until the client goes, a gap, or an error.
async fn stream(
    inner: &Inner,
    mut sub: crate::watch::Subscription<Watched>,
    mut scope: Scope,
    tx: &Tx,
) {
    while let Some(item) = sub.next().await {
        let msg = match item {
            Ok(WatchItem::Snapshot(w)) => upsert(&w, String::new()),
            Ok(WatchItem::SnapshotEnd { resume }) => {
                scope.hub_token = resume;
                WatchApprovalsResponse {
                    resume_token: scope.token(),
                    event: Some(Event::SnapshotEnd(pb::SnapshotEnd {})),
                }
            }
            Ok(WatchItem::Delta { item, resume }) => {
                scope.hub_token = resume;
                upsert(&item, scope.token())
            }
            Ok(WatchItem::Heartbeat) => {
                if !scope.catch_up(inner, tx).await {
                    return;
                }
                WatchApprovalsResponse {
                    resume_token: String::new(),
                    event: Some(Event::Heartbeat(pb::Heartbeat {
                        server_time: Some(ts(inner.clock.now())),
                    })),
                }
            }
            // This service never rescopes for authorisation: a rescope is a lost update.
            Ok(WatchItem::Rescope) => {
                let _ = tx.send(Err(ApiError::StoreBusy.into())).await;
                return;
            }
            Err(e) => {
                let _ = tx.send(Err(e.into())).await;
                return;
            }
        };
        if tx.send(Ok(msg)).await.is_err() {
            return;
        }
    }
}
