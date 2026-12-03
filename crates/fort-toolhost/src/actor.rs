//! One tool server's state machine (design/10 §3.4). The actor holds at most a serving rev, a
//! rev N+1 being rolled in (`replace.rs`) and the rev it replaced while that drains. Every
//! container is in exactly one place: one of those slots or `leftovers`; a teardown takes it out
//! of its slot (its timer goes with it) and withdraws the endpoint before any fallible call. The
//! endpoint is published only after a health success with the rev's sealed relay token stored.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use fort_core::ledger::payload::{EntryBody, ToolRestartCause};
use fort_core::toolhost::{SpecHash, ToolHostErrorKind as Kind, ToolServerId, ToolServerStatus};
use fort_core::toolhost::{ToolServerName, ToolServerState as S};
use fort_core::{BundleHash, ProjectId};
use fort_store::types::SealedBlob;
use tokio::sync::{mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::{Duration, Instant, sleep_until};

use crate::container::builder::Print;
use crate::container::{ContainerInfo, ImageInfo};
use crate::endpoints::Serving;
use crate::events::ActorEvent;
use crate::host::ToolHostError;
use crate::lifecycle::{Context, Shared, desired_hash};
use crate::replace::LogSource;
use crate::spec::ToolServerSpec;

pub(crate) enum Msg {
    Ensure(
        Box<ToolServerSpec>,
        oneshot::Sender<Result<ToolServerStatus, ToolHostError>>,
    ),
    Remove(oneshot::Sender<Result<(), ToolHostError>>),
    /// This server's labelled containers at start-up (`adopt.rs`).
    Adopt(
        Box<ToolServerSpec>,
        Vec<ContainerInfo>,
        oneshot::Sender<Result<ToolServerStatus, ToolHostError>>,
    ),
    /// From the pull task of rev `rev` (replace only).
    Pulled {
        rev: u32,
        image: Result<ImageInfo, ToolHostError>,
    },
    /// `ToolService.RestartTool`: a rolling replace with the same spec (`None`: nothing to do).
    Restart(oneshot::Sender<Result<Option<ToolServerStatus>, ToolHostError>>),
    /// `ToolService.GetToolLogs`: the container to read and what redacts it.
    LogSource(oneshot::Sender<Result<Option<LogSource>, ToolHostError>>),
}

pub(crate) fn spawn(shared: Arc<Shared>, id: ToolServerId) -> mpsc::Sender<Msg> {
    let (tx, rx) = mpsc::channel(16);
    let (ev_tx, ev_rx) = mpsc::channel(64);
    let missed = Arc::new(AtomicBool::new(false));
    shared.routes.add_actor(id, ev_tx, missed.clone());
    let actor = Actor {
        shared,
        id,
        me: tx.downgrade(),
        missed,
        key: None,
        running: None,
        next: None,
        draining: None,
        startup_failure: None,
        is_probe: false,
        state: S::Pulling,
        last_error: None,
        hash: SpecHash::from_bytes([0; 32]),
        last_rev: 0,
        stopping: false,
        leftovers: Vec::new(),
        update: None,
        unadopted: Vec::new(),
        adopt_error: None,
        held_restarts: None,
        replace_cause: ToolRestartCause::SpecChanged,
    };
    tokio::spawn(actor.run(rx, ev_rx));
    tx
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Starting,
    Healthy,
    Unhealthy,
    Restarting,
    CrashLoop,
    Draining,
}

/// One container this actor runs.
pub(crate) struct Running {
    pub spec: ToolServerSpec,
    pub container_id: String,
    pub rev: u32,
    /// This rev's counter, kept for its whole life.
    pub serving: Serving,
    pub sealed: SealedBlob,
    pub hash: SpecHash,
    pub bundle_hash: BundleHash,
    pub phase: Phase,
    /// The next action for this container: a check, a restart, a retry or a drain poll.
    pub due: Option<Instant>,
    /// The last (re)start; the start deadline counts from it.
    pub started: Instant,
    pub failures: u32,
    /// Its token is stored and its endpoint was published at least once.
    pub served: bool,
    /// Starting because of an address change or a stale `die`, not a restart.
    pub rechecking: bool,
    pub unhealthy_since: Option<Instant>,
    pub restarts: u32,
    /// Restart times inside `crashloop_window_secs`.
    pub window: VecDeque<Instant>,
    pub crash_looping: bool,
    pub restart_cause: ToolRestartCause,
    pub exit_code: Option<i64>,
    pub drain_deadline: Option<Instant>,
    /// Draining only: N+1's rev and container, captured at the switch.
    pub successor: Option<(u32, String)>,
    /// Fingerprints of the credentials this process's builder injected, in the spec's order;
    /// `None` for an adopted container, which it did not build.
    pub cred_prints: Option<Vec<Print>>,
}

impl Running {
    #[allow(clippy::too_many_arguments, reason = "one container's identity")]
    pub fn new(
        spec: ToolServerSpec,
        container_id: String,
        rev: u32,
        serving: Serving,
        sealed: SealedBlob,
        hash: SpecHash,
        bundle_hash: BundleHash,
    ) -> Self {
        Self {
            spec,
            container_id,
            rev,
            serving,
            sealed,
            hash,
            bundle_hash,
            phase: Phase::Starting,
            due: None,
            started: Instant::now(),
            failures: 0,
            served: false,
            rechecking: false,
            unhealthy_since: None,
            restarts: 0,
            window: VecDeque::new(),
            crash_looping: false,
            restart_cause: ToolRestartCause::Crash,
            exit_code: None,
            drain_deadline: None,
            successor: None,
            cred_prints: None,
        }
    }

    /// Every entry into Starting resets the start deadline and the check timer together.
    pub fn enter_starting(&mut self, rechecking: bool, poll: Duration) {
        let now = Instant::now();
        (self.phase, self.started, self.failures) = (Phase::Starting, now, 0);
        (self.rechecking, self.due) = (rechecking, Some(now + poll));
    }
}

pub(crate) enum Next {
    /// The pull task of rev `rev` runs; `abort` stops it.
    Pulling {
        rev: u32,
        spec: Box<ToolServerSpec>,
        ctx: Context,
        hash: SpecHash,
        abort: AbortHandle,
    },
    /// Created and started beside the serving rev.
    Starting(Box<Running>),
}

impl Next {
    pub fn rev(&self) -> u32 {
        match self {
            Self::Pulling { rev, .. } => *rev,
            Self::Starting(r) => r.rev,
        }
    }

    pub fn hash(&self) -> SpecHash {
        match self {
            Self::Pulling { hash, .. } => *hash,
            Self::Starting(r) => r.hash,
        }
    }
}

pub(crate) struct UpdateFailure {
    pub hash: SpecHash,
    pub kind: Kind,
    pub retry_at: Instant,
    pub backoff: Duration,
    /// An operator's replace with the serving hash, retried until it succeeds.
    pub forced: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Slot {
    Serving,
    Next,
    Draining,
}

const SLOTS: [Slot; 3] = [Slot::Serving, Slot::Next, Slot::Draining];

pub(crate) enum Target {
    Id(String),
    /// A failed create may still have made it (name, rev): removed only if its labels say so.
    Name(String, u32),
}

/// A container Fort no longer wants, in no slot: no timer, no phase, no route.
pub(crate) struct Leftover {
    pub target: Target,
    /// A graceful stop before the forced remove.
    pub stop_first: bool,
    /// Appended once the container is gone (its identity captured when it was retired).
    pub record: Option<Box<EntryBody>>,
}

pub(crate) struct Actor {
    pub startup_failure: Option<crate::startup::cache::AttemptKey>,
    pub is_probe: bool,
    pub shared: Arc<Shared>,
    pub id: ToolServerId,
    pub me: mpsc::WeakSender<Msg>,
    pub missed: Arc<AtomicBool>,
    /// The endpoint-table key, from the first `ensure`.
    pub key: Option<(ProjectId, ToolServerName)>,
    /// The serving rev, or the only one.
    pub running: Option<Running>,
    pub next: Option<Next>,
    /// The replaced rev, while it drains.
    pub draining: Option<Running>,
    /// The state when nothing runs (Pulling, Failed, Stopped).
    pub state: S,
    pub last_error: Option<Kind>,
    pub hash: SpecHash,
    /// The highest rev this actor created; revs only grow.
    pub last_rev: u32,
    /// A `remove` is under way, or failed and waits for another: teardown only.
    pub stopping: bool,
    pub leftovers: Vec<Leftover>,
    pub update: Option<UpdateFailure>,
    /// Containers found at adoption that a failed lookup left undecided: no slot, no route.
    pub unadopted: Vec<ContainerInfo>,
    /// The error kind adoption set, cleared once they are settled.
    pub adopt_error: Option<Kind>,
    /// The row's restart count while containers wait, so no status stores a zero over it;
    /// `None` until the row is read.
    pub held_restarts: Option<u32>,
    /// Why the pending replace runs: recorded when its predecessor drains.
    pub replace_cause: ToolRestartCause,
}

impl Actor {
    async fn run(mut self, mut rx: mpsc::Receiver<Msg>, mut ev: mpsc::Receiver<ActorEvent>) {
        loop {
            if self.missed.swap(false, Ordering::AcqRel) {
                self.resync().await;
            }
            let due = self.due();
            tokio::select! {
                msg = rx.recv() => match msg {
                    None => break,
                    Some(msg) => self.handle(msg).await,
                },
                Some(e) = ev.recv() => self.on_event(e).await,
                () = async { sleep_until(due.unwrap_or_else(Instant::now)).await },
                    if due.is_some() => self.tick().await,
            }
        }
        // A pull never outlives its actor.
        if let Some(Next::Pulling { abort, .. }) = &self.next {
            abort.abort();
        }
    }

    async fn handle(&mut self, msg: Msg) {
        match msg {
            Msg::Ensure(spec, reply) => {
                let _ = reply.send(self.ensure(*spec).await);
            }
            Msg::Remove(reply) => {
                let _ = reply.send(self.remove().await);
            }
            Msg::Adopt(spec, found, reply) => {
                let _ = reply.send(self.adopt(*spec, found).await);
            }
            Msg::Pulled { rev, image } => self.pulled(rev, image).await,
            Msg::Restart(reply) => {
                let _ = reply.send(self.restart().await);
            }
            Msg::LogSource(reply) => {
                let _ = reply.send(Ok(self.log_source()));
            }
        }
    }

    pub fn slot(&self, s: Slot) -> Option<&Running> {
        match s {
            Slot::Serving => self.running.as_ref(),
            Slot::Next => match &self.next {
                Some(Next::Starting(r)) => Some(r),
                _ => None,
            },
            Slot::Draining => self.draining.as_ref(),
        }
    }

    pub fn slot_mut(&mut self, s: Slot) -> Option<&mut Running> {
        match s {
            Slot::Serving => self.running.as_mut(),
            Slot::Next => match &mut self.next {
                Some(Next::Starting(r)) => Some(r),
                _ => None,
            },
            Slot::Draining => self.draining.as_mut(),
        }
    }

    pub fn slot_of(&self, cid: &str) -> Option<Slot> {
        SLOTS
            .into_iter()
            .find(|s| self.slot(*s).is_some_and(|r| r.container_id == cid))
    }

    fn due(&self) -> Option<Instant> {
        SLOTS
            .into_iter()
            .filter_map(|s| self.slot(s).and_then(|r| r.due))
            .min()
    }

    /// Runs what is due; a container an earlier step moved waits for the next turn.
    async fn tick(&mut self) {
        let now = Instant::now();
        let is_due = |r: &Running| r.due.is_some_and(|d| d <= now);
        let due: Vec<(String, Phase)> = SLOTS
            .into_iter()
            .filter_map(|s| self.slot(s).filter(|r| is_due(r)))
            .map(|r| (r.container_id.clone(), r.phase))
            .collect();
        for (cid, phase) in due {
            let Some(slot) = self.slot_of(&cid) else {
                continue;
            };
            if !self
                .slot(slot)
                .is_some_and(|r| r.phase == phase && is_due(r))
            {
                continue;
            }
            match phase {
                Phase::Starting | Phase::Healthy | Phase::Unhealthy => self.check(slot).await,
                Phase::Restarting | Phase::CrashLoop => self.relaunch().await,
                Phase::Draining => self.drain_poll().await,
            }
        }
    }

    pub fn status(&self) -> ToolServerStatus {
        let r = self.running.as_ref();
        let pending = self.next.as_ref().map(|n| match n {
            Next::Pulling { hash, .. } => (S::Pulling, None, *hash),
            Next::Starting(n) => (S::Starting, Some(n.container_id.clone()), n.hash),
        });
        let state = match r {
            _ if self.stopping => S::Stopping,
            Some(r) => match r.phase {
                Phase::CrashLoop => S::CrashLoop,
                Phase::Restarting | Phase::Starting => S::Starting,
                Phase::Unhealthy => S::Unhealthy,
                Phase::Healthy if self.update.is_some() => S::UpdateFailed,
                Phase::Healthy | Phase::Draining => S::Healthy,
            },
            None => pending.as_ref().map_or(self.state, |p| p.0),
        };
        let pending_cid = pending.as_ref().and_then(|p| p.1.clone());
        let pending_hash = pending.as_ref().map_or(self.hash, |p| p.2);
        ToolServerStatus {
            id: self.id,
            state,
            container_id: r.map_or(pending_cid, |r| Some(r.container_id.clone())),
            endpoint: r.map(|r| r.serving.addr),
            spec_hash: r.map_or(pending_hash, |r| r.hash),
            restarts: r.map_or(self.held_restarts.unwrap_or(0), |r| r.restarts),
            last_error: self.last_error,
        }
    }

    pub async fn publish(&self) {
        // Containers wait and their row was never read: the restart count shown is not known,
        // so the row's is kept.
        let known = self.unadopted.is_empty() || self.held_restarts.is_some();
        self.shared
            .publish(self.status(), known, self.startup_failure)
            .await;
    }

    /// Publishes the serving rev as the endpoint (`serve`), or "known, not serving".
    pub fn endpoint(&self, serve: bool) {
        let Some((project, name)) = self.key.clone() else {
            return;
        };
        let r = self.running.as_ref().filter(|_| serve);
        let serving = r.map(|r| r.serving.clone());
        self.shared.endpoints.set(project, name, serving);
    }

    pub async fn record(&self, body: EntryBody) {
        self.shared.record(self.id, body).await;
    }

    pub(crate) async fn ensure(
        &mut self,
        spec: ToolServerSpec,
    ) -> Result<ToolServerStatus, ToolHostError> {
        let ctx = self.shared.context(&spec).await?;
        let hash = desired_hash(&*self.shared.deps.secrets, &spec).await?;
        if self.stopping {
            // A failed `remove` left its containers; only another `remove` may touch them.
            return Err(ToolHostError::DockerUnavailable);
        }
        self.resolve_unadopted(&spec, &ctx, hash).await?;
        self.is_probe = spec.probe.is_some();
        self.key = Some((spec.project, spec.name.clone()));
        let before = self.status();
        // No `?` from here to the publish: an error after a state change is still visible.
        let r = self.dispatch(spec, ctx, hash).await;
        // An unchanged status is not an event: `subscribe` feeds the reconciler (design/06 §3.8).
        if self.status() != before {
            self.publish().await;
        }
        r.map(|()| self.status())
    }

    async fn dispatch(
        &mut self,
        spec: ToolServerSpec,
        ctx: Context,
        hash: SpecHash,
    ) -> Result<(), ToolHostError> {
        // First: a pending N+1 with no serving rev is the first-deploy candidate; no N+2 beside it.
        if self.running.is_none()
            && let Some(pending) = self.next.as_ref().map(Next::hash)
        {
            if pending == hash {
                return Ok(());
            }
            self.drop_next().await;
            self.clear_leftovers().await?;
            return self.deploy(spec, ctx, hash).await;
        }
        let Some(r) = self.running.as_ref() else {
            self.clear_leftovers().await?;
            return self.deploy(spec, ctx, hash).await;
        };
        if r.phase == Phase::CrashLoop && r.hash != hash && self.next.is_none() {
            self.teardown_serving().await?;
            return self.deploy(spec, ctx, hash).await;
        }
        if r.hash == hash
            && self
                .update
                .as_ref()
                .is_some_and(|u| u.forced && u.hash == hash)
        {
            return self.retry_forced(spec, ctx, hash).await;
        }
        if r.hash == hash {
            // The superseded update's error goes; the current rev's own failure stays.
            if let Some(u) = self.update.take()
                && self.last_error == Some(u.kind)
            {
                self.last_error = None;
            }
            self.retry_leftovers().await;
            return Ok(());
        }
        let now = Instant::now();
        let waiting = self
            .update
            .as_ref()
            .is_some_and(|u| u.hash == hash && now < u.retry_at);
        if self.next.is_some() || self.draining.is_some() || waiting {
            self.retry_leftovers().await;
            return Ok(()); // one replace at a time; a failed hash waits for its retry time
        }
        self.clear_leftovers().await?;
        // A retry of a failed `RestartTool` toward this same hash is still the operator's.
        let forced = self
            .update
            .as_ref()
            .is_some_and(|u| u.forced && u.hash == hash);
        let cause = if forced {
            ToolRestartCause::Operator
        } else {
            ToolRestartCause::SpecChanged
        };
        self.begin_replace(spec, ctx, hash, cause).await
    }

    /// An ensure that creates nothing still retries a failed cleanup: no other timer does.
    async fn retry_leftovers(&mut self) {
        if !self.leftovers.is_empty() && self.clear_leftovers().await.is_err() {
            tracing::warn!(tool_server = %self.id, "tool container not removed");
        }
    }
}
