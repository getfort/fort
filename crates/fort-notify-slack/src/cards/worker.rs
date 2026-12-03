//! The card worker's scheduler: it never waits on Slack or the store. It takes every queued
//! job whose approval has no job running, oldest first, and runs each as its own task, so one
//! approval's jobs run in event order while a slow channel, a 429 or a failing store read
//! holds up only its own approval.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::Clock;
use fort_core::approval::{Approval, ApprovalDecisionRecord, ApprovalId, ApprovalState, SlackRef};
use fort_core::identity::PrincipalId;
use fort_core::ids::{AgentId, AgentRef};
use fort_core::time::TimestampMs;
use fort_store::repos::{AgentRepo, ApprovalRepo, IdentityRepo};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::jobs;
use super::notifier::{CardDeps, Job, SlackNotifier, SlackUsers};
use crate::actions::PressDeps;
use crate::mac::ActionKey;
use crate::rate::{Channels, Keyed, SlackSend, retry};

/// How long a cache entry outlives its approval, or a terminal mark its event.
const KEEP: Duration = Duration::from_hours(1);

/// Where the action key comes from (M14a's `PressDeps` in fortd; a bare key in tests).
pub(crate) trait KeySource: Send + Sync {
    /// `slack-action.key`.
    fn action_key(&self) -> &ActionKey;
}

impl KeySource for PressDeps {
    fn action_key(&self) -> &ActionKey {
        &self.key
    }
}

impl KeySource for ActionKey {
    fn action_key(&self) -> &ActionKey {
        self
    }
}

/// Bounded caches shared by every job.
#[derive(Default)]
pub(crate) struct Memo {
    posted: HashMap<ApprovalId, (SlackRef, TimestampMs, u64)>,
    terminal: HashMap<ApprovalId, Instant>,
    seq: u64,
}

impl Memo {
    /// Records a posted card; prunes cards expired over an hour ago and keeps at most `cap`.
    pub(crate) fn insert_posted(
        &mut self,
        id: ApprovalId,
        r: SlackRef,
        expires: TimestampMs,
        now: TimestampMs,
        cap: usize,
    ) {
        self.posted
            .retain(|_, (_, exp, _)| exp.saturating_add(KEEP) > now);
        self.seq += 1;
        self.posted.insert(id, (r, expires, self.seq));
        while self.posted.len() > cap {
            let Some(oldest) = self.posted.iter().min_by_key(|(_, v)| v.2).map(|(k, _)| *k) else {
                break;
            };
            self.posted.remove(&oldest);
        }
    }

    /// Whether a card of `id` was posted (and is still cached).
    pub(crate) fn has_posted(&self, id: ApprovalId) -> bool {
        self.posted.contains_key(&id)
    }

    /// Takes the posted card of `id`.
    pub(crate) fn take_posted(&mut self, id: ApprovalId) -> Option<SlackRef> {
        self.posted.remove(&id).map(|(r, _, _)| r)
    }

    /// Marks `id` as ended before its card; prunes marks over an hour old, keeps `cap`.
    pub(crate) fn mark_terminal(&mut self, id: ApprovalId, cap: usize) {
        let now = Instant::now();
        self.terminal.retain(|_, at| *at + KEEP > now);
        self.terminal.insert(id, now);
        while self.terminal.len() > cap {
            let Some(oldest) = self
                .terminal
                .iter()
                .min_by_key(|(_, at)| **at)
                .map(|(k, _)| *k)
            else {
                break;
            };
            self.terminal.remove(&oldest);
        }
    }

    /// Whether `id` ended before its card.
    pub(crate) fn ended(&self, id: ApprovalId) -> bool {
        self.terminal.contains_key(&id)
    }

    /// Cached cards.
    #[cfg(test)]
    pub(crate) fn posted_len(&self) -> usize {
        self.posted.len()
    }
}

/// The store reads and writes the card jobs make; `Err` is a store failure. [`StoreCards`]
/// implements it over the store's repositories.
#[async_trait]
pub trait CardStore: Send + Sync {
    /// The approval as stored.
    async fn approval(&self, id: ApprovalId) -> Result<Option<Approval>, ()>;
    /// The approval's decisions, in recording order.
    async fn decisions(&self, id: ApprovalId) -> Result<Vec<ApprovalDecisionRecord>, ()>;
    /// Stores the posted card's reference.
    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), ()>;
    /// The agent's and its project's names.
    async fn agent(&self, id: AgentId) -> Result<Option<AgentRef>, ()>;
    /// A principal's display name.
    async fn display(&self, id: &PrincipalId) -> Result<Option<String>, ()>;
    /// The pending approvals, in any order; the worker's start-up posts the missing cards.
    async fn pending(&self) -> Result<Vec<Approval>, ()>;
}

/// [`CardStore`] over the store's repositories.
pub struct StoreCards {
    /// Approvals.
    pub approvals: Arc<dyn ApprovalRepo>,
    /// Agents.
    pub agents: Arc<dyn AgentRepo>,
    /// Principals.
    pub identities: Arc<dyn IdentityRepo>,
}

#[async_trait]
impl CardStore for StoreCards {
    async fn approval(&self, id: ApprovalId) -> Result<Option<Approval>, ()> {
        let got = self.approvals.get(id).await.map_err(|_| ())?;
        Ok(got.map(|(a, _)| a))
    }
    async fn decisions(&self, id: ApprovalId) -> Result<Vec<ApprovalDecisionRecord>, ()> {
        let got = self.approvals.get(id).await.map_err(|_| ())?;
        Ok(got.map(|(_, d)| d).unwrap_or_default())
    }
    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), ()> {
        self.approvals.set_slack_ref(id, r).await.map_err(|_| ())
    }
    async fn agent(&self, id: AgentId) -> Result<Option<AgentRef>, ()> {
        let got = self.agents.get(id).await.map_err(|_| ())?;
        Ok(got.map(|r| r.agent))
    }
    async fn display(&self, id: &PrincipalId) -> Result<Option<String>, ()> {
        let got = self.identities.get_principal(id).await.map_err(|_| ())?;
        Ok(got.map(|p| p.display))
    }
    async fn pending(&self) -> Result<Vec<Approval>, ()> {
        self.approvals.load_pending().await.map_err(|_| ())
    }
}

/// The card settings of `[slack]`.
pub(crate) struct Settings {
    pub(crate) channels: std::collections::BTreeMap<String, String>,
    pub(crate) default_channel: String,
    pub(crate) render_max_chars: usize,
    pub(crate) confirm_dialog: bool,
}

/// Everything a job uses.
pub(crate) struct Ctx {
    pub(crate) notifier: Arc<SlackNotifier>,
    pub(crate) store: Arc<dyn CardStore>,
    pub(crate) slack_users: Option<Arc<dyn SlackUsers>>,
    pub(crate) settings: Settings,
    pub(crate) send: Arc<dyn SlackSend>,
    pub(crate) key: Arc<dyn KeySource>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) channels: Channels,
    pub(crate) memo: Mutex<Memo>,
    pub(crate) cap: usize,
    pub(crate) shutdown: CancellationToken,
}

impl Ctx {
    /// The context of a worker over `deps`, sending through `send`.
    pub(crate) fn new(
        deps: CardDeps,
        send: Arc<dyn SlackSend>,
        (key, clock): (Arc<dyn KeySource>, Arc<dyn Clock>),
        (cap, shutdown): (usize, CancellationToken),
    ) -> Self {
        let settings = Settings {
            channels: deps.channels,
            default_channel: deps.default_channel,
            render_max_chars: deps.render_max_chars,
            confirm_dialog: deps.confirm_dialog,
        };
        Self {
            notifier: deps.notifier,
            store: deps.store,
            slack_users: deps.slack_users,
            settings,
            send,
            key,
            clock,
            channels: Channels::new(deps.rate_per_channel_per_sec),
            memo: Mutex::new(Memo::default()),
            cap: cap.max(1),
            shutdown,
        }
    }

    pub(crate) fn memo(&self) -> MutexGuard<'_, Memo> {
        self.memo.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn notifier(&self) -> &SlackNotifier {
        &self.notifier
    }
}

/// The pending approvals with no card, unexpired, oldest first; `None` when the store could
/// not be read.
async fn missing(ctx: &Ctx) -> Option<Vec<Approval>> {
    let mut pending = retry(&ctx.shutdown, || ctx.store.pending()).await?;
    let now = ctx.clock.now();
    pending
        .retain(|a| a.slack.is_none() && a.state == ApprovalState::Pending && a.expires_at > now);
    pending.sort_by_key(|a| (a.requested_at, a.id));
    Some(pending)
}

/// Whether `a`'s agent is in the probe project; an agent the store cannot name counts as one,
/// since its card could not be posted anyway.
async fn probe(ctx: &Ctx, a: &Approval) -> bool {
    match ctx.store.agent(a.agent_id).await {
        Ok(Some(agent)) => agent.project_name.is_probe(),
        Ok(None) | Err(()) => true,
    }
}

/// Posts the cards that pending approvals lack (SPA-415): opened before the last restart, or
/// dropped from a full queue. Only unexpired, non-probe approvals with no stored card, oldest
/// first, and only into free room: it never pushes out a live job.
pub(crate) async fn startup(ctx: Arc<Ctx>) {
    let Some(pending) = missing(&ctx).await else {
        if !ctx.shutdown.is_cancelled() {
            unread();
        }
        return;
    };
    let mut left = pending.len();
    for a in pending {
        if !probe(&ctx, &a).await && !ctx.notifier().outbox.try_push(Job::Post(Arc::new(a))) {
            break;
        }
        left -= 1;
    }
    if left > 0 {
        not_queued(left);
    }
}

fn unread() {
    tracing::warn!("Slack start-up: pending approvals not read; no missing cards posted");
}

fn not_queued(left: usize) {
    tracing::warn!(
        left,
        "Slack queue full at start-up; missing cards not posted"
    );
}

/// Runs the scheduler until shutdown; jobs run on `tasks`. The start-up posts run as their
/// own task, so a slow store read never holds up a live job.
pub(crate) async fn run(ctx: Arc<Ctx>, tasks: TaskTracker) {
    tasks.spawn(startup(ctx.clone()));
    loop {
        for job in ctx.notifier().outbox.take_ready() {
            let ctx = ctx.clone();
            tasks.spawn(async move {
                let key = job.key();
                jobs::run(&ctx, job).await;
                ctx.notifier().outbox.done(key);
            });
        }
        tokio::select! {
            biased;
            () = ctx.shutdown.cancelled() => return,
            () = ctx.notifier().outbox.changed() => {}
        }
    }
}

#[cfg(test)]
#[path = "worker_tests.rs"]
mod tests;
