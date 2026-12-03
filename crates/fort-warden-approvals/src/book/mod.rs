//! The `ApprovalBook` facade (design/03 §2.2): pending approvals, grants and declined
//! cooldowns, authoritative in memory and written through to the store. The hot-path bodies
//! are in `open.rs`, `pending.rs`, `grants.rs` and `declined.rs`; the startup rebuild in `rebuild.rs`;
//! decisions, rebase, sweep and the probe in M05b's files (`decide.rs`, `eligibility.rs`,
//! `probe.rs`, `rebase.rs`, `sweeper.rs`).

mod declined;
mod grants;
#[cfg(test)]
mod machine_tests;
mod open;
mod pending;
mod rebuild;
#[cfg(test)]
pub(crate) mod test_fixtures;
#[cfg(test)]
pub(crate) mod test_store;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock, PoisonError, RwLock, Weak};
use std::time::{Duration, SystemTime};

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{
    ApprovalOrigin, ApprovalState, BindingDigest, Decision, GrantKey, GrantScope, StopCode,
    StopScope, StopSwitch,
};
use fort_core::identity::PermissionCheck;
use fort_core::ledger::DurableSink;
use fort_core::ledger::Hash32;
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::policy_ir::{AskOptions, RuleId, StepUpRequirement};
use fort_core::runtime::ApplyId;
use fort_core::stepup::StepUpProof;
use fort_core::{
    AgentId, ApprovalId, BundleHash, ChallengeId, Clock, EngineId, Generation, GrantId, ProjectId,
    TimestampMs,
};
use fort_store::error::StoreError;
use fort_store::repos::{AgentRepo, ApprovalRepo, BundleRepo, GrantRepo, IdentityRepo, StepUpRepo};
use tokio::sync::broadcast;
use ulid::Ulid;

pub(crate) use declined::DeclinedIndex;
pub(crate) use grants::GrantIndex;
pub(crate) use pending::PendingIndex;

/// Distinguishes books, so a `ProbeDecider` works only on the book that issued it.
static NEXT_BOOK: AtomicU64 = AtomicU64::new(0);

/// What the book is built from.
#[derive(Clone)]
pub struct BookDeps {
    /// RBAC for check 8 (design/05 §2.13); never `fort-authz` directly (R78).
    pub permissions: Arc<dyn PermissionCheck>,
    /// Slack and `WatchApprovals` fan-out (design/03 §2.5).
    pub notifier: Arc<dyn ApprovalNotifier>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// `approvals` and `approval_decisions`: every pending-approval change is written here
    /// first (APR-014).
    pub approval_repo: Arc<dyn ApprovalRepo>,
    /// `grants`: every consume is written here first (APR-014).
    pub grant_repo: Arc<dyn GrantRepo>,
    /// `step_up_challenges`: waiting ones are abandoned at rebuild (design/03 §3.4).
    pub step_up_repo: Arc<dyn StepUpRepo>,
    /// `agents.policy_apply_id`: APR-003 rule (a) and the store's re-check of it (R73).
    pub agent_repo: Arc<dyn AgentRepo>,
    /// `applies.applied_by` and the active bundle: APR-003 rules (a) and (b).
    pub bundle_repo: Arc<dyn BundleRepo>,
    /// The deciding principal's kind and state (design/03 §3.3 check 7).
    pub identity_repo: Arc<dyn IdentityRepo>,
    /// Local accounts' recorded persons, for APR-003 by person (SPA-636): a local account barred
    /// with no person recorded bars every local decider. `None` (a book with no local accounts)
    /// refuses every local decider (fail closed, coordinator decision on #441).
    pub local_accounts: Option<Arc<dyn fort_store::repos::LocalAccountRepo>>,
    /// `clock_anomaly` on the `system` stream (APR-018, design/03 §3.16).
    pub ledger: Arc<dyn DurableSink>,
    /// `[approvals]` (design/03 §5).
    pub config: ApprovalsConfig,
    /// `auth.slack_group_max_age`: how long a principal's stored groups count when an earlier
    /// approver is checked again at quorum (design/03 §3.15, design/05 §3.6); older ones are
    /// ignored and only direct bindings count.
    pub group_max_age: Duration,
}

/// The in-memory approval book the gate uses on its hot path. Its methods live with the
/// card that fills them: this facade and `book/*` (M05a), `decide.rs`, `probe.rs`, `rebase.rs`
/// and `sweeper.rs` (M05b).
pub struct ApprovalBook {
    pub(crate) deps: BookDeps,
    pub(crate) publisher: Publisher,
    pub(crate) probe_project: RwLock<Option<ProjectId>>,
    pub(crate) probe_decider_taken: AtomicBool,
    pub(crate) id: u64,
    pub(crate) pending: Arc<PendingIndex>,
    pub(crate) grants: Arc<GrantIndex>,
    pub(crate) declined: Arc<DeclinedIndex>,
    /// The stop switch, bound after both exist (it holds the book). Unbound or gone: every
    /// agent counts as stopped.
    stops: OnceLock<Weak<dyn StopSwitch>>,
    /// False until a `rebuild` succeeds and while one runs: the indices do not mirror the store
    /// yet, so opens and consumes fail (the gate answers `arc_fail_store`) instead of counting
    /// caps from zero or missing a cooldown (APR-014).
    ready: AtomicBool,
    /// Serialises rebuilds, so one cannot mark the book ready while another is loading.
    rebuilding: tokio::sync::Mutex<()>,
    /// Bumped when a `rebase` starts and when it ends, with `rebasing` counting those in
    /// progress: an open that entered during one, or waited across one, may have been evaluated
    /// under the replaced bundle, so it fails (APR-020).
    policy_epoch: AtomicU64,
    rebasing: AtomicU64,
    /// The sweeper's clock state: the last tick's wall and monotonic times, and a
    /// `clock_anomaly` the ledger has not accepted yet (APR-018).
    pub(crate) clock_mark: std::sync::Mutex<crate::sweeper::ClockMark>,
}

/// The approval event fan-out (design/03 §2.5), cloneable into the tasks that finish store writes.
#[derive(Clone)]
pub(crate) struct Publisher {
    notifier: Arc<dyn ApprovalNotifier>,
    events: broadcast::Sender<ApprovalEvent>,
}

impl Publisher {
    /// Fans `ev` out to subscribers, and to the notifier unless `notify` is false (probe
    /// approvals, R84), after the change it reports committed.
    pub(crate) fn publish(&self, ev: ApprovalEvent, notify: bool) {
        if notify {
            self.notifier.notify(ev.clone());
        }
        // No subscriber is not an error.
        let _ = self.events.send(ev);
    }
}

impl ApprovalBook {
    /// An empty book; `rebuild` fills it before the gate opens.
    pub fn new(deps: BookDeps) -> Self {
        let publisher = Publisher {
            notifier: Arc::clone(&deps.notifier),
            events: broadcast::channel(1024).0,
        };
        Self {
            deps,
            publisher,
            probe_project: RwLock::new(None),
            probe_decider_taken: AtomicBool::new(false),
            id: NEXT_BOOK.fetch_add(1, Ordering::Relaxed),
            pending: Arc::default(),
            grants: Arc::default(),
            declined: Arc::default(),
            stops: OnceLock::new(),
            ready: AtomicBool::new(false),
            rebuilding: tokio::sync::Mutex::new(()),
            policy_epoch: AtomicU64::new(0),
            rebasing: AtomicU64::new(0),
            clock_mark: std::sync::Mutex::default(),
        }
    }

    pub(crate) fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    /// The policy epoch, or `None` while a rebase runs.
    pub(crate) fn policy_epoch(&self) -> Option<u64> {
        let epoch = self.policy_epoch.load(Ordering::SeqCst);
        (self.rebasing.load(Ordering::SeqCst) == 0).then_some(epoch)
    }

    /// Marks a rebase in progress until the guard drops (also when the rebase is cancelled).
    pub(crate) fn rebasing(&self) -> Rebasing<'_> {
        self.rebasing.fetch_add(1, Ordering::SeqCst);
        self.policy_epoch.fetch_add(1, Ordering::SeqCst);
        Rebasing(self)
    }

    pub(crate) fn set_ready(&self, ready: bool) {
        self.ready.store(ready, Ordering::SeqCst);
    }

    /// Binds the stop switch `open_or_reuse` checks first (design/03 §3.2). Called once by the
    /// fortd wiring after building `Stops` over this book; `false` when one is already bound.
    /// Until then, and after the switch is dropped, every agent counts as stopped.
    pub fn bind_stops(&self, stops: Weak<dyn StopSwitch>) -> bool {
        self.stops.set(stops).is_ok()
    }

    /// The stop covering `agent`, if any; unbound counts as a global stop (fail closed).
    pub(crate) fn stop_code(&self, agent: AgentId) -> Option<StopCode> {
        let Some(stops) = self.stops.get().and_then(Weak::upgrade) else {
            return Some(StopCode::AllStopped);
        };
        stops.is_stopped(agent).map(|scope| match scope {
            StopScope::Agent(_) => StopCode::AgentStopped,
            StopScope::All => StopCode::AllStopped,
        })
    }

    /// Approval events from now on.
    pub fn subscribe(&self) -> broadcast::Receiver<ApprovalEvent> {
        self.publisher.events.subscribe()
    }

    /// R84: the project whose approvals only `decide_probe` may decide, that `rebase` skips and
    /// that the notifier never posts; `None` outside a probe run.
    pub fn set_probe_project(&self, project: Option<ProjectId>) {
        let mut slot = self
            .probe_project
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        *slot = project;
    }

    pub(crate) fn probe_project(&self) -> Option<ProjectId> {
        *self
            .probe_project
            .read()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Fans out an event about an approval of `project` (the notifier skips the probe project).
    pub(crate) fn publish_for(&self, project: ProjectId, ev: ApprovalEvent) {
        let notify = self.probe_project() != Some(project);
        self.publisher.publish(ev, notify);
    }
}

/// A rebase in progress (see [`ApprovalBook::rebasing`]).
pub(crate) struct Rebasing<'a>(&'a ApprovalBook);

impl Drop for Rebasing<'_> {
    fn drop(&mut self) {
        self.0.policy_epoch.fetch_add(1, Ordering::SeqCst);
        self.0.rebasing.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A new id stamped with the injected clock's time, so ids sort like the book's timestamps.
pub(crate) fn new_ulid(now: TimestampMs) -> Ulid {
    let ms = u64::try_from(now.as_millis()).unwrap_or(0);
    let at = SystemTime::UNIX_EPOCH
        .checked_add(Duration::from_millis(ms))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    Ulid::from_datetime(at)
}

/// What the active bundle now says about one call (R84). Implemented by the gate over the bundle
/// it just made active, so this crate never sees the gate or the engine.
pub trait CurrentAsk: Send + Sync {
    /// The current verdict for this exact call, as the gate's step 6 would compute it.
    fn ask_options(
        &self,
        agent: AgentId,
        generation: Generation,
        call: &CanonicalCall,
    ) -> CurrentAskResult;
}

/// The answer of [`CurrentAsk::ask_options`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CurrentAskResult {
    /// It still asks, with these options.
    Ask(AskOptions),
    /// It no longer asks (allow, deny, engine error, agent not in the bundle): refuse/revoke.
    NoAsk,
    /// An agent the active bundle does not govern by design (project `fort-probe`): skipped,
    /// but only when its project is the book's probe project; otherwise treated as `NoAsk`.
    NotGoverned,
}

/// Input of [`ApprovalBook::decide`] (R86): core types only, so the API and Slack build it
/// without naming an authn type. `via`, the decider, the challenge and `step_up_ref` derive
/// from `proof`.
#[derive(Clone, Debug)]
pub struct DecisionInput {
    /// The approval.
    pub approval_id: ApprovalId,
    /// Approve or deny.
    pub decision: Decision,
    /// Once or run.
    pub scope: GrantScope,
    /// At most 512 characters; `None` from Slack.
    pub comment: Option<String>,
    /// The completed step-up.
    pub proof: StepUpProof,
    /// OIDC: the challenge row's digest; Slack: built from the MAC'd card claims.
    pub expected: BindingDigest,
    /// When the caller saw the step-up complete. Advisory: the book decides at its own clock's
    /// time, so a stale or future value can neither revive an expired approval nor stretch a
    /// grant.
    pub now: TimestampMs,
}

/// Everything needed to build an `Approval` (design/03 §3.2).
#[derive(Clone, Debug)]
pub struct OpenApproval {
    /// The agent's project.
    pub project_id: ProjectId,
    /// The agent.
    pub agent_id: AgentId,
    /// Its generation.
    pub generation: Generation,
    /// The active bundle.
    pub bundle_hash: BundleHash,
    /// The apply that made it active, from the gate's active-bundle snapshot (APR-003 rule b);
    /// `None` only for the probe project's bundle, which has no apply.
    pub opening_apply: Option<ApplyId>,
    /// The tool server.
    pub server: ServerRef,
    /// The tool.
    pub tool: String,
    /// The exact call.
    pub canonical_call: CanonicalCall,
    /// Its grant hash.
    pub grant_hash: GrantHash,
    /// The matching ask rules.
    pub rule_ids: Vec<RuleId>,
    /// The rule's `ask.expiry`; `approvals.default_ttl` when `None`.
    pub ttl: Option<Duration>,
    /// The rule's `ask.allow_run_grant`.
    pub widen_allowed: bool,
    /// The rule's `ask.step_up`.
    pub step_up: StepUpRequirement,
    /// The rule's `ask.quorum` (R110); the book raises it to `approvals.required_approvals`
    /// (R114), and a `fort-probe` approval always needs one (R113).
    pub required_approvals: u8,
    /// The gate decision that opens it.
    pub origin: ApprovalOrigin,
    /// The active bundle's engine, recorded by `approval_opened` (design/04 §2.3).
    pub engine_id: EngineId,
    /// The call hash (MCP-004), recorded by `approval_opened`.
    pub call_hash: Hash32,
}

/// A usable grant found by [`ApprovalBook::lookup_grant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantRef {
    /// The grant.
    pub id: GrantId,
    /// Its index key.
    pub key: GrantKey,
    /// Once or run.
    pub scope: GrantScope,
    /// Its approval's `step_up`: the gate does not use a grant from an `any` approval once the
    /// current ask requires OIDC (design/02 §4.2 step 7, R83).
    pub step_up: StepUpRequirement,
    /// Its approval's `required_approvals`: the gate does not use it once the current ask needs
    /// more approvers (design/02 §4.2 step 7, ENF-023).
    pub required_approvals: u8,
}

/// The result of [`ApprovalBook::consume_all`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConsumeOutcome {
    /// Every grant consumed.
    Consumed(Vec<GrantId>),
    /// Another call used one first; nothing consumed.
    LostRace,
    /// The store committed every use, but a stop, sweep or rebase revoked one of these grants
    /// while the use was written: the uses are spent and the call must not go ahead (fail
    /// closed; owner decision on #136).
    Revoked(Vec<GrantId>),
}

/// The result of [`ApprovalBook::open_or_reuse`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenOutcome {
    /// A new approval.
    Opened(ApprovalId),
    /// The pending one for the same call (ENF-008).
    Reused(ApprovalId),
    /// Too many pending (APR-007, APR-009).
    CapReached,
    /// Opened too fast (APR-010).
    RateLimited,
    /// The agent is stopped.
    AgentStopped(StopCode),
}

/// The result of [`ApprovalBook::decide`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecideOutcome {
    /// Approved; the grant is live.
    Approved {
        /// The grant.
        grant: GrantId,
    },
    /// Denied.
    Denied,
    /// An approve recorded below the quorum (APR-023): the approval stays pending, no grant.
    Recorded {
        /// Approves that count, this one included.
        have: u8,
        /// The approval's `required_approvals`.
        need: u8,
    },
}

/// What [`ApprovalBook::rebuild`] loaded.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RebuildReport {
    /// Pending approvals.
    pub pending: u32,
    /// Active grants.
    pub grants: u32,
    /// Declined cooldowns.
    pub declined: u32,
}

/// What [`ApprovalBook::rebase`] refused and revoked (`policy_changed`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RebaseReport {
    /// Refused approvals.
    pub refused: Vec<ApprovalId>,
    /// Revoked grants.
    pub revoked: Vec<GrantId>,
}

/// What [`ApprovalBook::sweep`] expired.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SweepReport {
    /// Expired approvals.
    pub expired: Vec<ApprovalId>,
    /// Expired grants.
    pub grants_expired: Vec<GrantId>,
    /// Step-up challenges that were waiting past their lifetime, now `failed(expired)`.
    pub step_ups_expired: Vec<ChallengeId>,
}

/// Why a book operation failed. Every error on the gate's path denies (ENF-011).
#[derive(thiserror::Error, Debug)]
pub enum BookError {
    /// The store failed.
    #[error("store")]
    Store(#[from] StoreError),
    /// The approval is not pending.
    #[error("approval not pending")]
    NotPending(ApprovalState),
    /// The approval expired.
    #[error("approval expired")]
    Expired,
    /// The agent is stopped.
    #[error("agent stopped")]
    Stopped,
    /// The principal may not decide this approval.
    #[error("principal may not decide this approval")]
    Ineligible(Ineligibility),
    /// The step-up does not match the approval.
    #[error("challenge does not match approval")]
    BindingMismatch,
    /// An invariant failed.
    #[error("internal")]
    Internal,
    /// The book has not been rebuilt yet (start-up rebases once it has). Only `rebase` answers
    /// it; every other readiness guard still answers `Internal`.
    #[error("book not rebuilt")]
    NotReady,
}

/// Why a principal may not decide.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Ineligibility {
    /// No `approvals:decide` on the project.
    NoPermission,
    /// The principal applied the bundle that asks (APR-003 rule a/b).
    AppliedBundle,
    /// Service accounts never decide.
    ServiceAccount,
    /// Already decided by this principal.
    AlreadyDecided,
    /// Not a human.
    NotHuman,
    /// A human decision on a `fort-probe` approval.
    ProbeOnly,
    /// `decide_probe` on any other approval.
    NotProbe,
    /// Scope `run` on an approval whose rule does not allow widening (APR-015; reported as
    /// `widen_not_allowed`).
    WidenNotAllowed,
    /// An approve whose scope differs from the approval's first approve (R111, check 11).
    ScopeMismatch,
}
