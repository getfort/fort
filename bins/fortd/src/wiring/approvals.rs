//! The approval book and the stop switch (design/03; M08i2 step 8): one notifier (Slack's, or
//! a quiet one with Slack off), the book, then `Stops` bound to it. The sweeper's timer is in
//! `tasks.rs`; start-up awaits one sweep itself (`startup/bundle.rs`).

use std::sync::Arc;

use fort_config::DaemonConfig;
use fort_core::clock::Clock;
use fort_core::identity::PermissionCheck;
use fort_core::ledger::DurableSink;
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::runtime::ReconcileTrigger;
use fort_notify_slack::SlackNotifier;
use fort_store::sqlite::SqliteStore;
use fort_warden_approvals::stop::RepoAgents;
use fort_warden_approvals::{ApprovalBook, BookDeps, Stops, StopsDeps};

use crate::startup::StartFailure;

/// The notifier with Slack off: every event is dropped, logged at debug.
struct Quiet;

impl ApprovalNotifier for Quiet {
    fn notify(&self, _ev: ApprovalEvent) {
        tracing::debug!("approval event not sent: Slack is off");
    }
}

/// The one notifier, and Slack's own handle on it when Slack is on (the same `Arc`, M14b).
pub(crate) struct Notifier {
    pub(crate) any: Arc<dyn ApprovalNotifier>,
    pub(crate) slack: Option<Arc<SlackNotifier>>,
}

pub(crate) fn notifier(cfg: &DaemonConfig) -> Notifier {
    if cfg.slack.enabled {
        let slack = SlackNotifier::new(
            usize::try_from(cfg.slack.queue_capacity).unwrap_or(usize::MAX),
            cfg.approvals.echo_step_up_to_slack,
        );
        Notifier {
            any: slack.clone(),
            slack: Some(slack),
        }
    } else {
        Notifier {
            any: Arc::new(Quiet),
            slack: None,
        }
    }
}

/// The book and the stop switch, bound to each other.
pub(crate) struct ApprovalParts {
    pub(crate) book: Arc<ApprovalBook>,
    pub(crate) stops: Arc<Stops>,
}

/// What the book and `Stops` are built from.
pub(crate) struct ApprovalInputs<'a> {
    pub(crate) cfg: &'a DaemonConfig,
    pub(crate) store: &'a SqliteStore,
    pub(crate) permissions: Arc<dyn PermissionCheck>,
    pub(crate) notifier: Arc<dyn ApprovalNotifier>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) ledger: Arc<dyn DurableSink>,
    pub(crate) reconcile: Arc<dyn ReconcileTrigger>,
}

pub(crate) fn build(i: ApprovalInputs<'_>) -> Result<ApprovalParts, StartFailure> {
    let s = Arc::new(i.store.clone());
    let book = Arc::new(ApprovalBook::new(BookDeps {
        permissions: i.permissions,
        notifier: i.notifier,
        clock: i.clock.clone(),
        approval_repo: s.clone(),
        grant_repo: s.clone(),
        step_up_repo: s.clone(),
        agent_repo: s.clone(),
        bundle_repo: s.clone(),
        identity_repo: s.clone(),
        local_accounts: Some(s.clone() as _),
        ledger: i.ledger,
        config: i.cfg.approvals.clone(),
        group_max_age: i.cfg.auth.slack_group_max_age.get(),
    }));
    let stops = Arc::new(Stops::new(StopsDeps {
        book: book.clone(),
        stop_repo: s.clone(),
        reconcile: i.reconcile,
        agents: Arc::new(RepoAgents(s)),
        clock: i.clock,
    }));
    let weak: std::sync::Weak<Stops> = Arc::downgrade(&stops);
    if !book.bind_stops(weak) {
        tracing::error!("the approval book was already bound to a stop switch");
        return Err(StartFailure {
            step: "approvals",
            exit: 1,
        });
    }
    Ok(ApprovalParts { book, stops })
}

/// Start-up: every apply step-up challenge still waiting belonged to the last process, whose
/// device flows are gone, so each ends `abandoned` before anything serves (AUTH-019).
pub(crate) async fn abandon_apply_step_ups(
    repo: &dyn fort_store::repos::ApplyStepUpRepo,
    now: fort_core::TimestampMs,
) -> Result<(), fort_store::StoreError> {
    let n = repo.abandon_waiting(now).await?;
    if n > 0 {
        tracing::info!(
            abandoned = n,
            "apply step-up challenges abandoned at start-up"
        );
    }
    Ok(())
}

/// One sweeper tick: waiting apply step-up challenges past their expiry end `failed(expired)`.
/// A failure logs and the next tick retries (correctness never depends on the tick).
pub(crate) async fn sweep_apply_step_ups(
    repo: &dyn fort_store::repos::ApplyStepUpRepo,
    now: fort_core::TimestampMs,
) {
    if let Err(error) = repo.expire_due(now, 500).await {
        tracing::warn!(%error, "apply step-up sweep failed");
    }
}
