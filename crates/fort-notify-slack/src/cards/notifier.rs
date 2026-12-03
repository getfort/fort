//! `SlackNotifier`, the core `ApprovalNotifier` (design/03 §2.5): it turns each approval
//! event into a Slack job on the one outgoing queue, without blocking. The book calls it only
//! for non-probe approvals (R84) and after the change committed.

use std::collections::BTreeMap;
use std::sync::Arc;

use async_trait::async_trait;
use fort_core::ActorRef;
use fort_core::approval::{
    Approval, ApprovalId, ApprovalState, Decision, GrantScope, RefusalReason,
};
use fort_core::identity::{PrincipalId, SlackUserId};
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use tokio::time::Instant;

use super::worker::CardStore;
use crate::rate::{Keyed, Outbox};

/// A principal's linked Slack user. fortd's `wiring::slack` implements it over
/// `IdentityRepo::slack_link_of`, for the configured workspace only (SPA-389).
#[async_trait]
pub trait SlackUsers: Send + Sync {
    /// The Slack user linked to `principal`; `Err` when the store failed.
    async fn slack_user_of(&self, principal: &PrincipalId) -> Result<Option<SlackUserId>, ()>;
}

/// How an approval ended, as the event said.
#[derive(Clone, Debug)]
pub(crate) enum Outcome {
    /// A human decided.
    Decided {
        by: ActorRef,
        decision: Decision,
        scope: GrantScope,
    },
    /// Nobody decided in time.
    Expired,
    /// Warden refused it.
    Refused(RefusalReason),
}

/// One Slack job.
#[derive(Clone, Debug)]
pub(crate) enum Job {
    /// Post the card of a new approval.
    Post(Arc<Approval>),
    /// Replace the card's buttons with how it ended.
    Final {
        id: ApprovalId,
        approval: Option<Arc<Approval>>,
        outcome: Outcome,
        at: Instant,
    },
    /// An approve was recorded below the quorum: update the live card with the progress.
    Progress { id: ApprovalId },
    /// DM the challenger what their step-up confirms.
    Echo {
        approval: ApprovalId,
        principal: PrincipalId,
        decision: Decision,
    },
}

impl Keyed for Job {
    fn key(&self) -> ApprovalId {
        match self {
            Self::Post(a) => a.id,
            Self::Final { id, .. } | Self::Progress { id } => *id,
            Self::Echo { approval, .. } => *approval,
        }
    }
    fn kind(&self) -> &'static str {
        match self {
            Self::Post(_) => "post",
            Self::Final { .. } => "update",
            Self::Progress { .. } => "progress",
            Self::Echo { .. } => "echo",
        }
    }
}

/// The Slack approval notifier: hand the same `Arc` to the book (`BookDeps.notifier`) and to
/// the approval service, and to [`CardDeps`] for the worker that sends its jobs.
pub struct SlackNotifier {
    pub(crate) outbox: Outbox<Job>,
    echo: bool,
}

impl std::fmt::Debug for SlackNotifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SlackNotifier")
            .field("echo", &self.echo)
            .finish_non_exhaustive()
    }
}

impl SlackNotifier {
    /// A notifier whose queue holds `queue_capacity` jobs (`slack.queue_capacity`), sending the
    /// step-up echo when `echo_step_up` (`approvals.echo_step_up_to_slack`).
    pub fn new(queue_capacity: usize, echo_step_up: bool) -> Arc<Self> {
        Arc::new(Self {
            outbox: Outbox::new(queue_capacity),
            echo: echo_step_up,
        })
    }
}

impl ApprovalNotifier for SlackNotifier {
    fn notify(&self, ev: ApprovalEvent) {
        let job = match ev {
            ApprovalEvent::Opened(a) => Job::Post(a),
            // An approve below the quorum leaves the approval pending: the card stays live.
            ApprovalEvent::Decided { approval, .. } if approval.state == ApprovalState::Pending => {
                Job::Progress { id: approval.id }
            }
            ApprovalEvent::Decided {
                approval,
                decided_by,
                decision,
                scope,
                ..
            } => Job::Final {
                id: approval.id,
                approval: Some(approval),
                outcome: Outcome::Decided {
                    by: decided_by,
                    decision,
                    scope,
                },
                at: Instant::now(),
            },
            ApprovalEvent::Expired(id) => Job::Final {
                id,
                approval: None,
                outcome: Outcome::Expired,
                at: Instant::now(),
            },
            ApprovalEvent::Refused { id, reason } => Job::Final {
                id,
                approval: None,
                outcome: Outcome::Refused(reason),
                at: Instant::now(),
            },
            ApprovalEvent::StepUpStarted {
                approval,
                principal,
                decision,
            } if self.echo => Job::Echo {
                approval,
                principal,
                decision,
            },
            // A used grant changes no card; the book sends `Resync` only to broadcast
            // subscribers, never to a notifier (plan decision 6).
            ApprovalEvent::StepUpStarted { .. }
            | ApprovalEvent::GrantConsumed { .. }
            | ApprovalEvent::Resync => return,
        };
        self.outbox.push(job);
    }
}

/// What the card worker needs besides M14a's press dependencies (key, clock).
pub struct CardDeps {
    /// The notifier whose jobs the worker sends.
    pub notifier: Arc<SlackNotifier>,
    /// Approvals, agent names and display names; [`StoreCards`](super::StoreCards) in fortd.
    pub store: Arc<dyn CardStore>,
    /// Principal → Slack user, for the echo DM; `None` until SPA-389.
    pub slack_users: Option<Arc<dyn SlackUsers>>,
    /// `slack.channels`: project name → channel id.
    pub channels: BTreeMap<String, String>,
    /// `slack.default_channel`.
    pub default_channel: String,
    /// `slack.render_max_chars`.
    pub render_max_chars: usize,
    /// `slack.confirm_dialog`.
    pub confirm_dialog: bool,
    /// `slack.rate_per_channel_per_sec`.
    pub rate_per_channel_per_sec: u32,
}
