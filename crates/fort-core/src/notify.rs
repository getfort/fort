//! `ApprovalEvent` and `ApprovalNotifier` (design/03 §2.5): how approval changes reach Slack and
//! `WatchApprovals`. `fort-warden-approvals::notify` does the broadcast fan-out.

use std::sync::Arc;

use crate::actor::ActorRef;
use crate::approval::{
    Approval, ApprovalId, Decision, GrantId, GrantScope, RefusalReason, StepUpVia,
};
use crate::ids::PrincipalId;

/// One change to an approval or its grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalEvent {
    /// A new pending approval.
    Opened(Arc<Approval>),
    /// A human decided.
    Decided {
        /// The approval after the decision.
        approval: Arc<Approval>,
        /// Who decided.
        decided_by: ActorRef,
        /// How it was confirmed.
        via: StepUpVia,
        /// The decision.
        decision: Decision,
        /// The scope granted.
        scope: GrantScope,
    },
    /// Nobody decided in time.
    Expired(ApprovalId),
    /// Fort refused it.
    Refused {
        /// The approval.
        id: ApprovalId,
        /// Why.
        reason: RefusalReason,
    },
    /// A grant was used.
    GrantConsumed {
        /// The grant.
        grant: GrantId,
        /// Its approval.
        approval: ApprovalId,
        /// Uses left.
        remaining: u32,
    },
    /// A human started a step-up (drives the Slack echo, design/03 §3.7).
    StepUpStarted {
        /// The approval.
        approval: ApprovalId,
        /// The challenger.
        principal: PrincipalId,
        /// The decision being confirmed.
        decision: Decision,
    },
    /// Sent to a subscriber that lagged: re-read the pending set.
    Resync,
}

/// Receives approval events. Non-blocking; never called on the gate's hot path.
pub trait ApprovalNotifier: Send + Sync {
    /// Delivers one event.
    fn notify(&self, ev: ApprovalEvent);
}
