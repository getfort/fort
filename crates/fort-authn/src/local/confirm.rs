//! What the console calls to confirm an approval with a local password (design/18 §4). The trait
//! is implemented by `fort-api`, which holds the approval book and the stores; `fort-authn` and
//! `fort-console` cannot depend on either. The types carry only what the page shows: every string
//! is shown escaped, and `Debug` never prints a call body or a comment (SEC-002).

use std::fmt;
use std::net::IpAddr;

use async_trait::async_trait;
use fort_core::approval::{Decision, GrantScope};
use fort_core::local_auth::{LocalPassword, LocalSessionHandle};
use fort_core::{ApprovalId, ChallengeId, TimestampMs};

/// Everything a confirmation page shows for one challenge (APR-017: from the stored call).
pub struct ConfirmationView {
    /// The approval.
    pub approval_id: ApprovalId,
    /// The agent's name.
    pub agent: String,
    /// The project's name.
    pub project: String,
    /// The tool server.
    pub server: String,
    /// The tool.
    pub tool: String,
    /// The fixed notice that the call is shown as stored (APR-008).
    pub notice: &'static str,
    /// The escaped, pretty-printed stored call (cut at the API's limit).
    pub arguments: String,
    /// The first bytes of the grant hash.
    pub grant_hash_prefix: String,
    /// The call was cut: it cannot be confirmed here.
    pub truncated: bool,
    /// The decision being confirmed.
    pub decision: Decision,
    /// The grant scope being confirmed.
    pub scope: GrantScope,
    /// When the approval expires.
    pub expires_at: TimestampMs,
    /// The comment given when the decision began, at most 2,048 bytes.
    pub comment: Option<String>,
    /// Present when the approval needs more than one approve (APR-025).
    pub quorum: Option<QuorumProgress>,
}

impl fmt::Debug for ConfirmationView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConfirmationView")
            .field("approval_id", &self.approval_id)
            .field("decision", &self.decision)
            .field("scope", &self.scope)
            .finish_non_exhaustive()
    }
}

/// How far a multi-person approval has got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumProgress {
    /// Approves needed.
    pub required: u32,
    /// Every recorded approve, voided ones included.
    pub votes: Vec<RecordedVote>,
}

/// One recorded approve.
#[derive(Clone, PartialEq, Eq)]
pub struct RecordedVote {
    /// The approver's display label.
    pub approver: String,
    /// When it was recorded.
    pub at: TimestampMs,
    /// False: voided (for example by a credential reset) and no longer counted.
    pub counts: bool,
}

impl fmt::Debug for RecordedVote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordedVote")
            .field("counts", &self.counts)
            .finish_non_exhaustive()
    }
}

/// What a correct confirmation did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmOutcome {
    /// Approved: the grant is live.
    Approved,
    /// Denied.
    Denied,
    /// An approve recorded below the quorum.
    Recorded {
        /// Approves that count.
        have: u32,
        /// Approves needed.
        need: u32,
    },
}

/// Why a confirmation was refused. Each is one fixed message; none repeats call data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmError {
    /// One answer for every authority failure and a stale session.
    NotFound,
    /// A wrong password; `remaining` attempts are left.
    WrongPassword {
        /// Attempts left.
        remaining: u8,
    },
    /// The decision cannot be taken.
    Refused(ConfirmRefusal),
    /// An attempt budget is spent.
    RateLimited,
    /// No hashing or attempt slot free right now.
    Busy,
    /// The store or hashing failed.
    Unavailable,
}

/// Why a decision was refused after a right password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmRefusal {
    /// The challenge or approval expired.
    Expired,
    /// The challenge was cancelled.
    Cancelled,
    /// The challenge was already used.
    AlreadyUsed,
    /// The challenge was abandoned (too many wrong passwords, or a restart).
    Abandoned,
    /// The agent is stopped.
    Stopped,
    /// The policy changed under the approval.
    PolicyChanged,
    /// The person may not decide this approval.
    NotAllowed,
    /// The approval needs an OIDC step-up.
    OidcRequired,
}

/// The confirmation page's backend.
#[async_trait]
pub trait LocalConfirmation: Send + Sync {
    /// What the page shows for `challenge`, after every authority check; nothing about the call
    /// is loaded before the last one passes.
    async fn preview(
        &self,
        session: &LocalSessionHandle,
        challenge: ChallengeId,
    ) -> Result<ConfirmationView, ConfirmError>;

    /// Checks `password` for `challenge` and, if right, takes the decision it was begun for.
    async fn confirm(
        &self,
        session: &LocalSessionHandle,
        challenge: ChallengeId,
        password: &LocalPassword,
        source: IpAddr,
    ) -> Result<ConfirmOutcome, ConfirmError>;
}
