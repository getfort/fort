//! What the console calls to confirm an apply pre-approval with a local password (design/18 §4,
//! M08h5). Separate from [`super::LocalConfirmation`] on purpose: an approval's confirmation and
//! an apply's are different pages over different stores, so neither can complete the other
//! (AUTH-019). The trait is implemented by `fort-api`; `fort-authn` and `fort-console` cannot
//! depend on its stores. The view carries only what the page shows, built from the stored
//! snapshot of the server's own diff; every string is shown escaped, and `Debug` prints no field
//! (SEC-002).

use std::fmt;
use std::net::IpAddr;

use async_trait::async_trait;
use fort_core::local_auth::{LocalPassword, LocalSessionHandle};
use fort_core::{ChallengeId, TimestampMs};

use super::ConfirmError;

/// One widening of the diff the person is asked to confirm.
#[derive(Clone, PartialEq, Eq)]
pub struct ApplyWidening {
    /// The diff's code, e.g. `D101`.
    pub d_code: String,
    /// The project it is in, or empty for a global one.
    pub scope: String,
    /// The agent and rule, or empty.
    pub subject: String,
    /// The diff's own message.
    pub detail: String,
}

impl fmt::Debug for ApplyWidening {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplyWidening").finish_non_exhaustive()
    }
}

/// Everything the apply confirmation page shows for one challenge, from the stored snapshot.
#[derive(Clone, PartialEq, Eq)]
pub struct ApplyConfirmationView {
    /// The person who confirms, by login.
    pub approver: String,
    /// The bundle to apply.
    pub bundle_hash: String,
    /// The active bundle it replaces; empty for a first apply.
    pub base_hash: String,
    /// The active policy's IR hash; empty for a first apply.
    pub base_ir_hash: String,
    /// The new policy's IR hash.
    pub new_ir_hash: String,
    /// The widenings, in the diff's own order.
    pub widenings: Vec<ApplyWidening>,
    /// `permission@scope` pairs the apply needs.
    pub requirements: Vec<String>,
    /// When the challenge expires.
    pub expires_at: TimestampMs,
}

impl fmt::Debug for ApplyConfirmationView {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplyConfirmationView")
            .finish_non_exhaustive()
    }
}

/// What a correct confirmation did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyConfirmOutcome {
    /// The pre-approval is recorded; it can be used until `valid_until`.
    Confirmed {
        /// When it stops being usable.
        valid_until: TimestampMs,
    },
}

/// The apply confirmation page's backend.
#[async_trait]
pub trait LocalApplyConfirmation: Send + Sync {
    /// What the page shows for `challenge`, after every authority check; nothing of the row is
    /// returned before the last one passes.
    async fn preview(
        &self,
        session: &LocalSessionHandle,
        challenge: ChallengeId,
    ) -> Result<ApplyConfirmationView, ConfirmError>;

    /// Checks `password` for `challenge` and, if right, records the pre-approval it was begun for.
    async fn confirm(
        &self,
        session: &LocalSessionHandle,
        challenge: ChallengeId,
        password: &LocalPassword,
        source: IpAddr,
    ) -> Result<ApplyConfirmOutcome, ConfirmError>;
}
