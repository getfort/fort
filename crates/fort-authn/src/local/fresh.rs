//! `verify_fresh`: one fresh password check for a signed-in person (design/18 §4, AUTH-014).
//! It is `pub(super)`: only [`super::challenge`] calls it, with the challenge's attempt
//! reservation already held. It creates no session and changes nothing.

use std::net::IpAddr;

use fort_core::local_auth::{CredentialEpoch, LocalAuthError, LocalPassword, LocalSessionHandle};

use super::service::LocalAuth;
use super::sessions::key_of;

/// What a fresh check found. Only `Mismatch` is a wrong password; `Stale` is a session that is
/// gone, expired, disabled or at another epoch (not a guess).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FreshOutcome {
    /// The password is right for the account at this epoch.
    Verified(CredentialEpoch),
    /// A completed hash comparison that did not match.
    Mismatch,
    /// The session no longer stands.
    Stale,
    /// An attempt budget is spent.
    RateLimited,
    /// No hashing slot in time.
    Busy,
    /// The store or hashing failed.
    Unavailable,
}

impl From<LocalAuthError> for FreshOutcome {
    fn from(e: LocalAuthError) -> Self {
        match e {
            LocalAuthError::Invalid => Self::Stale,
            LocalAuthError::Unavailable => Self::Unavailable,
            LocalAuthError::Busy => Self::Busy,
            LocalAuthError::RateLimited => Self::RateLimited,
        }
    }
}

impl LocalAuth {
    /// Checks `password` against the account of `session`, as `change_password` starts: the
    /// session and its account first (a store error denies), then both budgets before any hash,
    /// then one Argon2 run under a worker permit, then the session once more, since the hash
    /// took time.
    pub(super) async fn verify_fresh(
        &self,
        session: &LocalSessionHandle,
        password: &LocalPassword,
        source: IpAddr,
    ) -> FreshOutcome {
        let (_, account) = match self.current(session).await {
            Ok(found) => found,
            Err(e) => return e.into(),
        };
        if !self.budgets.charge(source, account.username.as_str()) {
            return FreshOutcome::RateLimited;
        }
        let phc = match (&account.password_phc, account.pepper_id == self.pepper.id()) {
            (Some(p), true) => p.clone(),
            _ => return FreshOutcome::Stale,
        };
        match self.verify_hash(password, phc).await {
            Ok(true) => {}
            Ok(false) => return FreshOutcome::Mismatch,
            Err(e) => return e.into(),
        }
        // A reset, disable or sign-out during the hash: the verified epoch must still stand, and
        // the last step runs under the registry's lock (as `LocalSessionVerifier::verify`'s
        // does), so a sign-out or eviction during the final lookups is never missed.
        match self.current(session).await {
            Ok((rec, _))
                if rec.epoch == account.credential_epoch
                    && self
                        .registry
                        .mint(&key_of(session.as_bytes()), rec.epoch)
                        .is_some() =>
            {
                FreshOutcome::Verified(account.credential_epoch)
            }
            Ok(_) => FreshOutcome::Stale,
            Err(e) => e.into(),
        }
    }
}
