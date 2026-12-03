//! authn's own step-up surface (design/05 §2.9, design/03 §2.4, R86): [`OidcDeviceFlow`]
//! implements core `OidcStepUp`; [`SlackVerifier`] turns a Slack button press into the core
//! `StepUpProof`. Everything else (the trait, the binding, the proof, the error) is
//! `fort-core::stepup`'s. authn never calls `fort-warden-approvals` (R78).

mod check;
mod device;
mod oidc;
mod secret;
mod secrets;
mod slack;

use std::time::Duration;

use fort_core::time::TimestampMs;

pub use oidc::OidcDeviceFlow;
pub use slack::{SlackInteraction, SlackVerifier};

/// A step-up challenge's expiry: the earliest of the approval's expiry, `now +
/// challenge_max_ttl` and `now +` the IdP's `expires_in` (APR-019). The API sets the challenge
/// row's `expires_at` with it.
pub fn challenge_expires_at(
    now: TimestampMs,
    approval_expires_at: TimestampMs,
    challenge_max_ttl: Duration,
    idp_expires_in: Duration,
) -> TimestampMs {
    approval_expires_at
        .min(now.saturating_add(challenge_max_ttl))
        .min(now.saturating_add(idp_expires_in))
}

#[cfg(test)]
#[path = "tests.rs"]
pub(crate) mod tests;
