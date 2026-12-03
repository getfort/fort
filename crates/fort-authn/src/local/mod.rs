//! Local human accounts (design/18, AUTH-014…018): password sign-in, setup and change, the
//! in-memory session registry, and the verified caller only this module mints. Nothing here is
//! built unless `auth.local.enabled`.
mod apply_confirm;
mod blocklist;
mod budget;
mod challenge;
mod confirm;
mod fresh;
mod pepper;
mod policy;
mod service;
mod sessions;
mod setup;
mod temporary;
mod verified_caller;

pub use apply_confirm::{
    ApplyConfirmOutcome, ApplyConfirmationView, ApplyWidening, LocalApplyConfirmation,
};
pub use challenge::{LocalChallengeProvider, LocalVerifyError};
pub use confirm::{
    ConfirmError, ConfirmOutcome, ConfirmRefusal, ConfirmationView, LocalConfirmation,
    QuorumProgress, RecordedVote,
};
pub use pepper::{LocalPepperError, load_local_pepper};
pub use policy::{MAX_BYTES, MAX_CODE_POINTS, MIN_CODE_POINTS, PasswordRule};
pub use service::{
    LocalAuth, LocalLimits, LocalLogin, LoginOutcome, MAX_USERNAME_BYTES, SETUP_TTL, SetupHandle,
    SetupLogin,
};
pub use setup::SetupError;
pub use temporary::{
    LocalProvisioner, ProvisionError, StagedCredential, TEMPORARY_PASSWORD_CHARS, TemporaryPassword,
};
pub use verified_caller::{LocalSessionVerifier, VerifiedLocalCaller};

#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
