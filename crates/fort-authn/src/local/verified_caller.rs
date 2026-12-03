//! A process-local verified caller cannot be constructed from HTTP input.
use crate::AuthnError;
use async_trait::async_trait;
use fort_core::identity::Caller;
use fort_core::local_auth::{CredentialEpoch, LocalSessionHandle, LocalSessionId};

/// A caller verified by the local session authority. No public constructor exists.
///
/// ```compile_fail
/// use fort_authn::local::VerifiedLocalCaller;
/// use fort_core::identity::Caller;
/// use fort_core::local_auth::{CredentialEpoch, LocalSessionId};
/// fn forge(caller: Caller, session: LocalSessionId, credential_epoch: CredentialEpoch) {
///     let _ = VerifiedLocalCaller { caller, session, credential_epoch };
/// }
/// ```
#[derive(Debug)]
pub struct VerifiedLocalCaller {
    caller: Caller,
    session: LocalSessionId,
    credential_epoch: CredentialEpoch,
}
impl VerifiedLocalCaller {
    /// Only the session registry mints one, as the last, locked step of a verification.
    pub(super) const fn new(
        caller: Caller,
        session: LocalSessionId,
        credential_epoch: CredentialEpoch,
    ) -> Self {
        Self {
            caller,
            session,
            credential_epoch,
        }
    }

    /// The authoritative caller; never assembled from client fields.
    pub const fn caller(&self) -> &Caller {
        &self.caller
    }
    /// The internal session identity.
    pub const fn session(&self) -> LocalSessionId {
        self.session
    }
    /// The credential generation verified by the authority.
    pub const fn credential_epoch(&self) -> CredentialEpoch {
        self.credential_epoch
    }
}
/// Authn-owned capability seam; no implementation is wired in this foundation.
#[async_trait]
pub trait LocalSessionVerifier: Send + Sync {
    /// Resolve the registry handle and current enabled state/epoch before issuing a capability.
    async fn verify(&self, handle: &LocalSessionHandle) -> Result<VerifiedLocalCaller, AuthnError>;
}
