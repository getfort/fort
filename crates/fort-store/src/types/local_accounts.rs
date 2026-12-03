//! Local-human records and atomic credential commands (design/18).
use super::{NewBinding, PhcHash};
use fort_core::local_auth::{CredentialEpoch, LocalPerson, LocalUsername};
use fort_core::{ActorRef, OrgId, PrincipalId, TimestampMs};
/// The persisted credential phase. Only Active can authenticate a normal session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalAccountState {
    /// Private delivery has not been acknowledged.
    DeliveryPending,
    /// Temporary exchange or permanent setup is required.
    SetupRequired,
    /// Permanent password configured.
    Active,
    /// Credentials revoked; explicit root reset required.
    ResetRequired,
}
impl LocalAccountState {
    /// Stable database text.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeliveryPending => "delivery_pending",
            Self::SetupRequired => "setup_required",
            Self::Active => "active",
            Self::ResetRequired => "reset_required",
        }
    }
    /// Reject unknown persisted states.
    pub fn parse(s: &str) -> Result<Self, crate::StoreError> {
        match s {
            "delivery_pending" => Ok(Self::DeliveryPending),
            "setup_required" => Ok(Self::SetupRequired),
            "active" => Ok(Self::Active),
            "reset_required" => Ok(Self::ResetRequired),
            _ => Err(crate::StoreError::Corrupt),
        }
    }
}
/// A local-human credential; verifier Debug is redacted, never serialised to the API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalAccount {
    /// Org id.
    pub org_id: OrgId,
    /// Principal id.
    pub principal_id: PrincipalId,
    /// Username.
    pub username: LocalUsername,
    /// The person root named for the account (SPA-636); `None` for an account made before Fort
    /// kept one, which cannot confirm an approval or an apply until root records one.
    pub person: Option<LocalPerson>,
    /// Password phc.
    pub password_phc: Option<PhcHash>,
    /// Pepper id.
    pub pepper_id: String,
    /// Credential epoch.
    pub credential_epoch: CredentialEpoch,
    /// State.
    pub state: LocalAccountState,
    /// Temporary expires at.
    pub temporary_expires_at: Option<TimestampMs>,
    /// Temporary exchanged at.
    pub temporary_exchanged_at: Option<TimestampMs>,
    /// Created at.
    pub created_at: TimestampMs,
    /// Created by.
    pub created_by: ActorRef,
    /// Credential changed at.
    pub credential_changed_at: TimestampMs,
    /// Credential changed by.
    pub credential_changed_by: ActorRef,
}
/// SHA-256 of a random setup token, never the token itself.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SetupTicketHash(pub [u8; 32]);
impl std::fmt::Debug for SetupTicketHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SetupTicketHash([redacted])")
    }
}
/// A one-use setup grant, never a normal authenticated session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalSetupTicket {
    /// Token digest.
    pub hash: SetupTicketHash,
    /// Organisation.
    pub org_id: OrgId,
    /// Human account.
    pub principal_id: PrincipalId,
    /// Credential incarnation.
    pub credential_epoch: CredentialEpoch,
    /// Issued at.
    pub created_at: TimestampMs,
    /// Exclusive expiry.
    pub expires_at: TimestampMs,
    /// Consumed or invalidated at.
    pub consumed_at: Option<TimestampMs>,
}
/// Parameters to atomic principal/account/binding provision.
#[derive(Clone, Debug)]
pub struct NewLocalAccount {
    /// Id.
    pub id: PrincipalId,
    /// Org id.
    pub org_id: OrgId,
    /// Username.
    pub username: LocalUsername,
    /// The person root named for the account (SPA-636); `None` for an account made before Fort
    /// kept one, which cannot confirm an approval or an apply until root records one.
    pub person: Option<LocalPerson>,
    /// Display.
    pub display: String,
    /// Phc hash.
    pub phc_hash: PhcHash,
    /// Pepper id.
    pub pepper_id: String,
    /// Expires at.
    pub expires_at: TimestampMs,
    /// Bindings.
    pub bindings: Vec<NewBinding>,
    /// Bootstrap group seen after.
    pub bootstrap_group_seen_after: Option<TimestampMs>,
    /// Created by.
    pub created_by: ActorRef,
    /// Now.
    pub now: TimestampMs,
}
/// Root recording the person of a local account that has none (`AttestLocalPerson`, SPA-636).
#[derive(Clone, Debug)]
pub struct LocalPersonAttestation {
    /// Org id.
    pub org_id: OrgId,
    /// The account.
    pub principal_id: PrincipalId,
    /// The person.
    pub person: LocalPerson,
    /// Who records it (root's `break-glass:0`).
    pub by: ActorRef,
    /// Now.
    pub now: TimestampMs,
}
/// Compare-and-swap and audit context for a local credential operation.
#[derive(Clone, Debug)]
pub struct LocalEpochGuard {
    /// Organisation.
    pub org_id: OrgId,
    /// Human.
    pub principal_id: PrincipalId,
    /// Previously verified epoch.
    pub expected_epoch: CredentialEpoch,
    /// Actor.
    pub by: ActorRef,
    /// Clock time.
    pub now: TimestampMs,
}
/// Atomic `LocalDelivery` request; no plaintext credentials.
#[derive(Clone, Debug)]
pub struct LocalDelivery {
    /// Previously verified account and audit context.
    pub guard: LocalEpochGuard,
}
/// Atomic `LocalTemporaryExchange` request; no plaintext credentials.
#[derive(Clone, Debug)]
pub struct LocalTemporaryExchange {
    /// Previously verified account and audit context.
    pub guard: LocalEpochGuard,
    /// Ticket hash.
    pub ticket_hash: SetupTicketHash,
    /// Expires at.
    pub expires_at: TimestampMs,
}
/// Atomic `LocalPasswordActivation` request; no plaintext credentials.
#[derive(Clone, Debug)]
pub struct LocalPasswordActivation {
    /// Previously verified account and audit context.
    pub guard: LocalEpochGuard,
    /// Ticket hash.
    pub ticket_hash: SetupTicketHash,
    /// Phc hash.
    pub phc_hash: PhcHash,
    /// Pepper id.
    pub pepper_id: String,
}
/// Atomic `LocalPasswordChange` request; no plaintext credentials.
#[derive(Clone, Debug)]
pub struct LocalPasswordChange {
    /// Previously verified account and audit context.
    pub guard: LocalEpochGuard,
    /// Phc hash.
    pub phc_hash: PhcHash,
    /// Pepper id.
    pub pepper_id: String,
}
/// Atomic `LocalTemporaryReset` request; no plaintext credentials.
#[derive(Clone, Debug)]
pub struct LocalTemporaryReset {
    /// Previously verified account and audit context.
    pub guard: LocalEpochGuard,
    /// Phc hash.
    pub phc_hash: PhcHash,
    /// Pepper id.
    pub pepper_id: String,
    /// Expires at.
    pub expires_at: TimestampMs,
}
/// Atomic `LocalCredentialRevocation` request; no plaintext credentials.
#[derive(Clone, Debug)]
pub struct LocalCredentialRevocation {
    /// Previously verified account and audit context.
    pub guard: LocalEpochGuard,
}

/// What `provision_bootstrap` found (M25d): the first administrator was created, or the
/// installation already has one.
#[derive(Clone, Debug)]
pub enum BootstrapProvision {
    /// The account was created in `delivery_pending`, bound `admin @ global`.
    Created(Box<LocalAccount>),
    /// Nothing was written. `pending` is set when every enabled direct administrator is a local
    /// account still in `delivery_pending` and no group holds the role: the interrupted
    /// first-account install, which a root `reset` of that principal recovers.
    AdminExists {
        /// One of those pending accounts.
        pending: Option<PrincipalId>,
    },
}
