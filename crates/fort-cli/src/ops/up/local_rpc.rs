//! fortd's `LocalAdminService` over the admin socket (M25d, design/18 §6): stage a local
//! account, then finalize its delivery once the temporary password is in the private file. The
//! password is moved into a zeroising string at once and never printed or logged.

use fort_core::PrincipalId;
use fort_proto::v1::get_local_delivery_state_response::State;
use fort_proto::v1::local_admin_service_client::LocalAdminServiceClient;
use fort_proto::v1::stage_local_account_request::Mode;
use fort_proto::v1::stage_local_account_response::Outcome;
use fort_proto::v1::{
    AttestLocalPersonRequest, FinalizeLocalDeliveryRequest, FinalizeLocalDeliveryResponse,
    GetLocalDeliveryStateRequest, StageBinding, StageLocalAccountRequest,
};
use tonic::Code;
use zeroize::Zeroizing;

use super::admin::{AdminError, CallError, SocketAdmin};
use crate::client::error_detail;

/// The sub-reason fortd gives when the account's delivery is not pending at the asked epoch.
pub const STALE_EPOCH_REASON: &str = "delivery_not_pending";

/// What `FinalizeLocalDelivery` answered (M25e).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Finalized {
    /// The delivery was activated now.
    Activated,
    /// It was already active at that epoch (`already_active`).
    AlreadyActive,
}

/// Why finalize failed, with the RPC code kept so a stale epoch is a typed branch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizeError {
    /// The status code, or `None` when no status came back (unreachable, timed out).
    pub code: Option<Code>,
    /// The `ErrorDetail` sub-reason, empty when there is none.
    pub reason: String,
    /// Safe to print.
    pub text: AdminError,
}

impl FinalizeError {
    /// A failure with no status: never a stale epoch.
    pub fn other(text: impl Into<String>) -> Self {
        Self {
            code: None,
            reason: String::new(),
            text: AdminError(text.into()),
        }
    }

    /// Only `FAILED_PRECONDITION` with [`STALE_EPOCH_REASON`]; anything else is a plain failure.
    pub fn stale_epoch(&self) -> bool {
        self.code == Some(Code::FailedPrecondition) && self.reason == STALE_EPOCH_REASON
    }
}

impl std::fmt::Display for FinalizeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.text.fmt(f)
    }
}

/// `FinalizeLocalDelivery`'s answer as a [`Finalized`]; every error keeps its code and reason.
pub(super) fn finalize_outcome(
    r: Result<FinalizeLocalDeliveryResponse, CallError>,
) -> Result<Finalized, FinalizeError> {
    match r {
        Ok(resp) if resp.already_active => Ok(Finalized::AlreadyActive),
        Ok(_) => Ok(Finalized::Activated),
        Err(e) => {
            let (code, reason) = match &e {
                CallError::Status(s) => (
                    Some(s.code()),
                    error_detail(s).map(|d| d.reason).unwrap_or_default(),
                ),
                CallError::Unreachable | CallError::Timeout(_) => (None, String::new()),
            };
            Err(FinalizeError {
                code,
                reason,
                text: AdminError::from(e),
            })
        }
    }
}

/// One local account's delivery state (`GetLocalDeliveryState`, read-only).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeliveryState {
    /// Staged, not yet activated.
    DeliveryPending,
    /// Activated; the temporary password has not been replaced yet.
    SetupRequired,
    /// The person chose a permanent password.
    Active,
    /// Its credentials were revoked: nothing is usable until a reset.
    ResetRequired,
    /// The principal is disabled.
    Disabled,
    /// No such local account.
    NotFound,
}

/// The state and its credential epoch (0 for [`DeliveryState::NotFound`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Delivery {
    /// The state.
    pub state: DeliveryState,
    /// The account's current credential epoch.
    pub epoch: i64,
}

/// The answer's state; an unspecified or unknown one is an error, never a usable state.
pub(super) fn delivery_from(state: i32, epoch: i64) -> Result<Delivery, AdminError> {
    let state = match State::try_from(state) {
        Ok(State::DeliveryPending) => DeliveryState::DeliveryPending,
        Ok(State::SetupRequired) => DeliveryState::SetupRequired,
        Ok(State::Active) => DeliveryState::Active,
        Ok(State::ResetRequired) => DeliveryState::ResetRequired,
        Ok(State::Disabled) => DeliveryState::Disabled,
        Ok(State::NotFound) => DeliveryState::NotFound,
        Ok(State::Unspecified) | Err(_) => {
            return Err(AdminError(
                "the server returned an unknown delivery state".into(),
            ));
        }
    };
    Ok(Delivery { state, epoch })
}

/// What to stage.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StageRequest {
    /// The first administrator.
    Bootstrap {
        /// The account name.
        username: String,
    },
    /// A new account with `(role, scope)` bindings.
    Create {
        /// The account name.
        username: String,
        /// The person it is for (`LocalPerson`, already lowercased).
        person: String,
        /// `(role, scope)`, at least one.
        bindings: Vec<(String, String)>,
    },
    /// A new temporary password for an existing account.
    Reissue {
        /// The account's principal id.
        principal: PrincipalId,
    },
}

/// A staged account: the one time its temporary password is returned.
pub struct StagedAccount {
    /// The account's principal.
    pub principal: PrincipalId,
    /// The account name.
    pub username: String,
    /// What `finalize` must name.
    pub epoch: i64,
    /// When the password stops working, in milliseconds since the Unix epoch.
    pub expires_ms: i64,
    /// The temporary password.
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for StagedAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StagedAccount")
            .field("principal", &self.principal)
            .field("username", &self.username)
            .field("epoch", &self.epoch)
            .field("password", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// What staging answered.
#[derive(Debug)]
pub enum Staged {
    /// A password was returned.
    Account(StagedAccount),
    /// Bootstrap: an administrator already exists; nothing was written.
    AdminExists,
    /// Bootstrap: an earlier install is waiting for its delivery.
    NeedsReissue(PrincipalId),
    /// Reissue of a disabled account: its credentials were revoked, no password issued.
    CredentialsRevoked(PrincipalId),
}

/// The local-account calls `fort up` and `fort admin local` make.
#[tonic::async_trait]
pub trait LocalRpc: Send + Sync {
    /// `StageLocalAccount`.
    async fn stage(&self, req: StageRequest) -> Result<Staged, AdminError>;
    /// `FinalizeLocalDelivery`.
    async fn finalize(
        &self,
        principal: &PrincipalId,
        epoch: i64,
    ) -> Result<Finalized, FinalizeError>;
    /// `GetLocalDeliveryState` (read-only).
    async fn delivery_state(&self, principal: &PrincipalId) -> Result<Delivery, AdminError>;
    /// `AttestLocalPerson` (SPA-636). Test fakes that never record a person keep the default,
    /// which refuses.
    async fn attest(&self, _principal: &PrincipalId, _person: &str) -> Result<(), AdminError> {
        Err(bad("this server cannot record a person"))
    }
}

fn bad(what: &str) -> AdminError {
    AdminError(what.to_owned())
}

fn principal(s: &str) -> Result<PrincipalId, AdminError> {
    s.parse()
        .map_err(|_| bad("the server returned an invalid principal id"))
}

fn request(req: StageRequest) -> StageLocalAccountRequest {
    let mut r = StageLocalAccountRequest::default();
    match req {
        StageRequest::Bootstrap { username } => {
            r.mode = i32::from(Mode::Bootstrap);
            r.username = username;
        }
        StageRequest::Create {
            username,
            person,
            bindings,
        } => {
            r.mode = i32::from(Mode::Create);
            r.username = username;
            r.person = person;
            r.bindings = bindings
                .into_iter()
                .map(|(role, scope)| StageBinding { role, scope })
                .collect();
        }
        StageRequest::Reissue { principal } => {
            r.mode = i32::from(Mode::Reissue);
            r.principal_id = principal.to_string();
        }
    }
    r
}

#[tonic::async_trait]
impl LocalRpc for SocketAdmin {
    async fn stage(&self, req: StageRequest) -> Result<Staged, AdminError> {
        let req = request(req);
        let mut r = self
            .rpc(|ch| async move {
                LocalAdminServiceClient::new(ch)
                    .stage_local_account(req)
                    .await
            })
            .await?;
        // Moved out at once, so only the zeroising copy holds it.
        let password = Zeroizing::new(std::mem::take(&mut r.temporary_password));
        match Outcome::try_from(r.outcome) {
            Ok(Outcome::Staged) => {
                let expires_ms = r
                    .expires_time
                    .as_ref()
                    .map(|t| {
                        t.seconds
                            .saturating_mul(1000)
                            .saturating_add(i64::from(t.nanos / 1_000_000))
                    })
                    .ok_or_else(|| bad("no expiry in the answer"))?;
                if password.is_empty() {
                    return Err(bad("no password in the answer"));
                }
                Ok(Staged::Account(StagedAccount {
                    principal: principal(&r.principal_id)?,
                    username: r.username,
                    epoch: r.epoch,
                    expires_ms,
                    password,
                }))
            }
            Ok(Outcome::AdminExists) => Ok(Staged::AdminExists),
            Ok(Outcome::NeedsReissue) => Ok(Staged::NeedsReissue(principal(&r.principal_id)?)),
            Ok(Outcome::CredentialsRevoked) => {
                Ok(Staged::CredentialsRevoked(principal(&r.principal_id)?))
            }
            Ok(Outcome::Unspecified) | Err(_) => Err(bad("the server returned an unknown outcome")),
        }
    }

    async fn finalize(&self, id: &PrincipalId, epoch: i64) -> Result<Finalized, FinalizeError> {
        let req = FinalizeLocalDeliveryRequest {
            principal_id: id.to_string(),
            epoch,
        };
        finalize_outcome(
            self.rpc(|ch| async move {
                LocalAdminServiceClient::new(ch)
                    .finalize_local_delivery(req)
                    .await
            })
            .await,
        )
    }

    async fn attest(&self, id: &PrincipalId, person: &str) -> Result<(), AdminError> {
        let req = AttestLocalPersonRequest {
            principal_id: id.to_string(),
            person: person.to_owned(),
        };
        self.rpc(|ch| async move {
            LocalAdminServiceClient::new(ch)
                .attest_local_person(req)
                .await
        })
        .await?;
        Ok(())
    }

    async fn delivery_state(&self, id: &PrincipalId) -> Result<Delivery, AdminError> {
        let req = GetLocalDeliveryStateRequest {
            principal_id: id.to_string(),
        };
        let r = self
            .rpc(|ch| async move {
                LocalAdminServiceClient::new(ch)
                    .get_local_delivery_state(req)
                    .await
            })
            .await?;
        delivery_from(r.state, r.epoch)
    }
}

#[cfg(test)]
#[path = "local_rpc_tests.rs"]
mod tests;
