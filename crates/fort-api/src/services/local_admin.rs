//! `LocalAdminService` (M25d, design/18 §2): root-only provisioning and recovery of local human
//! accounts. **Every handler's first statement is [`Handler::require_root`]**: a peer on the admin
//! socket whose uid is 0, and nothing else. A bearer holding `identities:manage` over TCP, a
//! `fort`-group peer, a console session and a service account are all refused before the request
//! is read, so no account's existence is revealed to them. The temporary password is made by
//! fortd, returned once over the uid-0 socket, and never logged.

use std::sync::Arc;

use fort_authn::local::{LocalAuth, LocalProvisioner};
use fort_authz::IdentityService as Identity;
use fort_core::identity::{Caller, Permission};
use fort_core::local_auth::CredentialEpoch;
use fort_core::{Clock, OrgId, PrincipalId};
use fort_proto::v1::local_admin_service_server::LocalAdminService;
use fort_proto::v1::{
    AttestLocalPersonRequest, AttestLocalPersonResponse, FinalizeLocalDeliveryRequest,
    FinalizeLocalDeliveryResponse, GetLocalDeliveryStateRequest, GetLocalDeliveryStateResponse,
    StageLocalAccountRequest, StageLocalAccountResponse, get_local_delivery_state_response::State,
};
use fort_store::StoreError;
use fort_store::repos::{IdentityRepo, LocalAccountRepo};
use fort_store::types::{LocalAccountState, LocalDelivery, LocalEpochGuard};
use tonic::{Request, Response, Status};

use super::ledger_accept::admin_socket_uid;
use crate::authz::call_context;
use crate::authz::denials::DenialLog;
use crate::convert::common::parse_id;
use crate::error::ApiError;

/// What the service runs against; fortd's `wiring::local_admin` builds it, only with
/// `auth.local.enabled`.
#[derive(Clone)]
pub struct LocalAdminApi {
    pub(crate) org: OrgId,
    pub(crate) accounts: Arc<dyn LocalAccountRepo>,
    pub(crate) principals: Arc<dyn IdentityRepo>,
    pub(crate) provisioner: Arc<LocalProvisioner>,
    pub(crate) local: Arc<LocalAuth>,
    pub(crate) identity: Arc<Identity>,
    pub(crate) clock: Arc<dyn Clock>,
}

impl LocalAdminApi {
    /// The service's collaborators.
    pub fn new(
        org: OrgId,
        accounts: Arc<dyn LocalAccountRepo>,
        principals: Arc<dyn IdentityRepo>,
        local: Arc<LocalAuth>,
        identity: Arc<Identity>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            org,
            accounts,
            principals,
            provisioner: Arc::new(LocalProvisioner::new(&local)),
            local,
            identity,
            clock,
        }
    }
}

impl std::fmt::Debug for LocalAdminApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalAdminApi").finish_non_exhaustive()
    }
}

/// Proof that [`Handler::require_root`] passed: only it can make one.
pub(crate) struct Root(());

/// The handlers.
#[derive(Clone)]
pub struct LocalAdminServiceApi {
    api: Option<LocalAdminApi>,
    denials: Arc<DenialLog>,
}

impl std::fmt::Debug for LocalAdminServiceApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalAdminServiceApi")
            .finish_non_exhaustive()
    }
}

/// The named type of the first statement of each handler.
pub(crate) struct Handler;

impl Handler {
    /// Admits only the admin socket's uid 0 (one exhaustive match in `admin_socket_uid`, which
    /// names every way a caller can authenticate). Any other caller is refused and recorded with
    /// who it really is; an inconsistent principal and way of authenticating has no real actor
    /// and is refused without a record that would name uid 0.
    fn require_root<T>(denials: &DenialLog, r: &Request<T>, rpc: &str) -> Result<Root, ApiError> {
        let caller = call_context(r)?.caller.clone().ok_or(ApiError::Internal)?;
        if admin_socket_uid(&caller) == Some(0) {
            return Ok(Root(()));
        }
        record_denial(denials, &caller, rpc);
        Err(ApiError::Forbidden(Vec::new()))
    }
}

fn record_denial(denials: &DenialLog, caller: &Caller, rpc: &str) {
    use fort_core::identity::{AuthVia, CallerPrincipal};
    let consistent = !matches!(
        (&caller.principal, &caller.via),
        (CallerPrincipal::BreakGlass, via) if !matches!(via, AuthVia::BreakGlass { .. })
    );
    if consistent {
        denials.record(caller, rpc, Permission::IdentitiesManage, "global");
    }
}

impl LocalAdminServiceApi {
    /// The handlers over `api` (`None`: every RPC answers `FAILED_PRECONDITION`, after root).
    pub(crate) fn new(api: Option<LocalAdminApi>, denials: Arc<DenialLog>) -> Self {
        Self { api, denials }
    }

    fn api(&self) -> Result<&LocalAdminApi, ApiError> {
        self.api.as_ref().ok_or(ApiError::Precondition {
            reason: "local_accounts_off",
            message: "local accounts are not enabled",
        })
    }

    async fn stage(
        &self,
        r: Request<StageLocalAccountRequest>,
    ) -> Result<StageLocalAccountResponse, ApiError> {
        let root = Handler::require_root(&self.denials, &r, "LocalAdminService.StageLocalAccount")?;
        super::local_admin_stage::run(self.api()?, &root, r.get_ref()).await
    }

    async fn finalize(
        &self,
        r: Request<FinalizeLocalDeliveryRequest>,
    ) -> Result<FinalizeLocalDeliveryResponse, ApiError> {
        let _root =
            Handler::require_root(&self.denials, &r, "LocalAdminService.FinalizeLocalDelivery")?;
        let api = self.api()?;
        let req = r.get_ref();
        let principal: PrincipalId = parse_id("principal_id", &req.principal_id)?;
        let epoch = CredentialEpoch::new(req.epoch)
            .map_err(|_| ApiError::invalid("epoch", "must be a positive credential epoch"))?;
        let account = api
            .accounts
            .get_local(&api.org, &principal)
            .await?
            .ok_or(ApiError::NotFound)?;
        super::local_admin_stage::backlog_ok(api).await?;
        // The live authorisation set must hold this person's bindings before the password can
        // work (RBAC-012): rebuilt first, and a failed rebuild refuses.
        super::local_admin_stage::rebuilt(api).await?;
        let guard = LocalEpochGuard {
            org_id: api.org.clone(),
            principal_id: principal,
            expected_epoch: epoch,
            by: fort_core::ActorRef::break_glass(0),
            now: api.clock.now(),
        };
        match api
            .accounts
            .activate_delivery(&LocalDelivery { guard })
            .await
        {
            Ok(_) => Ok(FinalizeLocalDeliveryResponse {
                already_active: false,
            }),
            // Already done at this epoch is success; any other state is a conflict.
            Err(StoreError::Conflict) => {
                let now = api.accounts.get_local(&api.org, &principal).await?;
                match now {
                    Some(a)
                        if a.state == LocalAccountState::SetupRequired
                            && a.credential_epoch == epoch
                            && account.credential_epoch == epoch =>
                    {
                        Ok(FinalizeLocalDeliveryResponse {
                            already_active: true,
                        })
                    }
                    _ => Err(ApiError::Precondition {
                        reason: "delivery_not_pending",
                        message: "this account's delivery is not pending at that epoch",
                    }),
                }
            }
            Err(e) => Err(e.into()),
        }
    }

    async fn attest(
        &self,
        r: Request<AttestLocalPersonRequest>,
    ) -> Result<AttestLocalPersonResponse, ApiError> {
        let root = Handler::require_root(&self.denials, &r, "LocalAdminService.AttestLocalPerson")?;
        super::local_admin_attest::run(self.api()?, &root, r.get_ref()).await
    }

    async fn state(
        &self,
        r: Request<GetLocalDeliveryStateRequest>,
    ) -> Result<GetLocalDeliveryStateResponse, ApiError> {
        let _root =
            Handler::require_root(&self.denials, &r, "LocalAdminService.GetLocalDeliveryState")?;
        let api = self.api()?;
        let principal: PrincipalId = parse_id("principal_id", &r.get_ref().principal_id)?;
        let Some(account) = api.accounts.get_local(&api.org, &principal).await? else {
            return Ok(GetLocalDeliveryStateResponse {
                state: State::NotFound.into(),
                epoch: 0,
            });
        };
        let disabled = api
            .principals
            .get_principal(&principal)
            .await?
            .is_none_or(|p| p.disabled_at.is_some());
        let state = if disabled {
            State::Disabled
        } else {
            match account.state {
                LocalAccountState::DeliveryPending => State::DeliveryPending,
                LocalAccountState::SetupRequired => State::SetupRequired,
                LocalAccountState::Active => State::Active,
                LocalAccountState::ResetRequired => State::ResetRequired,
            }
        };
        Ok(GetLocalDeliveryStateResponse {
            state: state.into(),
            epoch: account.credential_epoch.get(),
        })
    }
}

#[tonic::async_trait]
impl LocalAdminService for LocalAdminServiceApi {
    async fn stage_local_account(
        &self,
        request: Request<StageLocalAccountRequest>,
    ) -> Result<Response<StageLocalAccountResponse>, Status> {
        Ok(Response::new(self.stage(request).await?))
    }

    async fn finalize_local_delivery(
        &self,
        request: Request<FinalizeLocalDeliveryRequest>,
    ) -> Result<Response<FinalizeLocalDeliveryResponse>, Status> {
        Ok(Response::new(self.finalize(request).await?))
    }

    async fn get_local_delivery_state(
        &self,
        request: Request<GetLocalDeliveryStateRequest>,
    ) -> Result<Response<GetLocalDeliveryStateResponse>, Status> {
        Ok(Response::new(self.state(request).await?))
    }

    async fn attest_local_person(
        &self,
        request: Request<AttestLocalPersonRequest>,
    ) -> Result<Response<AttestLocalPersonResponse>, Status> {
        Ok(Response::new(self.attest(request).await?))
    }
}
