//! `IdentityService` (design/05 §2.14, design/06 §2.3): thin handlers over `fort-authz`'s
//! service, which builds every record's actor from the caller (AUTH-013). Each change runs in
//! its own task with its follow-up (the scope cache cleared, open watches rescoped), so a
//! dropped client or a deadline can't stop it after its commit. Lists page with the API's
//! cursor; only `IssueToken` returns a token secret, once (API-002). Roles, bindings and Slack
//! links are in `identity_roles`.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;

use fort_authz::IdentityService as Identity;
use fort_core::PrincipalId;
use fort_core::identity::{BindingId, Caller, TokenId};
use fort_proto::v1::identity_service_server::IdentityService;
use fort_proto::v1::{
    BindRoleRequest, BindRoleResponse, CreateServiceAccountRequest, CreateServiceAccountResponse,
    DeleteRoleRequest, DeleteRoleResponse, DeleteServiceAccountRequest,
    DeleteServiceAccountResponse, DisablePrincipalRequest, DisablePrincipalResponse,
    EnablePrincipalRequest, EnablePrincipalResponse, IssueTokenRequest, IssueTokenResponse,
    LinkSlackUserRequest, LinkSlackUserResponse, ListPrincipalsRequest, ListPrincipalsResponse,
    ListRoleBindingsRequest, ListRoleBindingsResponse, ListRolesRequest, ListRolesResponse,
    ListTokensRequest, ListTokensResponse, PutRoleRequest, PutRoleResponse, RevokeTokenRequest,
    RevokeTokenResponse, UnbindRoleRequest, UnbindRoleResponse, UnlinkSlackUserRequest,
    UnlinkSlackUserResponse, WhoAmIRequest, WhoAmIResponse,
};
use fort_store::types::Page;
use prost::Message as _;
use tonic::{Request, Response, Status};

use super::apply::spawned;
use super::approval::ApprovalApi;
use super::project::{next_token, resume_at};
use super::state::ServicesHandle;
use crate::authz::denials::DenialLog;
use crate::authz::{ScopeLookup, call_context, decode::fingerprint};
use crate::convert::common::parse_id;
use crate::convert::identity::{self as conv, IdentityRefusal, from_service};
use crate::drain::Drain;
use crate::error::ApiError;
use crate::pagination::page_size;

const PRINCIPALS: &str = "/fort.v1.IdentityService/ListPrincipals";
const TOKENS: &str = "/fort.v1.IdentityService/ListTokens";

/// What `IdentityService` runs against; fortd's `wiring::api` (M08i) builds it.
#[derive(Clone, Debug)]
pub struct IdentityApi {
    /// M07e2's service. `ApiDeps.authz` must be its `permission_check()`.
    pub service: Arc<Identity>,
}

/// What runs after every change that can rebuild the set, whatever the change returned: each
/// step is idempotent, so a refused change costs one extra rescope.
#[derive(Clone, Default)]
struct Rescope {
    scopes: Option<Arc<dyn ScopeLookup>>,
    services: Option<ServicesHandle>,
    approvals: Option<ApprovalApi>,
}

impl Rescope {
    fn run(&self) {
        if let Some(s) = &self.scopes {
            s.invalidate();
        }
        if let Some(s) = &self.services {
            s.rescope_watches();
        }
        if let Some(a) = &self.approvals {
            a.rescope_watches();
        }
    }
}

/// The `IdentityService` handlers.
#[derive(Clone, Default)]
pub struct IdentityServiceApi {
    api: Option<IdentityApi>,
    pub(super) scopes: Option<Arc<dyn ScopeLookup>>,
    /// Counts and ledgers `UnlinkSlackUser`'s own refusals, as the layer does its own.
    pub(super) denials: Option<Arc<DenialLog>>,
    rescope: Rescope,
    /// The router's drain (M08i2).
    drain: Drain,
}

impl std::fmt::Debug for IdentityServiceApi {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityServiceApi")
            .field("api", &self.api)
            .finish_non_exhaustive()
    }
}

/// The caller the layer authenticated; a request that bypassed it has none (fail closed).
pub(super) fn caller_of<T>(r: &Request<T>) -> Result<Arc<Caller>, ApiError> {
    call_context(r)?.caller.clone().ok_or(ApiError::Internal)
}

impl IdentityServiceApi {
    /// The handlers over `api` (`None`: every RPC answers `UNAVAILABLE`).
    pub(crate) fn new(
        api: Option<IdentityApi>,
        scopes: Arc<dyn ScopeLookup>,
        services: Option<ServicesHandle>,
        approvals: Option<ApprovalApi>,
        denials: Arc<DenialLog>,
        drain: Drain,
    ) -> Self {
        Self {
            api,
            scopes: Some(scopes.clone()),
            denials: Some(denials),
            rescope: Rescope {
                scopes: Some(scopes),
                services,
                approvals,
            },
            drain,
        }
    }

    /// The wired service; unwired, every RPC fails closed.
    pub(super) fn svc(&self) -> Result<&Arc<Identity>, ApiError> {
        self.api
            .as_ref()
            .map(|a| &a.service)
            .ok_or(ApiError::Identity(IdentityRefusal::NotWired))
    }

    /// Runs `change` in its own task, then (when `rescope`) the follow-up, whatever `change`
    /// returned; neither stops when the request is dropped (M07e2's service requires it).
    pub(super) async fn change<T: Send + 'static>(
        &self,
        rescope: bool,
        change: impl Future<Output = Result<T, ApiError>> + Send + 'static,
    ) -> Result<T, ApiError> {
        let follow = rescope.then(|| self.rescope.clone());
        spawned(&self.drain, async move {
            let out = change.await;
            if let Some(f) = follow {
                f.run();
            }
            out
        })
        .await
    }

    async fn who_am_i(&self, r: Request<WhoAmIRequest>) -> Result<WhoAmIResponse, ApiError> {
        let svc = self.svc()?;
        let caller = caller_of(&r)?;
        let w = svc.who_am_i(&caller).await.map_err(from_service)?;
        let slack = match &w.principal {
            Some(p) => svc.slack_user_of(&p.id).await.map_err(from_service)?,
            None => None,
        };
        // Staleness from the live projects `ListRoleBindings` reads, so both agree.
        let all = svc.list_bindings(None).await.map_err(from_service)?;
        let stale: BTreeSet<BindingId> = all
            .iter()
            .filter(|b| b.stale)
            .map(|b| b.binding.id)
            .collect();
        let name = |u: &_| svc.issuer_name(u);
        let gone = |id: &BindingId| stale.contains(id);
        let mut out = conv::who_am_i(&w, &caller, slack.as_ref(), &gone, &name);
        if let (Some(view), Some(p)) = (out.principal.as_mut(), &w.principal) {
            view.local_username = username(svc, p).await?;
        }
        Ok(out)
    }

    async fn list_principals(
        &self,
        r: Request<ListPrincipalsRequest>,
    ) -> Result<ListPrincipalsResponse, ApiError> {
        let svc = self.svc()?;
        let req = r.get_ref();
        let limit = page_size(req.page_size)?;
        let fp = fingerprint("fort.v1.ListPrincipalsRequest", &req.encode_to_vec())?;
        let after = resume_at(&req.page_token, PRINCIPALS, fp)?;
        let page = svc.list_principals(Page { limit, after }).await;
        let page = page.map_err(from_service)?;
        let mut principals = Vec::with_capacity(page.items.len());
        for p in &page.items {
            let slack = svc.slack_user_of(&p.id).await.map_err(from_service)?;
            let mut view = conv::principal(p, slack.as_ref());
            view.local_username = username(svc, p).await?;
            principals.push(view);
        }
        Ok(ListPrincipalsResponse {
            principals,
            next_page_token: next_token(PRINCIPALS, fp, page.next.as_ref()),
        })
    }

    async fn list_tokens(
        &self,
        r: Request<ListTokensRequest>,
    ) -> Result<ListTokensResponse, ApiError> {
        let svc = self.svc()?;
        let req = r.get_ref();
        let limit = page_size(req.page_size)?;
        let principal: Option<PrincipalId> = match req.principal_id.as_str() {
            "" => None,
            id => Some(parse_id("principal_id", id)?),
        };
        let fp = fingerprint("fort.v1.ListTokensRequest", &req.encode_to_vec())?;
        let after = resume_at(&req.page_token, TOKENS, fp)?;
        let page = svc
            .list_tokens(principal.as_ref(), Page { limit, after })
            .await;
        let page = page.map_err(from_service)?;
        Ok(ListTokensResponse {
            tokens: page.items.iter().map(conv::token).collect(),
            next_page_token: next_token(TOKENS, fp, page.next.as_ref()),
        })
    }

    async fn create_account(
        &self,
        r: Request<CreateServiceAccountRequest>,
    ) -> Result<CreateServiceAccountResponse, ApiError> {
        let (svc, caller) = (self.svc()?.clone(), caller_of(&r)?);
        let req = r.into_inner();
        let p = self
            .change(false, async move {
                let made = svc.create_service_account(&caller, &req.name, &req.display);
                made.await.map_err(from_service)
            })
            .await?;
        // A service account links no Slack user (AUTH-011).
        Ok(CreateServiceAccountResponse {
            principal: Some(conv::principal(&p, None)),
        })
    }

    /// Disables, enables or deletes principal `id` by `which`, then rescopes. Its Slack link is
    /// read first, so nothing is read after the commit that could fail the answer.
    async fn principal_change<T>(
        &self,
        r: &Request<T>,
        id: &str,
        which: Which,
    ) -> Result<fort_proto::v1::Principal, ApiError> {
        let (svc, caller) = (self.svc()?.clone(), caller_of(r)?);
        let id: PrincipalId = parse_id("principal_id", id)?;
        self.change(true, async move {
            let slack = svc.slack_user_of(&id).await.map_err(from_service)?;
            let done = match which {
                Which::Disable => svc.disable(&caller, &id).await,
                Which::Enable => svc.enable(&caller, &id).await,
                Which::Delete => svc.delete_service_account(&caller, &id).await,
            };
            let done = done.map_err(from_service)?;
            let mut view = conv::principal(&done, slack.as_ref());
            view.local_username = username(&svc, &done).await?;
            Ok(view)
        })
        .await
    }

    async fn issue(&self, r: Request<IssueTokenRequest>) -> Result<IssueTokenResponse, ApiError> {
        let (svc, caller) = (self.svc()?.clone(), caller_of(&r)?);
        let req = r.into_inner();
        let id: PrincipalId = parse_id("service_account_id", &req.service_account_id)?;
        let ttl = conv::ttl(req.ttl.as_ref())?;
        let issued = self
            .change(false, async move {
                let issued = svc.issue_token(&caller, &id, ttl, req.description).await;
                issued.map_err(from_service)
            })
            .await?;
        Ok(IssueTokenResponse {
            info: Some(conv::token(&issued.info)),
            token: issued.token.as_str().to_owned(),
        })
    }

    async fn revoke(
        &self,
        r: Request<RevokeTokenRequest>,
    ) -> Result<RevokeTokenResponse, ApiError> {
        let (svc, caller) = (self.svc()?.clone(), caller_of(&r)?);
        let id: TokenId = parse_id("token_id", &r.get_ref().token_id)?;
        let info = self
            .change(false, async move {
                svc.revoke_token(&caller, &id).await.map_err(from_service)
            })
            .await?;
        Ok(RevokeTokenResponse {
            info: Some(conv::token(&info)),
        })
    }
}

/// [`IdentityServiceApi::principal_change`]'s change.
#[derive(Clone, Copy)]
enum Which {
    Disable,
    Enable,
    Delete,
}

#[tonic::async_trait]
impl IdentityService for IdentityServiceApi {
    async fn who_am_i(
        &self,
        r: Request<WhoAmIRequest>,
    ) -> Result<Response<WhoAmIResponse>, Status> {
        Ok(Response::new(self.who_am_i(r).await?))
    }

    async fn list_principals(
        &self,
        r: Request<ListPrincipalsRequest>,
    ) -> Result<Response<ListPrincipalsResponse>, Status> {
        Ok(Response::new(self.list_principals(r).await?))
    }

    async fn list_roles(
        &self,
        r: Request<ListRolesRequest>,
    ) -> Result<Response<ListRolesResponse>, Status> {
        Ok(Response::new(self.roles(r).await?))
    }

    async fn list_role_bindings(
        &self,
        r: Request<ListRoleBindingsRequest>,
    ) -> Result<Response<ListRoleBindingsResponse>, Status> {
        Ok(Response::new(self.bindings(r).await?))
    }

    async fn list_tokens(
        &self,
        r: Request<ListTokensRequest>,
    ) -> Result<Response<ListTokensResponse>, Status> {
        Ok(Response::new(self.list_tokens(r).await?))
    }

    async fn create_service_account(
        &self,
        r: Request<CreateServiceAccountRequest>,
    ) -> Result<Response<CreateServiceAccountResponse>, Status> {
        Ok(Response::new(self.create_account(r).await?))
    }

    async fn delete_service_account(
        &self,
        r: Request<DeleteServiceAccountRequest>,
    ) -> Result<Response<DeleteServiceAccountResponse>, Status> {
        let p = self.principal_change(&r, &r.get_ref().principal_id, Which::Delete);
        let principal = Some(p.await?);
        Ok(Response::new(DeleteServiceAccountResponse { principal }))
    }

    async fn issue_token(
        &self,
        r: Request<IssueTokenRequest>,
    ) -> Result<Response<IssueTokenResponse>, Status> {
        Ok(Response::new(self.issue(r).await?))
    }

    async fn revoke_token(
        &self,
        r: Request<RevokeTokenRequest>,
    ) -> Result<Response<RevokeTokenResponse>, Status> {
        Ok(Response::new(self.revoke(r).await?))
    }

    async fn disable_principal(
        &self,
        r: Request<DisablePrincipalRequest>,
    ) -> Result<Response<DisablePrincipalResponse>, Status> {
        let p = self.principal_change(&r, &r.get_ref().principal_id, Which::Disable);
        let principal = Some(p.await?);
        Ok(Response::new(DisablePrincipalResponse { principal }))
    }

    async fn enable_principal(
        &self,
        r: Request<EnablePrincipalRequest>,
    ) -> Result<Response<EnablePrincipalResponse>, Status> {
        let p = self.principal_change(&r, &r.get_ref().principal_id, Which::Enable);
        let principal = Some(p.await?);
        Ok(Response::new(EnablePrincipalResponse { principal }))
    }

    async fn link_slack_user(
        &self,
        r: Request<LinkSlackUserRequest>,
    ) -> Result<Response<LinkSlackUserResponse>, Status> {
        Ok(Response::new(self.link(r).await?))
    }

    async fn unlink_slack_user(
        &self,
        r: Request<UnlinkSlackUserRequest>,
    ) -> Result<Response<UnlinkSlackUserResponse>, Status> {
        Ok(Response::new(self.unlink(r).await?))
    }

    async fn put_role(
        &self,
        r: Request<PutRoleRequest>,
    ) -> Result<Response<PutRoleResponse>, Status> {
        Ok(Response::new(self.put(r).await?))
    }

    async fn delete_role(
        &self,
        r: Request<DeleteRoleRequest>,
    ) -> Result<Response<DeleteRoleResponse>, Status> {
        Ok(Response::new(self.delete(r).await?))
    }

    async fn bind_role(
        &self,
        r: Request<BindRoleRequest>,
    ) -> Result<Response<BindRoleResponse>, Status> {
        Ok(Response::new(self.bind(r).await?))
    }

    async fn unbind_role(
        &self,
        r: Request<UnbindRoleRequest>,
    ) -> Result<Response<UnbindRoleResponse>, Status> {
        Ok(Response::new(self.unbind(r).await?))
    }
}

/// A local person's username for a principal view (design/18 §3); empty for anyone else.
async fn username(
    svc: &fort_authz::IdentityService,
    p: &fort_store::types::Principal,
) -> Result<String, ApiError> {
    let name = svc.local_username(p).await.map_err(from_service)?;
    Ok(name.map(|n| n.as_str().to_owned()).unwrap_or_default())
}
