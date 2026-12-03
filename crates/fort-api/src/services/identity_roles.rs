//! `IdentityService`'s roles, bindings and Slack links (design/05 §2.10, §2.12, §2.14):
//! `ListRoles`, `ListRoleBindings` filtered by the layer's scope before paging (API-004),
//! `PutRole`, `DeleteRole`, `BindRole` and `UnbindRole`, whose `roles:manage` the layer checks
//! at System (the binding's own scope is RBAC-008's, checked in the service), and
//! `LinkSlackUser` and `UnlinkSlackUser` (API-010).

use fort_core::PrincipalId;
use fort_core::identity::{AuthzTarget, BindingId, CallerPrincipal, Permission, ProjectSet, Scope};
use fort_proto::v1::{
    BindRoleRequest, BindRoleResponse, DeleteRoleRequest, DeleteRoleResponse, LinkSlackUserRequest,
    LinkSlackUserResponse, ListRoleBindingsRequest, ListRoleBindingsResponse, ListRolesRequest,
    ListRolesResponse, MissingPermission, PutRoleRequest, PutRoleResponse, UnbindRoleRequest,
    UnbindRoleResponse, UnlinkSlackUserRequest, UnlinkSlackUserResponse,
};
use prost::Message as _;
use tonic::Request;

use super::identity::{IdentityServiceApi, caller_of};
use crate::authz::{ResolvedScope, call_context, decode::fingerprint};
use crate::convert::common::{parse_id, ts};
use crate::convert::identity::{self as conv, from_service};
use crate::error::ApiError;
use crate::pagination::{PageCursor, page_size};

const BINDINGS: &str = "/fort.v1.IdentityService/ListRoleBindings";

impl IdentityServiceApi {
    pub(super) async fn roles(
        &self,
        _r: Request<ListRolesRequest>,
    ) -> Result<ListRolesResponse, ApiError> {
        let roles = self.svc()?.list_roles().await.map_err(from_service)?;
        Ok(ListRolesResponse {
            roles: roles.iter().map(conv::role).collect(),
        })
    }

    /// Only bindings in the projects of the caller's set: `identities:read` applies to the
    /// System, so a caller without it globally gets an empty set, and an empty list.
    pub(super) async fn bindings(
        &self,
        r: Request<ListRoleBindingsRequest>,
    ) -> Result<ListRoleBindingsResponse, ApiError> {
        let svc = self.svc()?;
        let ResolvedScope::List(set) = &call_context(&r)?.scope else {
            return Err(ApiError::Internal);
        };
        let req = r.get_ref();
        let size = usize::try_from(page_size(req.page_size)?).map_err(|_| ApiError::Internal)?;
        let fp = fingerprint("fort.v1.ListRoleBindingsRequest", &req.encode_to_vec())?;
        let after: Option<BindingId> = match PageCursor::decode(&req.page_token, BINDINGS, fp)? {
            None => None,
            Some(k) => Some(k.parse().map_err(|_| ApiError::PageTokenInvalid)?),
        };
        let project = match req.project.as_str() {
            "" => None,
            name => {
                let scopes = self.scopes.as_ref().ok_or(ApiError::Internal)?;
                let p = scopes.project(name).await?.ok_or(ApiError::NotFound)?;
                // The name may name another project since the layer checked it.
                if !set.contains(&p) {
                    return Err(ApiError::Forbidden(Vec::new()));
                }
                Some(p)
            }
        };
        let all = svc.list_bindings(project).await.map_err(from_service)?;
        let visible = all.into_iter().filter(|b| match (set, b.binding.scope) {
            (ProjectSet::All, _) => true,
            (ProjectSet::Some(ids), Scope::Project(p)) => ids.contains(&p),
            (ProjectSet::Some(_), Scope::Global) => false,
        });
        let mut rest: Vec<_> = visible
            .filter(|b| after.is_none_or(|a| b.binding.id > a))
            .take(size.saturating_add(1))
            .collect();
        let more = rest.len() > size;
        rest.truncate(size);
        let next_page_token = match rest.last() {
            Some(last) if more => PageCursor {
                method: BINDINGS.to_owned(),
                fingerprint: fp,
                last_key: last.binding.id.to_string(),
            }
            .encode(),
            _ => String::new(),
        };
        let name = |u: &_| svc.issuer_name(u);
        Ok(ListRoleBindingsResponse {
            bindings: rest
                .iter()
                .map(|b| conv::binding(&b.binding, b.stale, &name))
                .collect(),
            next_page_token,
        })
    }

    pub(super) async fn put(
        &self,
        r: Request<PutRoleRequest>,
    ) -> Result<PutRoleResponse, ApiError> {
        let (svc, caller) = (self.svc()?.clone(), caller_of(&r)?);
        let body = r.into_inner();
        let create_only = body.create_only;
        let role = body
            .role
            .ok_or_else(|| ApiError::invalid("role", "is required"))?;
        let put = self
            .change(true, async move {
                let put = if create_only {
                    svc.put_role_if_absent(
                        &caller,
                        &role.name,
                        &role.description,
                        &role.permissions,
                    )
                    .await
                } else {
                    svc.put_role(&caller, &role.name, &role.description, &role.permissions)
                        .await
                };
                put.map_err(from_service)
            })
            .await?;
        Ok(PutRoleResponse {
            role: Some(conv::role(&put)),
        })
    }

    pub(super) async fn delete(
        &self,
        r: Request<DeleteRoleRequest>,
    ) -> Result<DeleteRoleResponse, ApiError> {
        let (svc, caller) = (self.svc()?.clone(), caller_of(&r)?);
        let name = r.into_inner().name;
        self.change(true, async move {
            svc.delete_role(&caller, &name).await.map_err(from_service)
        })
        .await?;
        Ok(DeleteRoleResponse {})
    }

    pub(super) async fn bind(
        &self,
        r: Request<BindRoleRequest>,
    ) -> Result<BindRoleResponse, ApiError> {
        let (svc, caller) = (self.svc()?.clone(), caller_of(&r)?);
        let b = r
            .into_inner()
            .binding
            .ok_or_else(|| ApiError::invalid("binding", "is required"))?;
        let scope = conv::scope(&b.scope)?;
        let subject = conv::subject_input(b.subject.as_ref())?;
        let task = svc.clone();
        let bound = self
            .change(true, async move {
                let bound = task.bind(&caller, &subject, &b.role, scope).await;
                bound.map_err(from_service)
            })
            .await?;
        // A bind refuses a project that is gone, so the binding is live.
        let name = |u: &_| svc.issuer_name(u);
        Ok(BindRoleResponse {
            binding: Some(conv::binding(&bound, false, &name)),
        })
    }

    pub(super) async fn unbind(
        &self,
        r: Request<UnbindRoleRequest>,
    ) -> Result<UnbindRoleResponse, ApiError> {
        let (svc, caller) = (self.svc()?.clone(), caller_of(&r)?);
        let id: BindingId = parse_id("binding_id", &r.get_ref().binding_id)?;
        self.change(true, async move {
            svc.unbind(&caller, &id).await.map_err(from_service)
        })
        .await?;
        Ok(UnbindRoleResponse {})
    }

    pub(super) async fn link(
        &self,
        r: Request<LinkSlackUserRequest>,
    ) -> Result<LinkSlackUserResponse, ApiError> {
        let svc = self.svc()?;
        let caller = caller_of(&r)?;
        // Nothing is stored until the person completes it from Slack: no change to protect.
        let code = svc.link_slack_begin(&caller).await.map_err(from_service)?;
        Ok(LinkSlackUserResponse {
            instructions: format!("send `link {}` to the Fort app in Slack", code.code),
            expires_time: Some(ts(code.expires_at)),
            code: code.code.clone(),
        })
    }

    /// Yourself, or another principal with `identities:manage` globally. For anyone else a
    /// target is refused before it is looked up, so a missing one looks like an existing one
    /// (API-010).
    pub(super) async fn unlink(
        &self,
        r: Request<UnlinkSlackUserRequest>,
    ) -> Result<UnlinkSlackUserResponse, ApiError> {
        let (svc, caller) = (self.svc()?.clone(), caller_of(&r)?);
        let req = r.get_ref();
        let me = match caller.principal {
            CallerPrincipal::Principal { id, .. } => Some(id),
            CallerPrincipal::BreakGlass => None,
        };
        let target: PrincipalId = match (req.principal_id.as_str(), me) {
            ("", Some(id)) => id,
            ("", None) => {
                return Err(ApiError::invalid(
                    "principal_id",
                    "is required for break-glass",
                ));
            }
            (id, _) => parse_id("principal_id", id)?,
        };
        if me != Some(target) {
            let manage = Permission::IdentitiesManage;
            if !svc
                .permission_check()
                .check(&caller, manage, AuthzTarget::System)
            {
                // The RPC is `authenticated`, so the layer checked nothing: record it here.
                if let Some(d) = &self.denials {
                    d.record(&caller, "IdentityService.UnlinkSlackUser", manage, "global");
                }
                return Err(ApiError::Forbidden(vec![MissingPermission {
                    permission: manage.as_str().to_owned(),
                    scope: "global".to_owned(),
                    object: "principal".to_owned(),
                }]));
            }
        }
        let p = svc.principal(&target).await.map_err(from_service)?;
        self.change(false, async move {
            svc.unlink_slack(&caller, &target)
                .await
                .map_err(from_service)
        })
        .await?;
        Ok(UnlinkSlackUserResponse {
            principal: Some(conv::principal(&p, None)),
        })
    }
}
