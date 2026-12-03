//! The identity calls `fort admin ops-account create` makes beyond the bootstrap's (M25d): roles
//! (created only when absent, never overwritten), bindings at any scope, and deleting the
//! account again when a later step fails.

use std::collections::BTreeSet;

use fort_core::PrincipalId;
use fort_proto::v1::identity_service_client::IdentityServiceClient;
use fort_proto::v1::project_service_client::ProjectServiceClient;
use fort_proto::v1::{
    BindRoleRequest, DeleteServiceAccountRequest, ListProjectsRequest, ListRolesRequest,
    PutRoleRequest, Role, RoleBinding, Subject, subject,
};
use tonic::Code;

use super::admin::{AdminError, SocketAdmin};

/// Identity calls for an operational account.
#[tonic::async_trait]
pub trait OpsAccountRpc: Send + Sync {
    /// The permissions of role `name`, or `None` when it does not exist.
    async fn role_permissions(&self, name: &str) -> Result<Option<BTreeSet<String>>, AdminError>;
    /// `PutRole` with `create_only`: `true` when it created the role, `false` when one already
    /// existed (left as it was).
    async fn create_role_if_absent(
        &self,
        name: &str,
        description: &str,
        permissions: &[&str],
    ) -> Result<bool, AdminError>;
    /// Binds `role` at `scope` (`global` or `project:<id>`) to a service account.
    async fn bind_role(&self, id: &PrincipalId, role: &str, scope: &str) -> Result<(), AdminError>;
    /// Deletes a service account (and so its tokens).
    async fn delete_account(&self, id: &PrincipalId) -> Result<(), AdminError>;
    /// Whether a (not deleted) project has this id.
    async fn project_exists(&self, id: &str) -> Result<bool, AdminError>;
}

#[tonic::async_trait]
impl OpsAccountRpc for SocketAdmin {
    async fn role_permissions(&self, name: &str) -> Result<Option<BTreeSet<String>>, AdminError> {
        let r = self
            .rpc(|ch| async move {
                IdentityServiceClient::new(ch)
                    .list_roles(ListRolesRequest {})
                    .await
            })
            .await?;
        Ok(r.roles
            .into_iter()
            .find(|role| role.name == name)
            .map(|role| role.permissions.into_iter().collect()))
    }

    async fn create_role_if_absent(
        &self,
        name: &str,
        description: &str,
        permissions: &[&str],
    ) -> Result<bool, AdminError> {
        let req = PutRoleRequest {
            role: Some(Role {
                name: name.to_owned(),
                permissions: permissions.iter().map(|p| (*p).to_owned()).collect(),
                description: description.to_owned(),
                ..Role::default()
            }),
            create_only: true,
        };
        match self
            .rpc(|ch| async move { IdentityServiceClient::new(ch).put_role(req).await })
            .await
        {
            Ok(_) => Ok(true),
            Err(e) if e.is(Code::AlreadyExists) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }

    async fn bind_role(&self, id: &PrincipalId, role: &str, scope: &str) -> Result<(), AdminError> {
        let req = BindRoleRequest {
            binding: Some(RoleBinding {
                role: role.to_owned(),
                scope: scope.to_owned(),
                subject: Some(Subject {
                    kind: Some(subject::Kind::ServiceAccountId(id.to_string())),
                }),
                ..RoleBinding::default()
            }),
        };
        match self
            .rpc(|ch| async move { IdentityServiceClient::new(ch).bind_role(req).await })
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.is(Code::AlreadyExists) => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    async fn project_exists(&self, id: &str) -> Result<bool, AdminError> {
        let mut token = String::new();
        loop {
            let req = ListProjectsRequest {
                page_size: 200,
                page_token: token,
                ..Default::default()
            };
            let r = self
                .rpc(|ch| async move { ProjectServiceClient::new(ch).list_projects(req).await })
                .await?;
            if r.projects.iter().any(|p| p.id == id) {
                return Ok(true);
            }
            if r.next_page_token.is_empty() {
                return Ok(false);
            }
            token = r.next_page_token;
        }
    }

    async fn delete_account(&self, id: &PrincipalId) -> Result<(), AdminError> {
        let req = DeleteServiceAccountRequest {
            principal_id: id.to_string(),
        };
        self.rpc(|ch| async move {
            IdentityServiceClient::new(ch)
                .delete_service_account(req)
                .await
        })
        .await?;
        Ok(())
    }
}
