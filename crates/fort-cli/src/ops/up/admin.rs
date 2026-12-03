//! The admin socket as `fort up` uses it (design/11 §3.2 S18–S21, §3.11): `Health` and
//! `GetRuntimeInfo` for the readiness waits, and `fort-authn`'s [`BootstrapApi`] over the
//! frozen Identity RPCs. No TLS and no bearer: the socket is root-only and its caller is the
//! local admin (AUTH-004).
//!
//! fortd is not running when `up` starts, so every call connects on its own, and the connect
//! and the call together are bounded by the timeout. Errors carry the RPC's safe detail text,
//! never a token or raw status text.

use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use fort_authn::bootstrap::{AdminBinding, BootstrapApi, BootstrapError, Created};
use fort_core::identity::{GroupKey, IssuerUrl, ServiceAccountName};
use fort_core::time::TimestampMs;
use fort_core::{Clock as _, PrincipalId, SystemClock};
use fort_proto::v1::identity_service_client::IdentityServiceClient;
use fort_proto::v1::system_service_client::SystemServiceClient;
use fort_proto::v1::{
    BindRoleRequest, CreateServiceAccountRequest, GetRuntimeInfoRequest, HealthRequest,
    IssueTokenRequest, ListPrincipalsRequest, ListRoleBindingsRequest, ListTokensRequest,
    PrincipalKind, RevokeTokenRequest, RoleBinding, ServingStatus, Subject, subject,
};
use tonic::transport::{Channel, Endpoint};
use tonic::{Code, Response, Status};
use zeroize::Zeroizing;

use crate::client::error_detail;

/// The role and scope the bootstrap admin holds.
const ADMIN: &str = "admin";
const GLOBAL: &str = "global";
/// Pages read from one list before giving up (a server that never ends a listing).
const MAX_PAGES: usize = 10_000;

/// What S19 and S20 read from fortd.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeInfo {
    /// fortd reaches the gateway.
    pub connected: bool,
    /// The gateway runs with Fort's extensions (RTM-007).
    pub governed: bool,
    /// Extensions the gateway lacks.
    pub missing_extensions: Vec<String>,
}

/// An admin socket call failed; the text is safe to print.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
#[error("admin socket: {0}")]
pub struct AdminError(pub String);

/// fortd's admin socket: what `up` waits on, and what the bootstrap calls.
#[tonic::async_trait]
pub trait AdminApi: BootstrapApi {
    /// `Health`: `Ok` only when fortd reports `SERVING`.
    async fn health(&self) -> Result<(), AdminError>;
    /// `GetRuntimeInfo`.
    async fn runtime_info(&self) -> Result<RuntimeInfo, AdminError>;
    /// The local-account calls (M25d); a host that has none says so.
    fn local_rpc(&self) -> Option<&dyn super::local_rpc::LocalRpc> {
        None
    }
    /// The role and account calls `ops-account create` needs (M25d).
    fn ops_rpc(&self) -> Option<&dyn super::ops_rpc::OpsAccountRpc> {
        None
    }
}

/// [`AdminApi`] over the unix admin socket.
#[derive(Clone, Debug)]
pub struct SocketAdmin {
    socket: PathBuf,
    timeout: Duration,
}

/// Why one call failed.
pub(super) enum CallError {
    Unreachable,
    Timeout(Duration),
    Status(Status),
}

impl CallError {
    fn text(&self) -> String {
        match self {
            Self::Unreachable => "fortd is not answering".to_owned(),
            Self::Timeout(t) => format!("no answer within {} s", t.as_secs()),
            Self::Status(s) => {
                let detail = error_detail(s).map(|d| d.message).unwrap_or_default();
                if detail.is_empty() {
                    format!("{:?}", s.code())
                } else {
                    format!("{:?}: {detail}", s.code())
                }
            }
        }
    }

    pub(super) fn is(&self, code: Code) -> bool {
        matches!(self, Self::Status(s) if s.code() == code)
    }
}

impl From<CallError> for AdminError {
    fn from(e: CallError) -> Self {
        Self(e.text())
    }
}

impl From<CallError> for BootstrapError {
    fn from(e: CallError) -> Self {
        Self::Api(e.text())
    }
}

fn api(what: &str) -> BootstrapError {
    BootstrapError::Api(what.to_owned())
}

fn principal_id(s: &str) -> Result<PrincipalId, BootstrapError> {
    s.parse()
        .map_err(|_| api("the server returned an invalid principal id"))
}

fn millis(t: &prost_types::Timestamp) -> i64 {
    t.seconds
        .saturating_mul(1000)
        .saturating_add(i64::from(t.nanos / 1_000_000))
}

/// Reads every page: `page(token)` returns the items and the next token ("" at the end).
async fn paged<T, F, Fut>(mut page: F) -> Result<Vec<T>, BootstrapError>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<(Vec<T>, String), BootstrapError>>,
{
    let mut out = Vec::new();
    let mut token = String::new();
    for _ in 0..MAX_PAGES {
        let (items, next) = page(token).await?;
        out.extend(items);
        if next.is_empty() {
            return Ok(out);
        }
        token = next;
    }
    Err(api("a listing did not end"))
}

impl SocketAdmin {
    /// The socket (`/run/fort/admin.sock` in production) and the bound on each call.
    pub fn new(socket: PathBuf, timeout: Duration) -> Self {
        Self { socket, timeout }
    }

    /// Connects, then runs `call` on the channel; both within the timeout.
    pub(super) async fn rpc<A, F, Fut>(&self, call: F) -> Result<A, CallError>
    where
        F: FnOnce(Channel) -> Fut,
        Fut: Future<Output = Result<Response<A>, Status>>,
    {
        let uri = format!("unix:{}", self.socket.display());
        let endpoint = Endpoint::from_shared(uri)
            .map_err(|_| CallError::Unreachable)?
            .connect_timeout(self.timeout);
        let both = async {
            let channel = endpoint
                .connect()
                .await
                .map_err(|_| CallError::Unreachable)?;
            call(channel)
                .await
                .map(Response::into_inner)
                .map_err(CallError::Status)
        };
        tokio::time::timeout(self.timeout, both)
            .await
            .map_err(|_| CallError::Timeout(self.timeout))?
    }

    async fn bindings_page(
        &self,
        page_token: String,
    ) -> Result<(Vec<RoleBinding>, String), BootstrapError> {
        let req = ListRoleBindingsRequest {
            page_token,
            ..ListRoleBindingsRequest::default()
        };
        let r = self
            .rpc(|ch| async move { IdentityServiceClient::new(ch).list_role_bindings(req).await })
            .await?;
        Ok((r.bindings, r.next_page_token))
    }

    async fn principals(&self) -> Result<Vec<fort_proto::v1::Principal>, BootstrapError> {
        paged(|page_token| async move {
            let req = ListPrincipalsRequest {
                page_token,
                ..ListPrincipalsRequest::default()
            };
            let r = self
                .rpc(|ch| async move { IdentityServiceClient::new(ch).list_principals(req).await })
                .await?;
            Ok((r.principals, r.next_page_token))
        })
        .await
    }
}

#[tonic::async_trait]
impl AdminApi for SocketAdmin {
    async fn health(&self) -> Result<(), AdminError> {
        let r = self
            .rpc(|ch| async move { SystemServiceClient::new(ch).health(HealthRequest {}).await })
            .await?;
        if r.status == i32::from(ServingStatus::Serving) {
            Ok(())
        } else {
            Err(AdminError("fortd is not serving yet".to_owned()))
        }
    }

    async fn runtime_info(&self) -> Result<RuntimeInfo, AdminError> {
        let r = self
            .rpc(|ch| async move {
                SystemServiceClient::new(ch)
                    .get_runtime_info(GetRuntimeInfoRequest {})
                    .await
            })
            .await?;
        Ok(RuntimeInfo {
            connected: r.connected,
            governed: r.governed,
            missing_extensions: r.missing_extensions,
        })
    }

    fn local_rpc(&self) -> Option<&dyn super::local_rpc::LocalRpc> {
        Some(self)
    }

    fn ops_rpc(&self) -> Option<&dyn super::ops_rpc::OpsAccountRpc> {
        Some(self)
    }
}

#[tonic::async_trait]
impl BootstrapApi for SocketAdmin {
    async fn global_admin_bindings(&self) -> Result<Vec<AdminBinding>, BootstrapError> {
        let all = paged(|t| self.bindings_page(t)).await?;
        let admins: Vec<RoleBinding> = all
            .into_iter()
            .filter(|b| b.role == ADMIN && b.scope == GLOBAL)
            .collect();
        let direct = admins.iter().any(|b| {
            matches!(
                b.subject.as_ref().and_then(|s| s.kind.as_ref()),
                Some(subject::Kind::UserId(_) | subject::Kind::ServiceAccountId(_))
            )
        });
        // `disabled` comes from ListPrincipals; a principal missing there counts as enabled.
        let principals = if direct {
            self.principals().await?
        } else {
            Vec::new()
        };
        let disabled = |id: &str| principals.iter().any(|p| p.id == id && p.disabled);
        admins
            .iter()
            .map(|b| match b.subject.as_ref().and_then(|s| s.kind.as_ref()) {
                Some(subject::Kind::UserId(id) | subject::Kind::ServiceAccountId(id)) => {
                    Ok(AdminBinding::Principal {
                        id: principal_id(id)?,
                        enabled: !disabled(id),
                    })
                }
                // The socket shows the issuer's configured name, not its URL. The bootstrap only
                // counts group bindings (`admin_exists`), so the name stands in for the URL.
                Some(subject::Kind::Group(g)) => IssuerUrl::new(g.issuer_name.clone())
                    .and_then(|issuer| GroupKey::new(issuer, g.name.clone()))
                    .map(AdminBinding::Group)
                    .map_err(|_| api("the server returned an invalid group binding")),
                // A stored binding names a principal or a group; anything else is refused, so no
                // token is issued on a listing this client cannot read.
                Some(subject::Kind::Oidc(_)) | None => {
                    Err(api("the server returned a binding without a principal"))
                }
            })
            .collect()
    }

    async fn find_service_account(
        &self,
        name: &ServiceAccountName,
    ) -> Result<Option<PrincipalId>, BootstrapError> {
        let account = i32::from(PrincipalKind::ServiceAccount);
        self.principals()
            .await?
            .iter()
            .find(|p| p.kind == account && p.name == name.as_str())
            .map(|p| principal_id(&p.id))
            .transpose()
    }

    async fn create_service_account(
        &self,
        name: &ServiceAccountName,
    ) -> Result<Created, BootstrapError> {
        let req = CreateServiceAccountRequest {
            name: name.as_str().to_owned(),
            display: name.as_str().to_owned(),
        };
        let r = self
            .rpc(|ch| async move {
                IdentityServiceClient::new(ch)
                    .create_service_account(req)
                    .await
            })
            .await;
        match r {
            Ok(r) => {
                let p = r
                    .principal
                    .ok_or_else(|| api("no principal in the answer"))?;
                Ok(Created::New(principal_id(&p.id)?))
            }
            Err(e) if e.is(Code::AlreadyExists) => Ok(Created::NameTaken),
            Err(e) => Err(e.into()),
        }
    }

    async fn bind_admin_global(&self, id: &PrincipalId) -> Result<(), BootstrapError> {
        let req = BindRoleRequest {
            binding: Some(RoleBinding {
                role: ADMIN.to_owned(),
                scope: GLOBAL.to_owned(),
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

    async fn issue_token(
        &self,
        id: &PrincipalId,
        ttl: Duration,
        description: &str,
    ) -> Result<(Zeroizing<String>, TimestampMs), BootstrapError> {
        let req = IssueTokenRequest {
            service_account_id: id.to_string(),
            ttl: Some(prost_types::Duration {
                seconds: i64::try_from(ttl.as_secs()).unwrap_or(i64::MAX),
                nanos: 0,
            }),
            description: description.to_owned(),
        };
        let mut r = self
            .rpc(|ch| async move { IdentityServiceClient::new(ch).issue_token(req).await })
            .await?;
        // Moved out at once, so only the zeroising copy holds it.
        let token = Zeroizing::new(std::mem::take(&mut r.token));
        let expires = r
            .info
            .as_ref()
            .and_then(|i| i.expires_time.as_ref())
            .map(millis)
            .ok_or_else(|| api("no expiry in the answer"))?;
        if token.is_empty() {
            return Err(api("no token in the answer"));
        }
        Ok((token, TimestampMs::from_millis(expires)))
    }

    async fn revoke_tokens(&self, id: &PrincipalId) -> Result<u32, BootstrapError> {
        let principal_id = id.to_string();
        let tokens = paged(|page_token| {
            let principal_id = principal_id.clone();
            async move {
                let req = ListTokensRequest {
                    principal_id,
                    page_token,
                    ..ListTokensRequest::default()
                };
                let r = self
                    .rpc(|ch| async move { IdentityServiceClient::new(ch).list_tokens(req).await })
                    .await?;
                Ok((r.tokens, r.next_page_token))
            }
        })
        .await?;
        let now = SystemClock.now().0;
        let mut revoked = 0u32;
        for t in tokens {
            let active =
                t.revoked_time.is_none() && t.expires_time.as_ref().is_none_or(|e| millis(e) > now);
            if !active {
                continue;
            }
            let req = RevokeTokenRequest { token_id: t.id };
            match self
                .rpc(|ch| async move { IdentityServiceClient::new(ch).revoke_token(req).await })
                .await
            {
                Ok(_) => revoked = revoked.saturating_add(1),
                // Revoked or expired by someone else meanwhile: nothing left to revoke.
                Err(e) if e.is(Code::NotFound) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(revoked)
    }
}

#[cfg(test)]
#[path = "admin_tests.rs"]
mod tests;
