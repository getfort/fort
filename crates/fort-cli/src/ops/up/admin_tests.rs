// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fort_authn::bootstrap::{AdminBinding, BootstrapApi, Created};
use fort_core::identity::ServiceAccountName;
use fort_core::{Clock as _, PrincipalId, SystemClock};
use fort_proto::v1::identity_service_server::{IdentityService, IdentityServiceServer};
use fort_proto::v1::system_service_server::{SystemService, SystemServiceServer};
use fort_proto::v1::*;
use tonic::codegen::tokio_stream::wrappers::UnixListenerStream;
use tonic::transport::Server;
use tonic::{Request, Response, Status};

use super::{AdminApi, SocketAdmin};

const TOKEN: &str = "arc_pat_bootstrapsecret_0123456789abcdefghijklmnopqrstuvwxyz";

fn pid(n: u64) -> String {
    format!("01JB8Z5Q3W4X6Y7Z8A9BCDEF{n:02}")
}

fn ts(ms: i64) -> prost_types::Timestamp {
    prost_types::Timestamp {
        seconds: ms / 1000,
        nanos: 0,
    }
}

fn binding(role: &str, scope: &str, kind: subject::Kind) -> RoleBinding {
    RoleBinding {
        role: role.into(),
        scope: scope.into(),
        subject: Some(Subject { kind: Some(kind) }),
        ..RoleBinding::default()
    }
}

#[derive(Default)]
struct State {
    /// `ListRoleBindings` pages, one per call in order.
    pages: Vec<Vec<RoleBinding>>,
    principals: Vec<Principal>,
    tokens: Vec<TokenInfo>,
    /// `CreateServiceAccount` answers `ALREADY_EXISTS`.
    name_taken: bool,
    /// `IssueToken` answers `INTERNAL`.
    issue_fails: bool,
    revoked: Vec<String>,
    page_tokens: Vec<String>,
}

#[derive(Clone, Default)]
struct Fake(Arc<Mutex<State>>);

/// The scripted RPCs plus `UNIMPLEMENTED` ones, in one impl so `async_trait` sees every method.
macro_rules! fake_service {
    ($service:ident { $($body:tt)* } $($name:ident($req:ident) -> $resp:ident;)*) => {
        #[tonic::async_trait]
        impl $service for Fake {
            $($body)*
            $(async fn $name(&self, _: Request<$req>) -> Result<Response<$resp>, Status> {
                Err(Status::unimplemented(""))
            })*
        }
    };
}

fake_service! { IdentityService {
    async fn list_role_bindings(
        &self,
        r: Request<ListRoleBindingsRequest>,
    ) -> Result<Response<ListRoleBindingsResponse>, Status> {
        let mut s = self.0.lock().unwrap();
        let token = r.into_inner().page_token;
        s.page_tokens.push(token.clone());
        let i: usize = if token.is_empty() { 0 } else { token.parse().unwrap() };
        let next = if i + 1 < s.pages.len() { (i + 1).to_string() } else { String::new() };
        let bindings = s.pages.get(i).cloned().unwrap_or_default();
        Ok(Response::new(ListRoleBindingsResponse {
            bindings,
            next_page_token: next,
        }))
    }
    async fn list_principals(
        &self,
        _: Request<ListPrincipalsRequest>,
    ) -> Result<Response<ListPrincipalsResponse>, Status> {
        let principals = self.0.lock().unwrap().principals.clone();
        Ok(Response::new(ListPrincipalsResponse {
            principals,
            next_page_token: String::new(),
        }))
    }
    async fn create_service_account(
        &self,
        _: Request<CreateServiceAccountRequest>,
    ) -> Result<Response<CreateServiceAccountResponse>, Status> {
        if self.0.lock().unwrap().name_taken {
            return Err(Status::already_exists("taken"));
        }
        let principal = Principal {
            id: pid(9),
            ..Principal::default()
        };
        Ok(Response::new(CreateServiceAccountResponse {
            principal: Some(principal),
        }))
    }
    async fn issue_token(
        &self,
        _: Request<IssueTokenRequest>,
    ) -> Result<Response<IssueTokenResponse>, Status> {
        if self.0.lock().unwrap().issue_fails {
            return Err(Status::internal("issue failed"));
        }
        let info = TokenInfo {
            expires_time: Some(ts(1_900_000_000_000)),
            ..TokenInfo::default()
        };
        Ok(Response::new(IssueTokenResponse {
            info: Some(info),
            token: TOKEN.into(),
        }))
    }
    async fn list_tokens(
        &self,
        _: Request<ListTokensRequest>,
    ) -> Result<Response<ListTokensResponse>, Status> {
        let tokens = self.0.lock().unwrap().tokens.clone();
        Ok(Response::new(ListTokensResponse {
            tokens,
            next_page_token: String::new(),
        }))
    }
    async fn revoke_token(
        &self,
        r: Request<RevokeTokenRequest>,
    ) -> Result<Response<RevokeTokenResponse>, Status> {
        self.0.lock().unwrap().revoked.push(r.into_inner().token_id);
        Ok(Response::new(RevokeTokenResponse { info: None }))
    }
    async fn bind_role(
        &self,
        _: Request<BindRoleRequest>,
    ) -> Result<Response<BindRoleResponse>, Status> {
        Err(Status::already_exists("bound"))
    }
}
        who_am_i(WhoAmIRequest) -> WhoAmIResponse;
        list_roles(ListRolesRequest) -> ListRolesResponse;
        delete_service_account(DeleteServiceAccountRequest) -> DeleteServiceAccountResponse;
        disable_principal(DisablePrincipalRequest) -> DisablePrincipalResponse;
        enable_principal(EnablePrincipalRequest) -> EnablePrincipalResponse;
        link_slack_user(LinkSlackUserRequest) -> LinkSlackUserResponse;
        unlink_slack_user(UnlinkSlackUserRequest) -> UnlinkSlackUserResponse;
        put_role(PutRoleRequest) -> PutRoleResponse;
        delete_role(DeleteRoleRequest) -> DeleteRoleResponse;
        unbind_role(UnbindRoleRequest) -> UnbindRoleResponse;
}

fake_service! { SystemService {
    async fn health(&self, _: Request<HealthRequest>) -> Result<Response<HealthResponse>, Status> {
        Ok(Response::new(HealthResponse {
            status: ServingStatus::Serving.into(),
            ..HealthResponse::default()
        }))
    }
    async fn get_runtime_info(
        &self,
        _: Request<GetRuntimeInfoRequest>,
    ) -> Result<Response<GetRuntimeInfoResponse>, Status> {
        Ok(Response::new(GetRuntimeInfoResponse {
            connected: true,
            governed: false,
            missing_extensions: vec!["fort-interceptor".into()],
            ..GetRuntimeInfoResponse::default()
        }))
    }
}
        get_auth_config(GetAuthConfigRequest) -> GetAuthConfigResponse;
        get_stats(GetStatsRequest) -> GetStatsResponse;
        run_probe(RunProbeRequest) -> RunProbeResponse;
}

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A short socket path (`sun_path` is 104 bytes on macOS).
fn socket_path() -> PathBuf {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let p = PathBuf::from(format!("/tmp/fa{}-{n}.sock", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

/// Serves `fake` on a fresh socket; the server stops when the runtime does.
fn serve(fake: &Fake) -> SocketAdmin {
    let path = socket_path();
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let router = Server::builder()
        .add_service(SystemServiceServer::new(fake.clone()))
        .add_service(IdentityServiceServer::new(fake.clone()));
    tokio::spawn(router.serve_with_incoming(UnixListenerStream::new(listener)));
    SocketAdmin::new(path, Duration::from_secs(5))
}

fn account() -> ServiceAccountName {
    ServiceAccountName::new("bootstrap-admin").unwrap()
}

#[tokio::test]
async fn admin_bindings_read_every_page_and_disabled() {
    let fake = Fake::default();
    {
        let mut s = fake.0.lock().unwrap();
        let group = subject::Kind::Group(GroupRef {
            issuer_name: "corp".into(),
            name: "ops".into(),
        });
        s.pages = vec![
            vec![
                binding("admin", "global", subject::Kind::UserId(pid(1))),
                binding("viewer", "global", subject::Kind::UserId(pid(5))),
            ],
            vec![binding("admin", "project:x", subject::Kind::UserId(pid(6)))],
            vec![
                binding("admin", "global", subject::Kind::ServiceAccountId(pid(2))),
                binding("admin", "global", group),
            ],
        ];
        // pid(1) is disabled; pid(2) is missing from ListPrincipals, so it counts as enabled.
        s.principals = vec![Principal {
            id: pid(1),
            disabled: true,
            ..Principal::default()
        }];
    }
    let admin = serve(&fake);
    let got = admin.global_admin_bindings().await.unwrap();
    assert_eq!(got.len(), 3, "{got:?}");
    assert_eq!(
        got[0],
        AdminBinding::Principal {
            id: pid(1).parse().unwrap(),
            enabled: false
        }
    );
    assert_eq!(
        got[1],
        AdminBinding::Principal {
            id: pid(2).parse().unwrap(),
            enabled: true
        }
    );
    assert!(matches!(&got[2], AdminBinding::Group(g) if g.name == "ops"));
    assert_eq!(fake.0.lock().unwrap().page_tokens, ["", "1", "2"]);

    // Health and runtime info.
    admin.health().await.unwrap();
    let info = admin.runtime_info().await.unwrap();
    assert!(info.connected && !info.governed);
    assert_eq!(info.missing_extensions, ["fort-interceptor"]);
}

#[tokio::test]
async fn admin_name_taken_and_bound_are_not_errors() {
    let fake = Fake::default();
    let admin = serve(&fake);
    let id: PrincipalId = pid(9).parse().unwrap();
    assert_eq!(
        admin.create_service_account(&account()).await.unwrap(),
        Created::New(id)
    );
    fake.0.lock().unwrap().name_taken = true;
    assert_eq!(
        admin.create_service_account(&account()).await.unwrap(),
        Created::NameTaken
    );
    // BindRole's ALREADY_EXISTS: the binding is there, which is what was asked.
    admin.bind_admin_global(&id).await.unwrap();
    // A service account found by kind and name.
    fake.0.lock().unwrap().principals = vec![
        Principal {
            id: pid(3),
            kind: PrincipalKind::User.into(),
            name: "bootstrap-admin".into(),
            ..Principal::default()
        },
        Principal {
            id: pid(4),
            kind: PrincipalKind::ServiceAccount.into(),
            name: "bootstrap-admin".into(),
            ..Principal::default()
        },
    ];
    let found = admin.find_service_account(&account()).await.unwrap();
    assert_eq!(found, Some(pid(4).parse().unwrap()));
}

#[tokio::test]
async fn admin_revoke_counts_only_active_tokens() {
    let fake = Fake::default();
    let now = SystemClock.now().0;
    let token = |id: &str, expires: i64, revoked: bool| TokenInfo {
        id: id.into(),
        expires_time: Some(ts(expires)),
        revoked_time: revoked.then(|| ts(now - 60_000)),
        ..TokenInfo::default()
    };
    fake.0.lock().unwrap().tokens = vec![
        token("t-active", now + 3_600_000, false),
        token("t-revoked", now + 3_600_000, true),
        token("t-expired", now - 3_600_000, false),
        token("t-active-2", now + 7_200_000, false),
    ];
    let admin = serve(&fake);
    let n = admin.revoke_tokens(&pid(9).parse().unwrap()).await.unwrap();
    assert_eq!(n, 2);
    assert_eq!(fake.0.lock().unwrap().revoked, ["t-active", "t-active-2"]);
}

#[tokio::test]
async fn admin_unreachable_socket_fails_within_timeout() {
    let admin = SocketAdmin::new(socket_path(), Duration::from_secs(2));
    let start = Instant::now();
    let e = admin.health().await.unwrap_err();
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(e.to_string(), "admin socket: fortd is not answering");
    assert!(admin.global_admin_bindings().await.is_err());
}

#[tokio::test]
async fn admin_token_in_no_error_or_debug() {
    let fake = Fake::default();
    let admin = serve(&fake);
    let id: PrincipalId = pid(9).parse().unwrap();
    let (token, expires) = admin
        .issue_token(&id, Duration::from_hours(24), "bootstrap")
        .await
        .unwrap();
    assert_eq!(token.as_str(), TOKEN);
    assert_eq!(expires.0, 1_900_000_000_000);
    assert!(!format!("{admin:?}").contains(TOKEN));

    fake.0.lock().unwrap().issue_fails = true;
    let e = admin
        .issue_token(&id, Duration::from_hours(24), "bootstrap")
        .await
        .unwrap_err();
    for text in [e.to_string(), format!("{e:?}")] {
        assert!(!text.contains(TOKEN), "{text}");
        assert!(!text.contains("arc_pat_"), "{text}");
    }
}
