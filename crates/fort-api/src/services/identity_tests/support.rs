//! The harness: M08h's test world (the real router, layer and services over `FakeStore`) seeded
//! with design/05 §7.4's matrix, and M07e2's `IdentityService` over the real `Authorizer` and
//! the set engine. `ApiDeps.authz` is the service's `permission_check()`, as M08i wires it; one
//! real `LocalTokens` verifies `arc_pat_` bearers and is the service's cache. A bearer naming a
//! known caller is that caller (refused once its principal is disabled, like an OIDC token);
//! the admin socket is break-glass with the peer's uid.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_authn::peercred::{AdmittedPeer, PeerCred};
use fort_authn::tokens::Pepper;
use fort_authn::{Authenticator, AuthnError, LocalTokens, RequestCredentials, SlackLinks};
use fort_authz::{Authorizer, IdentityDeps, IdentityService};
use fort_config::DaemonConfig;
use fort_config::auth::{AuthConfig, OidcIssuer};
use fort_core::identity::{AuthVia, Caller, CallerPrincipal};
use fort_core::{Clock, OrgId, PrincipalId};
use fort_proto::v1::subject::Kind;
use fort_proto::v1::{self as pb, ErrorCode};
use fort_store::repos::{IdentityRepo, LedgerOutboxRepo};
use fort_testkit::fixtures::{CORP, FIXTURE_TIME, OTHER};
use fort_testkit::{FakeStore, RbacFixture, TestClock, rbac_matrix};
use prost::Message;
use serde_json::Value;
use tonic::codegen::http;
use tonic::transport::server::TcpConnectInfo;
use tonic::{Code, Status};
use tower::ServiceExt as _;

use super::engine::SetEngine;
use super::hold::Held;
use crate::authz::layer_tests::grpc;
use crate::services::identity::IdentityApi;
use crate::services::test_world::{World, messages, world_build};
use crate::{ApiDeps, router};

/// Who calls: a bearer (a known caller's key, or a token), or a root peer of the admin socket.
#[derive(Clone, Copy, Debug)]
pub(super) enum Who<'a> {
    Bearer(&'a str),
    Socket(u32),
}

/// Break-glass on the admin socket.
pub(super) const BG: Who<'static> = Who::Socket(0);

/// Bearers: `arc_pat_` tokens through `tokens`, else the caller named; the socket's peer is
/// break-glass.
pub(super) struct TestAuthn {
    pub(super) tokens: Arc<LocalTokens>,
    pub(super) store: Arc<FakeStore>,
    pub(super) users: Mutex<HashMap<String, Caller>>,
}

#[async_trait]
impl Authenticator for TestAuthn {
    async fn authenticate(&self, req: &RequestCredentials<'_>) -> Result<Caller, AuthnError> {
        match req {
            RequestCredentials::Bearer { header, .. } => {
                let bearer = header
                    .strip_prefix("Bearer ")
                    .ok_or(AuthnError::Malformed)?;
                if bearer.starts_with("arc_pat_") {
                    return self.tokens.verify(bearer).await;
                }
                let found = self.users.lock().unwrap().get(bearer).cloned();
                let caller = found.ok_or(AuthnError::Invalid)?;
                if let CallerPrincipal::Principal { id, .. } = caller.principal {
                    let row = self.store.get_principal(&id).await.unwrap();
                    if row.is_none_or(|p| p.disabled_at.is_some()) {
                        return Err(AuthnError::Disabled);
                    }
                }
                Ok(caller)
            }
            RequestCredentials::UnixPeer { uid, pid, .. } => Ok(break_glass(*uid, *pid)),
        }
    }
}

/// A break-glass caller of peer `uid`.
pub(super) fn break_glass(uid: u32, pid: u32) -> Caller {
    Caller {
        principal: CallerPrincipal::BreakGlass,
        via: AuthVia::BreakGlass { uid, pid },
        groups: vec![],
        credential_expires_at: None,
    }
}

/// The service and what it shares with the authenticator.
pub(super) struct Identity {
    pub(super) svc: Arc<IdentityService>,
    pub(super) tokens: Arc<LocalTokens>,
    pub(super) slack: Arc<SlackLinks>,
    pub(super) held: Arc<Held>,
}

/// The service over `store` (through [`Held`]), started.
pub(super) async fn identity(
    store: &Arc<FakeStore>,
    clock: Arc<dyn Clock>,
    auth: AuthConfig,
) -> Identity {
    let held = Arc::new(Held::new(store.clone()));
    let repo: Arc<dyn IdentityRepo> = held.clone();
    let dir = std::env::temp_dir().join(format!("fort-api-id-{}", ulid::Ulid::generate()));
    std::fs::create_dir(&dir).unwrap();
    let (path, org) = (dir.join("token.pepper"), OrgId::default());
    let pepper = Pepper::load_or_create(&path, &**store, &org).await.unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let tokens = Arc::new(LocalTokens::new(repo.clone(), clock.clone(), pepper));
    let slack = Arc::new(SlackLinks::new(repo.clone(), clock.clone()));
    let svc = Arc::new(IdentityService::new(IdentityDeps {
        org: OrgId::default(),
        repo,
        outbox: store.clone(),
        authz: Arc::new(Authorizer::new(Arc::new(SetEngine))),
        tokens: tokens.clone(),
        slack: slack.clone(),
        caches: vec![tokens.clone()],
        clock,
        auth,
        local: Some(store.clone()),
    }));
    svc.start().await.unwrap();
    Identity {
        svc,
        tokens,
        slack,
        held,
    }
}

/// Wires `id` into `deps`: the service, its permission check (the services' check is set when
/// the world is built) and the test authenticator over `users`.
pub(super) fn wire(
    deps: &mut ApiDeps,
    id: &Identity,
    store: &Arc<FakeStore>,
    users: HashMap<String, Caller>,
) {
    deps.authz = id.svc.permission_check();
    deps.identity = Some(IdentityApi {
        service: id.svc.clone(),
    });
    deps.authn = Arc::new(TestAuthn {
        tokens: id.tokens.clone(),
        store: store.clone(),
        users: Mutex::new(users),
    });
}

/// `[auth]` with the matrix's issuers `corp` and `other`.
pub(super) fn matrix_auth() -> AuthConfig {
    let issuer = |name: &str, url: &str| -> OidcIssuer {
        serde_json::from_value(serde_json::json!({
            "name": name, "issuer": url, "client_id": "fort",
        }))
        .unwrap()
    };
    let mut a = AuthConfig::default();
    a.oidc.issuers = vec![issuer("corp", CORP), issuer("other", OTHER)];
    a
}

/// The matrix world.
pub(super) struct H {
    pub(super) w: World,
    pub(super) f: RbacFixture,
    pub(super) id: Identity,
    pub(super) clock: TestClock,
}

/// The matrix world, with every caller's key its fixture name; `1`, the bearer of M08h's
/// `Watch::open`, is alice.
pub(super) async fn harness() -> H {
    harness_seeded(true).await
}

/// The matrix world's services over a store with **no** principal or binding: the state of an
/// installation before its first administrator exists (M25d).
pub(super) async fn harness_empty() -> H {
    harness_seeded(false).await
}

async fn harness_seeded(seeded: bool) -> H {
    let store = Arc::new(FakeStore::new());
    let f = rbac_matrix().unwrap();
    if seeded {
        store.seed(&f).unwrap();
    }
    let clock = TestClock::new(FIXTURE_TIME);
    let id = identity(&store, Arc::new(clock.clone()), matrix_auth()).await;
    let (check, svc) = (Some(id.svc.permission_check()), id.svc.clone());
    let mut w = world_build(store.clone(), DaemonConfig::default(), check, |d| {
        d.project_set = svc;
    });
    let mut users: HashMap<String, Caller> = f
        .principals
        .iter()
        .filter(|p| p.principal.is_some())
        .map(|p| (p.name.to_owned(), p.caller.clone()))
        .collect();
    users.insert("1".into(), f.get("alice").unwrap().caller.clone());
    // A signed-in local person (a console session), for the root-only checks of M25d.
    let alice = f.get("alice").unwrap().principal.as_ref().unwrap().id;
    users.insert(
        "local-session".into(),
        Caller {
            principal: CallerPrincipal::Principal {
                id: alice,
                kind: fort_core::identity::PrincipalKind::LocalUser,
            },
            via: AuthVia::LocalSession {
                session: fort_core::local_auth::LocalSessionId::from_ulid(ulid::Ulid::generate()),
                credential_epoch: fort_core::local_auth::CredentialEpoch::new(1).unwrap(),
            },
            groups: vec![],
            credential_expires_at: None,
        },
    );
    wire(&mut w.deps, &id, &store, users);
    drain(&store).await;
    H { w, f, id, clock }
}

impl H {
    pub(super) fn id(&self, name: &str) -> PrincipalId {
        self.f.get(name).unwrap().principal.as_ref().unwrap().id
    }

    pub(super) fn caller(&self, name: &str) -> Caller {
        self.f.get(name).unwrap().caller.clone()
    }

    /// The `sre` project's binding scope.
    pub(super) fn sre(&self) -> String {
        format!("project:{}", self.f.sre().unwrap())
    }

    /// One unary `IdentityService` call.
    pub(super) async fn call<M: Message + Default>(
        &self,
        who: Who<'_>,
        rpc: &str,
        req: &impl Message,
    ) -> Result<M, Status> {
        call(&self.w.deps, who, rpc, req).await
    }

    /// Every pending outbox row: `(change, payload)`.
    pub(super) async fn outbox(&self) -> Vec<(String, Value)> {
        outbox(&self.w.store).await
    }
}

/// The HTTP request of one call to `path`, any service's.
pub(super) fn request_at(
    who: Who<'_>,
    path: &str,
    req: &impl Message,
) -> http::Request<tonic::body::Body> {
    match who {
        Who::Bearer(b) => grpc(path, req, Some(&format!("Bearer {b}"))),
        Who::Socket(uid) => {
            let mut http = grpc(path, req, None);
            http.extensions_mut().remove::<TcpConnectInfo>();
            let cred = PeerCred {
                uid,
                gid: uid,
                pid: 4242,
            };
            let groups = Vec::new();
            http.extensions_mut().insert(AdmittedPeer { cred, groups });
            http
        }
    }
}

/// One unary `IdentityService` call through `router(deps)`.
pub(super) async fn call<M: Message + Default>(
    deps: &ApiDeps,
    who: Who<'_>,
    rpc: &str,
    req: &impl Message,
) -> Result<M, Status> {
    call_at(deps, who, &format!("/fort.v1.IdentityService/{rpc}"), req).await
}

/// One unary call to `path` through `router(deps)`.
pub(super) async fn call_at<M: Message + Default>(
    deps: &ApiDeps,
    who: Who<'_>,
    path: &str,
    req: &impl Message,
) -> Result<M, Status> {
    let resp = router(deps)
        .oneshot(request_at(who, path, req))
        .await
        .unwrap();
    let mut got = messages::<M>(resp).await?;
    Ok(got.remove(0))
}

/// Every pending outbox row of `store`: `(change, payload)`.
pub(super) async fn outbox(store: &FakeStore) -> Vec<(String, Value)> {
    let rows = store.pending(100_000).await.unwrap();
    rows.iter()
        .map(|r| {
            let body = serde_json::to_value(r.draft.body()).unwrap();
            let payload = body["payload"].clone();
            let change = payload["change"].as_str().unwrap_or_default().to_owned();
            (change, payload)
        })
        .collect()
}

/// Drains the outbox, as the ledger writer would, so setup rows never hold up a change.
pub(super) async fn drain(store: &FakeStore) {
    let rows = store.pending(100_000).await.unwrap();
    let ids: Vec<_> = rows.iter().map(|r| r.id).collect();
    store.delete(&ids).await.unwrap();
}

/// A refused call's code, error code and sub-reason.
pub(super) fn refused(st: &Status) -> (Code, ErrorCode, String) {
    let d = crate::error::tests::detail_of(st);
    (st.code(), d.code(), d.reason)
}

/// A `BindRoleRequest` of `role` at `scope` for `subject`.
pub(super) fn bind_req(subject: Kind, role: &str, scope: &str) -> pb::BindRoleRequest {
    pb::BindRoleRequest {
        binding: Some(pb::RoleBinding {
            role: role.to_owned(),
            scope: scope.to_owned(),
            subject: Some(pb::Subject {
                kind: Some(subject),
            }),
            ..pb::RoleBinding::default()
        }),
    }
}

/// As `who`: binds `role` at `scope` to `subject`; the binding.
pub(super) async fn bind(
    deps: &ApiDeps,
    who: Who<'_>,
    subject: Kind,
    role: &str,
    scope: &str,
) -> pb::RoleBinding {
    let req = bind_req(subject, role, scope);
    let got: pb::BindRoleResponse = call(deps, who, "BindRole", &req).await.unwrap();
    got.binding.unwrap()
}

/// As break-glass: a service account `name`, bound to `role` globally (unless empty), with a
/// fresh token. Its id and token.
pub(super) async fn account(deps: &ApiDeps, name: &str, role: &str) -> (String, String) {
    let req = pb::CreateServiceAccountRequest {
        name: name.to_owned(),
        display: String::new(),
    };
    let got: pb::CreateServiceAccountResponse =
        call(deps, BG, "CreateServiceAccount", &req).await.unwrap();
    let id = got.principal.unwrap().id;
    if !role.is_empty() {
        bind(deps, BG, Kind::ServiceAccountId(id.clone()), role, "global").await;
    }
    let req = pb::IssueTokenRequest {
        service_account_id: id.clone(),
        ttl: None,
        description: String::new(),
    };
    let got: pb::IssueTokenResponse = call(deps, BG, "IssueToken", &req).await.unwrap();
    (id, got.token)
}
