//! The console's verified local caller is accepted only on the console entry (design/18 §3,
//! CON-004): `api.listen` and the admin socket refuse it, and never read cookies.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::format_collect,
    reason = "test fixture failures stop the test"
)]

use std::convert::Infallible;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::sync::Arc;
use std::time::Duration;

use argon2::password_hash::try_generate_salt;
use argon2::{Algorithm, Argon2, Params, PasswordHasher as _, Version};
use fort_authn::HashWorkers;
use fort_authn::local::{
    LocalAuth, LocalLimits, LocalSessionVerifier, LoginOutcome, VerifiedLocalCaller,
    load_local_pepper,
};
use fort_authn::peercred::{AdmittedPeer, PeerCred};
use fort_core::ActorRef;
use fort_core::identity::{Permission, PrincipalId, Scope};
use fort_core::local_auth::{LocalPassword, LocalUsername};
use fort_core::time::TimestampMs;
use fort_proto::v1::ListAgentsRequest;
use fort_store::repos::LocalAccountRepo;
use fort_store::types::{LocalDelivery, LocalEpochGuard, NewLocalAccount, OrgId, PhcHash};
use fort_testkit::{FakeStore, TestClock};
use sha2::{Digest, Sha256};
use tonic::Code;
use tonic::body::Body;
use tonic::codegen::http;
use tonic::transport::server::TcpConnectInfo;
use tower::{Layer as _, ServiceExt as _};

use super::layer_tests::{grpc, status_of};
use super::test_support::fixture;
use super::{AuthzLayer, Entry};

const KEY: [u8; 32] = [5; 32];
const TEMP: &str = "temporary-password-for-the-entry-test";
const GOOD: &str = "quiet orchard ladder 7 lantern";
const LIST_AGENTS: &str = "/fort.v1.AgentService/ListAgents";

fn pw(s: &str) -> LocalPassword {
    LocalPassword::new(s.to_owned()).unwrap()
}

/// The PHC fort-authn would store for `password` under `KEY`, and that pepper's id.
fn phc(password: &str) -> (PhcHash, String) {
    let params = Params::new(19_456, 2, 1, Some(32)).unwrap();
    let a = Argon2::new_with_secret(&KEY, Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let salt = try_generate_salt().unwrap();
    let hash = a
        .hash_password_with_salt(password.as_bytes(), &salt)
        .unwrap()
        .to_string();
    let id = Sha256::digest(KEY)
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect();
    (PhcHash(hash), id)
}

/// A real verified caller for local principal `n`, through sign-in, setup and verification.
async fn local_caller(n: u128) -> Arc<VerifiedLocalCaller> {
    let store = Arc::new(FakeStore::new());
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(1_800_000_000_000)));
    let dir = std::env::temp_dir().join(format!("fort-api-local-{}", ulid::Ulid::generate()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("local-password.pepper");
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap();
    f.write_all(&KEY).unwrap();
    let id = PrincipalId::from_ulid(ulid::Ulid::from(n));
    let name = LocalUsername::new(format!("person-{n}")).unwrap();
    let now = fort_core::Clock::now(&*clock);
    let (temp, pepper_id) = phc(TEMP);
    let a = store
        .provision_local(&NewLocalAccount {
            id,
            org_id: OrgId::default(),
            username: name.clone(),
            person: Some(format!("{name}@example.com").parse().unwrap()),
            display: String::new(),
            phc_hash: temp,
            pepper_id,
            expires_at: now.saturating_add(Duration::from_hours(24)),
            bindings: vec![],
            bootstrap_group_seen_after: None,
            created_by: ActorRef::break_glass(0),
            now,
        })
        .await
        .unwrap();
    let guard = LocalEpochGuard {
        org_id: a.org_id.clone(),
        principal_id: id,
        expected_epoch: a.credential_epoch,
        by: ActorRef::principal(id),
        now,
    };
    store
        .activate_delivery(&LocalDelivery { guard })
        .await
        .unwrap();
    let limits = LocalLimits {
        account_per_minute: 5,
        source_per_minute: 30,
        cooldown: Duration::from_mins(1),
        max_sessions: 10,
        max_sessions_per_principal: 5,
        session_max: Duration::from_hours(12),
    };
    let auth = LocalAuth::new(
        OrgId::default(),
        store.clone(),
        store,
        clock,
        load_local_pepper(&path).unwrap(),
        HashWorkers::new(2, Duration::from_secs(2)),
        limits,
    );
    let source = "192.0.2.1".parse().unwrap();
    let LoginOutcome::Setup(s) = auth.login(name.as_str(), &pw(TEMP), source).await.unwrap() else {
        panic!("setup only");
    };
    let login = auth
        .setup(&s.handle, &pw(GOOD), &pw(GOOD), source)
        .await
        .unwrap();
    Arc::new(auth.verify(&login.handle).await.unwrap())
}

type Inner = tower::util::BoxCloneService<http::Request<Body>, http::Response<Body>, Infallible>;

fn layer(deps: &crate::ApiDeps, entry: Entry) -> super::AuthzService<Inner> {
    let inner = tower::service_fn(|_req: http::Request<Body>| async {
        Ok::<_, Infallible>(
            tonic::Status::from(crate::ApiError::NotImplemented { rpc: "test" }).into_http(),
        )
    });
    AuthzLayer::new(Arc::new(crate::shared(deps, entry)))
        .layer(tower::util::BoxCloneService::new(inner))
}

#[tokio::test]
async fn con_004_local_cookie_and_extensions_refused_on_tcp_uds() {
    // contract: CON-004
    let f = fixture();
    // Principal 7's id ends in 7, the fixture's grant key.
    f.authz.grant(7, Permission::AgentsRead, Scope::Global);
    let caller = local_caller(7).await;
    let list = ListAgentsRequest::default();

    // The console entry accepts the verified caller with no credential beside it.
    let mut ok = grpc(LIST_AGENTS, &list, None);
    ok.extensions_mut().insert(caller.clone());
    let resp = layer(&f.deps, Entry::Console).oneshot(ok).await.unwrap();
    assert_eq!(
        status_of(resp).await.code(),
        Code::Unimplemented,
        "reached the handler"
    );

    // ... but never beside a bearer.
    let mut both = grpc(LIST_AGENTS, &list, Some("Bearer 7"));
    both.extensions_mut().insert(caller.clone());
    let resp = layer(&f.deps, Entry::Console).oneshot(both).await.unwrap();
    assert_eq!(status_of(resp).await.code(), Code::Unauthenticated);

    // `api.listen` refuses the extension over TCP, and reads no cookie.
    let mut tcp = grpc(LIST_AGENTS, &list, None);
    tcp.extensions_mut().insert(caller.clone());
    let resp = layer(&f.deps, Entry::Network).oneshot(tcp).await.unwrap();
    assert_eq!(status_of(resp).await.code(), Code::Unauthenticated);
    let mut cookie = grpc(LIST_AGENTS, &list, None);
    cookie.headers_mut().insert(
        http::header::COOKIE,
        http::HeaderValue::from_static(
            "__Host-fort_session=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
    );
    let resp = layer(&f.deps, Entry::Network)
        .oneshot(cookie)
        .await
        .unwrap();
    assert_eq!(
        status_of(resp).await.code(),
        Code::Unauthenticated,
        "a cookie is never read"
    );

    // The admin socket refuses it too.
    let mut uds = grpc(LIST_AGENTS, &list, None);
    uds.extensions_mut().remove::<TcpConnectInfo>();
    uds.extensions_mut().insert(AdmittedPeer {
        cred: PeerCred {
            uid: 0,
            gid: 0,
            pid: 1,
        },
        groups: Vec::new(),
    });
    uds.extensions_mut().insert(caller);
    let resp = layer(&f.deps, Entry::Network).oneshot(uds).await.unwrap();
    assert_eq!(status_of(resp).await.code(), Code::Unauthenticated);
}
