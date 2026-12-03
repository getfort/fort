//! The admin socket with M07b's real `AdminPeers`: every connection is admitted and recorded
//! before it is served (AUTH-013), and a supplementary `fort` group authenticates (AUTH-004).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use fort_authn::AdminPeers;
use fort_authn::peercred::{AdmittedPeer, PeerCred, effective_gid};
use fort_config::DaemonConfig;
use fort_core::ledger::payload::EntryKind;
use fort_core::{SystemClock, TimestampMs};
use fort_proto::v1::GetAgentRequest;
use fort_proto::v1::agent_service_client::AgentServiceClient;
use fort_testkit::{FakeLedger, TestClock};
use tokio::net::UnixListener;
use tokio_util::sync::CancellationToken;
use tonic::Code;
use tonic::transport::Endpoint;
use tonic::transport::server::TcpConnectInfo;
use tower::ServiceExt as _;

use crate::ApiDeps;
use crate::authz::layer_tests::{grpc, status_of};
use crate::authz::test_support::{FakeScopes, SRE_AGENT, fixture};
use crate::server::serve_admin;

const FORT: u32 = 990;

fn peers(fort_gid: u32) -> (Arc<FakeLedger>, Arc<AdminPeers>) {
    let ledger = Arc::new(FakeLedger::new());
    let clock = Arc::new(TestClock::new(TimestampMs::from_millis(1_800_000_000_000)));
    let peers = AdminPeers::new(fort_gid, ledger.clone(), clock);
    (ledger, Arc::new(peers))
}

fn get() -> GetAgentRequest {
    GetAgentRequest {
        agent_id: SRE_AGENT.into(),
    }
}

/// Serves the fixture's routes on a fresh socket admitted by `peers`; one `GetAgent` call.
async fn call_admin(peers: Arc<AdminPeers>) -> (tonic::Status, Vec<String>) {
    let f = fixture();
    let sock = std::env::temp_dir().join(format!("fa-{}.sock", ulid::Ulid::generate()));
    let listener = UnixListener::bind(&sock).unwrap();
    let t = CancellationToken::new();
    let (deps, tt) = (f.deps.clone(), t.clone());
    tokio::spawn(async move { serve_admin(&deps, listener, peers, tt).await.unwrap() });
    let ch = Endpoint::from_shared(format!("unix:{}", sock.display()))
        .unwrap()
        .connect_lazy();
    let st = AgentServiceClient::new(ch)
        .get_agent(get())
        .await
        .unwrap_err();
    t.cancel();
    let _ = std::fs::remove_file(&sock);
    let seen = f.authn.seen.lock().unwrap().clone();
    (st, seen)
}

#[tokio::test]
async fn auth_013_every_admin_connection_is_recorded_before_it_is_served() {
    // contract: AUTH-013
    let (ledger, admin) = peers(effective_gid().unwrap());
    let (st, seen) = call_admin(admin).await;
    assert_eq!(st.code(), Code::PermissionDenied, "served: {st:?}");
    assert_eq!(ledger.kinds(), vec![EntryKind::BreakGlassSession]);
    assert!(
        seen.len() == 1 && seen[0].starts_with("UnixPeer") && seen[0].contains("groups"),
        "{seen:?}"
    );
}

#[tokio::test]
async fn auth_013_an_unrecordable_admin_connection_is_closed_unserved() {
    // contract: AUTH-013
    let (ledger, admin) = peers(effective_gid().unwrap());
    ledger.fail_next_append(1);
    let (st, seen) = call_admin(admin).await;
    assert_ne!(st.code(), Code::PermissionDenied, "never served: {st:?}");
    assert!(seen.is_empty(), "no RPC reached the layer: {seen:?}");
    assert!(ledger.kinds().is_empty());
}

#[tokio::test]
async fn auth_004_a_supplementary_fort_group_authenticates_through_the_layer() {
    // contract: AUTH-004
    let f = fixture();
    let (_ledger, admin) = peers(FORT);
    let deps = ApiDeps::new(
        Arc::new(DaemonConfig::default()),
        admin,
        f.authz.clone(),
        Arc::new(FakeScopes::default()),
        f.sink.clone(),
        Arc::new(SystemClock),
    );
    let router = crate::router(&deps);
    for (groups, admitted) in [(vec![27, FORT], true), (vec![27, 44], false)] {
        let mut req = grpc("/fort.v1.AgentService/GetAgent", &get(), None);
        req.extensions_mut().remove::<TcpConnectInfo>();
        req.extensions_mut().insert(AdmittedPeer {
            cred: PeerCred {
                uid: 1000,
                gid: 100,
                pid: 4242,
            },
            groups,
        });
        let st = status_of(router.clone().oneshot(req).await.unwrap()).await;
        assert_eq!(st.code() == Code::Unauthenticated, !admitted, "{st:?}");
    }
}
