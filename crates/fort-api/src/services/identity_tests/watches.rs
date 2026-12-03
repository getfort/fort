//! After an identity change: a change survives its request being dropped, open `WatchAgents`
//! streams re-check their scope, and open `WatchApprovals` streams end retryably and resume
//! from a fresh, re-filtered snapshot (the coordinator's 2a on #183).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fort_authz::service::SubjectInput;
use fort_core::identity::{
    AuthVia, AuthzTarget, Caller, CallerPrincipal, Permission, PrincipalKind,
};
use fort_core::identity::{Scope, TokenId};
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::{ApprovalId, Clock, OrgId, PrincipalId};
use fort_proto::v1::subject::Kind;
use fort_proto::v1::watch_approvals_response::Event;
use fort_proto::v1::{self as pb, ErrorCode, WatchAgentsRequest};
use fort_store::types::AgentStatus;
use tonic::Code;

use super::support::{
    BG, H, Identity, Who, account, bind, break_glass, drain, harness, identity, refused, wire,
};
use crate::AgentEvent;
use crate::authz::test_support::caller;
use crate::services::agent_feed::Feed as AgentFeed;
use crate::services::approval::{ApprovalApi, ApprovalParts};
use crate::services::approval_tests::calls::Feed;
use crate::services::approval_tests::support::{World, user};
use crate::services::project_tests::{
    Event as AgentEv, Watch, agent_id, apply, project_id, set_status,
};
use crate::watch::{Subscription, WatchItem};

/// The agent hub, past its (empty) snapshot.
async fn agent_hub(h: &H) -> Subscription<AgentEvent> {
    let s = h.w.deps.services_handle().unwrap().0;
    let all = Arc::new(|_: &AgentEvent| true);
    let mut sub = s
        .hub
        .subscribe("", async { Ok(Vec::new()) }, all)
        .await
        .unwrap();
    assert!(matches!(
        sub.next().await,
        Some(Ok(WatchItem::SnapshotEnd { .. }))
    ));
    sub
}

/// Whether the hub sends a rescope within 3 s.
async fn rescoped(sub: &mut Subscription<AgentEvent>) -> bool {
    let wait = async {
        loop {
            match sub.next().await {
                Some(Ok(WatchItem::Rescope)) => return true,
                Some(Ok(_)) => {}
                _ => return false,
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(3), wait)
        .await
        .unwrap_or(false)
}

/// Waits up to 3 s for `f`.
async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..300 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("never: {what}");
}

/// Calls `rpc` as break-glass with the store held after the commit; the request is dropped at
/// 50 ms, then the store released.
async fn dropped(h: &H, rpc: &str, req: &impl prost::Message) {
    h.id.held.armed.store(true, Ordering::SeqCst);
    let call = h.call::<pb::UnbindRoleResponse>(BG, rpc, req);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), call)
            .await
            .is_err(),
        "{rpc} held"
    );
    let reached = tokio::time::timeout(Duration::from_secs(3), h.id.held.reached.notified());
    reached.await.expect("committed, then held");
    h.id.held.release.notify_one();
}

#[tokio::test]
async fn identity_change_survives_cancellation() {
    let h = harness().await;
    let check = h.w.deps.authz.clone();
    let erin = h.caller("erin");
    let holds = |c: &Caller| check.check(c, Permission::IdentitiesRead, AuthzTarget::System);
    let b = bind(
        &h.w.deps,
        BG,
        Kind::UserId(h.id("erin").to_string()),
        "viewer",
        "global",
    )
    .await;
    assert!(holds(&erin));
    let mut hub = agent_hub(&h).await;
    dropped(
        &h,
        "UnbindRole",
        &pb::UnbindRoleRequest { binding_id: b.id },
    )
    .await;
    until("the unbind's rebuild", || !holds(&erin)).await;
    assert!(rescoped(&mut hub).await, "the agent hub rescoped");
    let (id, token) = account(&h.w.deps, "robot", "viewer").await;
    let robot = Caller {
        principal: CallerPrincipal::Principal {
            id: id.parse::<PrincipalId>().unwrap(),
            kind: PrincipalKind::ServiceAccount,
        },
        via: AuthVia::LocalToken {
            token: TokenId::from_ulid(ulid::Ulid::nil()),
        },
        groups: vec![],
        credential_expires_at: None,
    };
    assert!(holds(&robot));
    dropped(
        &h,
        "DisablePrincipal",
        &pb::DisablePrincipalRequest { principal_id: id },
    )
    .await;
    assert!(rescoped(&mut hub).await, "the agent hub rescoped");
    assert!(!holds(&robot), "EnabledOnly refuses the disabled account");
    let st = h
        .call::<pb::WhoAmIResponse>(Who::Bearer(&token), "WhoAmI", &pb::WhoAmIRequest {})
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::Unauthenticated);
}

#[tokio::test]
#[allow(clippy::too_many_lines, reason = "one sequence of calls, in order")]
async fn identity_disable_ends_open_watch() {
    let h = harness().await;
    let store = &h.w.store;
    apply(
        store,
        &["alpha", "beta"],
        &[("alpha", "a1"), ("beta", "b1")],
    )
    .await;
    drain(store).await;
    let (alpha, beta) = (
        project_id(store, "alpha").await,
        project_id(store, "beta").await,
    );
    // `1`, the bearer of `Watch::open`, is alice: a group grant on alpha, a direct one on beta.
    let group = pb::GroupRef {
        issuer_name: "corp".into(),
        name: "sre-oncall".into(),
    };
    bind(
        &h.w.deps,
        BG,
        Kind::Group(group),
        "viewer",
        &format!("project:{alpha}"),
    )
    .await;
    bind(
        &h.w.deps,
        BG,
        Kind::UserId(h.id("alice").to_string()),
        "viewer",
        &format!("project:{beta}"),
    )
    .await;
    let s = h.w.deps.services_handle().unwrap().0;
    let mut feed = AgentFeed::seeded(&s).await;
    let mut watch = Watch::open(&h.w, &WatchAgentsRequest::default())
        .await
        .unwrap();
    let mut shown = Vec::new();
    loop {
        match watch.next().await.event.unwrap() {
            AgentEv::Upsert(a) => shown.push(a.id),
            AgentEv::SnapshotEnd(_) => break,
            other => panic!("unexpected {other:?}"),
        }
    }
    let (a1, b1) = (
        agent_id(store, "alpha", "a1").await,
        agent_id(store, "beta", "b1").await,
    );
    let mut want = vec![a1.to_string(), b1.to_string()];
    want.sort();
    shown.sort();
    assert_eq!(shown, want);
    let req = pb::DisablePrincipalRequest {
        principal_id: h.id("alice").to_string(),
    };
    let _: pb::DisablePrincipalResponse = h
        .call(Who::Bearer("boot"), "DisablePrincipal", &req)
        .await
        .unwrap();
    let mut gone = Vec::new();
    for _ in 0..2 {
        match watch.next().await.event.unwrap() {
            AgentEv::RemovedAgentId(id) => gone.push(id),
            other => panic!("not a removal: {other:?}"),
        }
    }
    gone.sort();
    assert_eq!(gone, want, "every agent it showed");
    set_status(store, a1, AgentStatus::Running, 0).await;
    feed.tick(&s).await;
    assert!(watch.quiet().await, "no later agent update");
}

/// Drops every notification.
struct Quiet;

impl ApprovalNotifier for Quiet {
    fn notify(&self, _: ApprovalEvent) {}
}

/// M05e's approval world with the identity service: users 1 and 2 are `viewer` on alpha,
/// `boot` is the global admin, and `ApprovalService` checks through the service.
async fn approvals() -> (World, Identity) {
    let mut w = World::new().await;
    let clock: Arc<dyn Clock> = w.clock.clone();
    let id = identity(&w.store, clock, w.deps.config.auth.clone()).await;
    let bg = break_glass(0, 1);
    let boot = id
        .svc
        .create_service_account(&bg, "boot", "")
        .await
        .unwrap();
    let admin = SubjectInput::ServiceAccount(boot.id);
    id.svc
        .bind(&bg, &admin, "admin", Scope::Global)
        .await
        .unwrap();
    let alpha = Scope::Project(w.agents[0].project_id);
    for n in [1, 2] {
        id.svc
            .bind(&bg, &SubjectInput::User(user(n)), "viewer", alpha)
            .await
            .unwrap();
    }
    let users = (1..=4).map(|n: u8| (n.to_string(), caller(n))).collect();
    let store = w.store.clone();
    wire(&mut w.deps, &id, &store, users);
    let parts = ApprovalParts {
        org: OrgId::default(),
        book: w.book.clone(),
        approvals: w.api_repo.clone(),
        step_ups: w.api_repo.clone(),
        agents: store.clone(),
        identity: store.clone(),
        oidc: w.idp.clone(),
        notifier: Arc::new(Quiet),
        tasks: w.tasks.clone(),
        shutdown: w.shutdown.clone(),
    };
    w.deps.approvals = Some(ApprovalApi::new(parts, &w.deps));
    drain(&store).await;
    (w, id)
}

type View = BTreeMap<String, pb::ApprovalState>;

/// A snapshot's rows (each must come once) and its resume token.
async fn snapshot(f: &mut Feed) -> (View, String) {
    let mut view = View::new();
    loop {
        let m = f.next().await.unwrap().unwrap();
        match m.event.unwrap() {
            Event::Upsert(a) => assert!(
                view.insert(a.id.clone(), a.state()).is_none(),
                "a row twice"
            ),
            Event::SnapshotEnd(_) => return (view, m.resume_token),
            Event::Heartbeat(_) => panic!("a heartbeat inside the snapshot"),
        }
    }
}

/// The stream ends with a retryable `STORE_BUSY` before its third message.
async fn ends_busy(f: &mut Feed) {
    for _ in 0..3 {
        match f.next().await {
            Some(Ok(_)) => {}
            Some(Err(st)) => {
                assert_eq!(
                    refused(&st),
                    (Code::Unavailable, ErrorCode::StoreBusy, String::new())
                );
                assert!(crate::error::tests::detail_of(&st).retryable);
                return;
            }
            None => panic!("ended without an error"),
        }
    }
    panic!("the stream stayed open");
}

fn ids(v: &[ApprovalId]) -> BTreeSet<String> {
    v.iter().map(ToString::to_string).collect()
}

#[tokio::test(start_paused = true)]
async fn identity_rescope_approval_watch_resumes() {
    let (w, _id) = approvals().await;
    let mut alpha = vec![w.open(0).await, w.open(0).await];
    w.open(1).await;
    let (mut one, mut two) = (w.watch(1, "").await.unwrap(), w.watch(2, "").await.unwrap());
    let (view, token) = snapshot(&mut one).await;
    assert_eq!(view.keys().cloned().collect::<BTreeSet<_>>(), ids(&alpha));
    let (_, two_token) = snapshot(&mut two).await;
    // Two identity changes: user 2 disabled, an unrelated role bound.
    let req = pb::DisablePrincipalRequest {
        principal_id: user(2).to_string(),
    };
    let _: pb::DisablePrincipalResponse =
        super::support::call(&w.deps, BG, "DisablePrincipal", &req)
            .await
            .unwrap();
    ends_busy(&mut one).await;
    ends_busy(&mut two).await;
    bind(
        &w.deps,
        BG,
        Kind::UserId(user(3).to_string()),
        "viewer",
        "global",
    )
    .await;
    alpha.push(w.open(0).await);
    let st = w.watch(2, &two_token).await.err().unwrap();
    assert!(
        matches!(st.code(), Code::Unauthenticated | Code::PermissionDenied),
        "{st:?}"
    );
    // The snapshot replaces the client's view; updates apply by approval id.
    let mut resumed = w.watch(1, &token).await.unwrap();
    let (mut view, _) = snapshot(&mut resumed).await;
    loop {
        let m = resumed.next().await.unwrap().unwrap();
        match m.event.unwrap() {
            Event::Upsert(a) => {
                view.insert(a.id.clone(), a.state());
            }
            Event::Heartbeat(_) => break,
            Event::SnapshotEnd(_) => panic!("a second snapshot"),
        }
    }
    let pending = vec![pb::ApprovalState::Pending; alpha.len()];
    let want: View = ids(&alpha).into_iter().zip(pending).collect();
    assert_eq!(
        view, want,
        "exactly what user 1 may see, the gap's approval included"
    );
}

#[tokio::test]
async fn identity_bind_rescopes_watches() {
    let h = harness().await;
    let mut hub = agent_hub(&h).await;
    bind(
        &h.w.deps,
        BG,
        Kind::UserId(h.id("erin").to_string()),
        "viewer",
        "global",
    )
    .await;
    assert!(
        rescoped(&mut hub).await,
        "a binding change rescopes WatchAgents"
    );
    // An open approval watch ends, and its old token reads a fresh snapshot.
    let (w, _id) = approvals().await;
    let a = w.open(0).await;
    let mut one = w.watch(1, "").await.unwrap();
    let (_, token) = snapshot(&mut one).await;
    bind(
        &w.deps,
        BG,
        Kind::UserId(user(3).to_string()),
        "viewer",
        "global",
    )
    .await;
    ends_busy(&mut one).await;
    let mut resumed = w.watch(1, &token).await.unwrap();
    let (view, _) = snapshot(&mut resumed).await;
    assert_eq!(
        view.keys().cloned().collect::<BTreeSet<_>>(),
        ids(&[a]),
        "a fresh snapshot"
    );
}
