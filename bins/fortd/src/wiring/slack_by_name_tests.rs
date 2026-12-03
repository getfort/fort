//! SPA-664: a person whose identity provider sends no groups claim (Google), bound to a role by
//! name, approves and stops from Slack, through fortd's real Slack runtime against the fake
//! Slack, the real approval book and stop switch, the real identity service's permission check
//! (Authorizer and Cedar) and the real Slack verifier and stop hook. The same person signed in
//! longer ago than `auth.slack_group_max_age` is refused, and nothing is decided or stopped.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::time::Duration;

use fort_authn::SlackLinks;
use fort_authn::tokens::{LocalTokens, PepperState};
use fort_authz::service::IdentityDeps;
use fort_authz::{Authorizer, IdentityService};
use fort_core::approval::{ApprovalState, StopSwitch};
use fort_core::identity::{
    BindingId, GroupKey, IssuerUrl, PermissionCheck, PrincipalKind, RoleName, Scope, SlackTeamId,
};
use fort_core::runtime::ApplyId;
use fort_core::{ActorRef, AgentRef, ApprovalId, OrgId, TimestampMs};
use fort_store::types::{BindingSubject, NewBinding, NewUser, UserSeen};
use fort_testkit::slack::{APP_ID, FakeSlack, TEAM_ID, press};
use fort_testkit::{FakeLedger, FakeStore};
use fort_warden_approvals::stop::RepoAgents;
use fort_warden_approvals::{BookDeps, OpenOutcome, Stops, StopsDeps};
use ulid::Ulid;

use super::by_name_seed::{NoKick, draft, open_request, seed};
use super::*;
use crate::wiring::slack_stop::SlackStops;

const DAY: Duration = Duration::from_hours(24);
const ISSUER: &str = "https://accounts.google.com";
const GROUP: &str = "ops-oncall";

/// How a test person holds `operator` on both projects.
#[derive(Clone, Copy)]
enum Bound {
    /// A binding to the person's own principal.
    ByName,
    /// A binding to group `GROUP` only; the person's `GROUP` membership was observed at the
    /// given time and never since (their later sign-ins had no groups claim).
    Group(TimestampMs),
}

/// User `sub`, linked to Slack user `slack`, whose last verified sign-in (`seen`) had no groups
/// claim, so it wrote `last_seen_at` only.
async fn person(
    store: &FakeStore,
    (sub, slack): (&str, &str),
    agents: &[AgentRef],
    seen: TimestampMs,
    bound: Bound,
) {
    let now = fort_core::clock::SystemClock.now();
    let iss = IssuerUrl::new(ISSUER).unwrap();
    let new = NewUser {
        id: PrincipalId::from_ulid(Ulid::generate()),
        org_id: OrgId::default(),
        iss: iss.clone(),
        sub: sub.to_owned(),
        display: sub.to_owned(),
        placeholder: false,
        created_by: ActorRef::system(),
        now,
    };
    let p = store.create_user(&new, draft(now)).await.unwrap();
    let group = GroupKey::new(iss, GROUP).unwrap();
    let subject = match bound {
        Bound::ByName => BindingSubject::Principal {
            id: p.id,
            kind: PrincipalKind::User,
        },
        Bound::Group(at) => {
            let old = UserSeen {
                at,
                groups: Some(vec![group.clone()]),
            };
            store.touch_user(&p.id, &old).await.unwrap();
            BindingSubject::Group(group)
        }
    };
    let signed_in = UserSeen {
        at: seen,
        groups: None,
    };
    store.touch_user(&p.id, &signed_in).await.unwrap();
    for a in agents {
        let b = NewBinding {
            id: BindingId::from_ulid(Ulid::generate()),
            org_id: OrgId::default(),
            role: RoleName::new("operator").unwrap(),
            scope: Scope::Project(a.project_id),
            subject: subject.clone(),
            created_by: ActorRef::system(),
            now,
        };
        store.insert_binding(&b, draft(now)).await.unwrap();
    }
    let team = SlackTeamId::new(TEAM_ID).unwrap();
    let user = SlackUserId::new(slack).unwrap();
    store
        .link_slack(&p.id, &team, &user, draft(now))
        .await
        .unwrap();
}

/// What the test drives: the Slack wiring as fortd builds it, the book, the stop switch, agents.
struct World {
    w: SlackWiring,
    store: Arc<FakeStore>,
    stops: Arc<Stops>,
    agents: Vec<AgentRef>,
    apply: ApplyId,
}

/// fortd's identity service over `store` (real Authorizer and Cedar) and the Slack linker.
fn identity(
    store: &Arc<FakeStore>,
    clock: &Arc<dyn Clock>,
) -> (IdentityService, Arc<dyn SlackLinker>) {
    let repo: Arc<dyn IdentityRepo> = store.clone();
    let tokens = Arc::new(LocalTokens::new(
        repo.clone(),
        clock.clone(),
        PepperState::Disabled,
    ));
    let linker: Arc<dyn SlackLinker> = Arc::new(SlackLinks::new(repo.clone(), clock.clone()));
    let svc = IdentityService::new(IdentityDeps {
        org: OrgId::default(),
        repo,
        outbox: store.clone(),
        authz: Arc::new(Authorizer::new(Arc::new(fort_warden_cedar::CedarEngine))),
        tokens: tokens.clone(),
        slack: linker.clone(),
        caches: vec![tokens],
        clock: clock.clone(),
        auth: fort_config::auth::AuthConfig::default(),
        local: None,
    });
    (svc, linker)
}

/// The approval book and the stop switch over `store`, bound to each other and loaded.
async fn book_and_stops(
    store: &Arc<FakeStore>,
    clock: &Arc<dyn Clock>,
    permissions: Arc<dyn PermissionCheck>,
    notifier: Arc<SlackNotifier>,
) -> (Arc<ApprovalBook>, Arc<Stops>) {
    let book = Arc::new(ApprovalBook::new(BookDeps {
        permissions,
        notifier,
        clock: clock.clone(),
        approval_repo: store.clone(),
        grant_repo: store.clone(),
        step_up_repo: store.clone(),
        agent_repo: store.clone(),
        bundle_repo: store.clone(),
        identity_repo: store.clone(),
        ledger: Arc::new(FakeLedger::new()),
        config: DaemonConfig::default().approvals,
        group_max_age: DAY * 7,
        local_accounts: Some(store.clone() as _),
    }));
    let stops = Arc::new(Stops::new(StopsDeps {
        book: book.clone(),
        stop_repo: store.clone(),
        reconcile: Arc::new(NoKick),
        agents: Arc::new(RepoAgents(store.clone())),
        clock: clock.clone(),
    }));
    stops.load().await.unwrap();
    let weak = Arc::downgrade(&(stops.clone() as Arc<dyn StopSwitch>));
    assert!(book.bind_stops(weak));
    book.rebuild(clock.now()).await.unwrap();
    (book, stops)
}

async fn world() -> World {
    let store = Arc::new(FakeStore::new());
    let clock: Arc<dyn Clock> = Arc::new(fort_core::clock::SystemClock);
    let now = clock.now();
    let (apply, agents) = seed(&store, now).await;
    let (svc, linker) = identity(&store, &clock);
    svc.start().await.unwrap();
    let long_ago = now.saturating_sub(DAY * 8);
    // gwen: Google-style (no groups ever observed), signed in now, bound by name.
    person(&store, ("gwen", "UGWEN"), &agents, now, Bound::ByName).await;
    // hank: the same, but last signed in 8 days ago.
    person(&store, ("hank", "UHANK"), &agents, long_ago, Bound::ByName).await;
    // ivy: signed in now, holds `operator` only through a group last observed 8 days ago.
    let ivy = ("ivy", "UIVY");
    person(&store, ivy, &agents, now, Bound::Group(long_ago)).await;
    svc.start().await.unwrap();
    let permissions = svc.permission_check();
    let notifier = SlackNotifier::new(16, true);
    let (book, stops) = book_and_stops(&store, &clock, permissions.clone(), notifier.clone()).await;
    let repo: Arc<dyn IdentityRepo> = store.clone();
    let verifier = SlackVerifier::new(linker.clone(), repo, clock.clone(), DAY * 7);
    let hook = SlackStops {
        stops: stops.clone(),
        permissions,
    };
    let w = SlackWiring {
        book,
        approvals: store.clone(),
        identities: store.clone(),
        verifier: Arc::new(verifier),
        linker,
        stop: Some(Arc::new(hook)),
        clock,
        shutdown: CancellationToken::new(),
        notifier,
        agents: store.clone(),
    };
    World {
        w,
        store,
        stops,
        agents,
        apply,
    }
}

impl World {
    /// Opens a pending approval on agent `a`; the notifier posts its card to `C0NAME`.
    async fn open(&self, a: usize) -> ApprovalId {
        let req = open_request(&self.agents[a], self.apply, a);
        let now = self.w.clock.now();
        match self.w.book.open_or_reuse(req, now).await.unwrap() {
            OpenOutcome::Opened(id) => id,
            other => panic!("not opened: {other:?}"),
        }
    }

    async fn state(&self, id: ApprovalId) -> ApprovalState {
        let (a, _) = ApprovalRepo::get(&*self.store, id).await.unwrap().unwrap();
        a.state
    }
}

/// Waits up to five seconds for `f` to hold.
async fn until(mut f: impl FnMut() -> bool) -> bool {
    for _ in 0..250 {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

/// Presses `action_id` on the card of `id` as `user`; returns the private reply.
async fn press_as(
    slack: &FakeSlack,
    w: &World,
    id: ApprovalId,
    action_id: &str,
    user: &str,
) -> String {
    let mut at = None;
    for _ in 0..250 {
        let (a, _) = ApprovalRepo::get(&*w.store, id).await.unwrap().unwrap();
        if let Some(s) = a.slack {
            at = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let at = at.expect("card posted");
    // The fake answers the n-th `chat.postMessage` with ts `1792656000.<n>`.
    let n: usize = at.message_ts.split('.').nth(1).unwrap().parse().unwrap();
    let card = slack.messages()[n - 1].clone();
    let blocks = card["blocks"].as_array().unwrap();
    let button = blocks
        .iter()
        .flat_map(|b| b["elements"].as_array().cloned().unwrap_or_default())
        .find(|e| e["action_id"] == action_id)
        .expect("button on the card");
    let before = slack.ephemerals().len();
    let envelope = format!("p{}", Ulid::generate());
    let at = (at.channel_id.as_str(), at.message_ts.as_str());
    assert!(slack.send(&press(
        &envelope,
        action_id,
        button["value"].as_str().unwrap(),
        user,
        at
    )));
    assert!(
        until(|| slack.ephemerals().len() > before).await,
        "press answered"
    );
    slack.ephemerals()[before]["text"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn spa_664_google_user_bound_by_name_approves_and_stops_from_slack() {
    // contract: APR-001
    // contract: APR-013
    let w = world().await;
    let dir = std::env::temp_dir().join(format!("fortd-slack-by-name-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, body: &[u8]| {
        use std::os::unix::fs::PermissionsExt as _;
        let p = dir.join(name);
        std::fs::write(&p, body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    };
    let mut c = DaemonConfig::default();
    c.slack.enabled = true;
    c.slack.app_id = Some(APP_ID.into());
    c.slack.team_id = Some(TEAM_ID.into());
    c.slack.default_channel = Some("C0NAME".into());
    c.slack.bot_token_path = file("bot", b"xoxb-1-by-name\n");
    c.slack.app_token_path = file("app", b"xapp-1-by-name\n");
    c.slack.action_key_path = file("action", &[0x42; 32]);
    let slack = FakeSlack::start().await.unwrap();
    slack.user("UGWEN", TEAM_ID, false, false);
    slack.user("UHANK", TEAM_ID, false, false);
    slack.user("UIVY", TEAM_ID, false, false);
    let tasks = TaskTracker::new();
    let _handle =
        fort_notify_slack::start_with(slack.connector(), runtime(&c, &w.w).unwrap(), &tasks);
    assert!(slack.wait_connections(1, Duration::from_secs(5)).await);
    let (approve, stop) = (w.open(0).await, w.open(1).await);

    // Hank holds the same by-name binding but signed in 8 days ago: refused on both buttons.
    for (id, action) in [(approve, "arc_approve_once"), (stop, "arc_stop_agent")] {
        let r = press_as(&slack, &w, id, action, "UHANK").await;
        assert!(r.contains("Sign in to Fort again"), "{r}");
    }
    // Ivy signed in now, but her only authority is a group last observed 8 days ago. Stale
    // groups count as none, so the book and the stop hook find no permission.
    let r = press_as(&slack, &w, approve, "arc_approve_once", "UIVY").await;
    assert_eq!(r, "You may not decide this approval.");
    let r = press_as(&slack, &w, stop, "arc_stop_agent", "UIVY").await;
    assert_eq!(r, "You are not allowed to stop this agent.");
    assert_eq!(w.state(approve).await, ApprovalState::Pending);
    assert!(w.stops.is_stopped(w.agents[1].id).is_none());

    // Gwen: no groups ever observed, signed in now, bound by name. Approve, then Stop.
    let r = press_as(&slack, &w, approve, "arc_approve_once", "UGWEN").await;
    assert_eq!(r, "Approved once.");
    assert_eq!(w.state(approve).await, ApprovalState::Approved);
    let r = press_as(&slack, &w, stop, "arc_stop_agent", "UGWEN").await;
    assert_eq!(r, "The agent is stopping.");
    assert!(w.stops.is_stopped(w.agents[1].id).is_some());

    w.w.shutdown.cancel();
    tasks.close();
    let _ = tokio::time::timeout(Duration::from_secs(5), tasks.wait()).await;
    let _ = std::fs::remove_dir_all(&dir);
}
