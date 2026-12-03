//! `World`: a `FakeStore` with projects `alpha` and `beta` (agent `worker` in each), a real
//! `ApprovalBook` (rebuilt, with a real stop switch), users 1–4 whose ids are `FakeAuthn`'s
//! callers, `ApprovalApi` wired over a scripted device flow (or the caller's), and `router()`.

use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_core::approval::{ApprovalOrigin, StopSwitch};
use fort_core::identity::{IssuerUrl, Permission, PermissionCheck, Scope};
use fort_core::ledger::Hash32;
use fort_core::mcp::{CanonicalCall, ServerRef};
use fort_core::notify::ApprovalEvent;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::runtime::ApplyId;
use fort_core::stepup::OidcStepUp;
use fort_core::{
    ActorRef, AgentRef, ApprovalId, DecisionId, EngineId, Generation, OrgId, PrincipalId,
    SandboxId, TimestampMs,
};
use fort_proto::v1 as pb;
use fort_store::repos::IdentityRepo;
use fort_store::types::NewUser;
use fort_testkit::ledger::FakeLedger;
use fort_testkit::repos::FakeStore;
use fort_warden_approvals::stop::RepoAgents;
use fort_warden_approvals::{ApprovalBook, BookDeps, OpenApproval, OpenOutcome, Stops, StopsDeps};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tonic::Status;

use super::counted::Counted;
use super::fakes::{Authz, Hold, NoKick, PausedClock, Quiet, Script};
use super::seed;
use crate::ApiDeps;
use crate::authz::test_support::{FakeAuthn, FakeAuthz, RecordingSink, caller};
use crate::authz::{RepoScopeLookup, ScopeRepos};
use crate::services::approval::{ApprovalApi, ApprovalParts};
use crate::services::approval_stepup::Nonce;

/// The configured issuer every user signs in at (scripted worlds).
pub(crate) const ISSUER: &str = "https://idp.example.com";

/// Who calls: a bearer of `FakeAuthn`'s user `n`, or break-glass on the admin socket.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Who {
    User(u8),
    BreakGlass,
}

/// The id of `FakeAuthn`'s user `n`.
pub(crate) fn user(n: u8) -> PrincipalId {
    match caller(n).principal {
        fort_core::identity::CallerPrincipal::Principal { id, .. } => id,
        fort_core::identity::CallerPrincipal::BreakGlass => unreachable!(),
    }
}

/// What a world is built from; [`World::new`] builds the usual, scripted one.
pub(crate) struct Setup {
    pub config: DaemonConfig,
    pub store: Arc<FakeStore>,
    pub clock: Arc<PausedClock>,
    /// The device flow; `None` is a [`Script`].
    pub oidc: Option<Arc<dyn OidcStepUp>>,
    /// The users' `oidc_iss`.
    pub issuer: String,
}

/// `[auth]` with the one issuer `corp` at `url` (client `fort`), patched by `extra`.
pub(crate) fn auth(url: &str, extra: &serde_json::Value) -> fort_config::auth::AuthConfig {
    let mut one = serde_json::json!({
        "name": "corp", "issuer": url, "client_id": "fort", "default": true,
        "allow_insecure_http": true, "http_timeout": "3600s",
    });
    for (k, v) in extra.as_object().unwrap() {
        one[k] = v.clone();
    }
    serde_json::from_value(serde_json::json!({ "oidc": { "issuers": [one] } })).unwrap()
}

pub(crate) struct World {
    pub store: Arc<FakeStore>,
    pub book: Arc<ApprovalBook>,
    pub stops: Arc<Stops>,
    pub api: ApprovalApi,
    pub deps: ApiDeps,
    pub authz: Arc<FakeAuthz>,
    /// The scripted flow (unused when the world runs another flow).
    pub idp: Arc<Script>,
    /// The book's `ApprovalRepo`, and the service's `ApprovalRepo` and `StepUpRepo`.
    pub book_repo: Arc<Hold>,
    pub api_repo: Arc<Hold>,
    /// The service's `AgentRepo` and `IdentityRepo`, counting the name lookups.
    pub counted: Arc<Counted>,
    pub clock: Arc<PausedClock>,
    /// The pump's feed; book events pass while `pass` is set.
    pub feed: broadcast::Sender<ApprovalEvent>,
    pub pass: Arc<AtomicBool>,
    pub nonce_fails: Arc<AtomicBool>,
    /// `alpha/worker`, `beta/worker`.
    pub agents: Vec<AgentRef>,
    pub opening_apply: ApplyId,
    /// fortd's task tracker and shutdown, as the service got them.
    pub tasks: TaskTracker,
    pub shutdown: CancellationToken,
    asks: AtomicU32,
}

impl World {
    pub(crate) async fn new() -> Self {
        let t0 = TimestampMs::from_millis(1_700_000_000_000);
        Self::build(Setup {
            config: DaemonConfig {
                auth: auth(ISSUER, &serde_json::json!({})),
                ..DaemonConfig::default()
            },
            store: Arc::new(FakeStore::new()),
            clock: Arc::new(PausedClock::new(t0)),
            oidc: None,
            issuer: ISSUER.to_owned(),
        })
        .await
    }

    #[allow(clippy::too_many_lines, reason = "one world, wired in order")]
    pub(crate) async fn build(s: Setup) -> Self {
        let (store, clock) = (s.store, s.clock);
        let now = fort_core::Clock::now(&*clock);
        let (opening_apply, agents) = seed::agents(&store, now).await;
        for n in 1..=4 {
            let u = NewUser {
                id: user(n),
                org_id: OrgId::default(),
                iss: IssuerUrl::new(s.issuer.clone()).unwrap(),
                sub: format!("user-{n}"),
                display: format!("User {n}"),
                placeholder: false,
                created_by: ActorRef::system(),
                now,
            };
            store.create_user(&u, seed::draft(now)).await.unwrap();
        }
        let fake = Arc::new(FakeAuthz::default());
        let authz: Arc<dyn PermissionCheck> = Arc::new(Authz(fake.clone()));
        let book_repo = Arc::new(Hold::new(store.clone()));
        let api_repo = Arc::new(Hold::new(store.clone()));
        let dyn_clock: Arc<dyn fort_core::Clock> = clock.clone();
        let book_cfg = fort_config::approvals::ApprovalsConfig {
            open_rate_per_agent_per_min: 1_000,
            max_pending_per_agent: 100,
            ..fort_config::approvals::ApprovalsConfig::default()
        };
        let book = Arc::new(ApprovalBook::new(BookDeps {
            permissions: authz.clone(),
            notifier: Arc::new(Quiet),
            clock: dyn_clock.clone(),
            approval_repo: book_repo.clone(),
            grant_repo: store.clone(),
            step_up_repo: store.clone(),
            agent_repo: store.clone(),
            bundle_repo: store.clone(),
            identity_repo: store.clone(),
            local_accounts: Some(store.clone() as _),
            ledger: Arc::new(FakeLedger::new()),
            config: book_cfg,
            group_max_age: Duration::from_hours(168),
        }));
        let stops = Arc::new(Stops::new(StopsDeps {
            book: book.clone(),
            stop_repo: store.clone(),
            reconcile: Arc::new(NoKick),
            agents: Arc::new(RepoAgents(store.clone())),
            clock: dyn_clock.clone(),
        }));
        stops.load().await.unwrap();
        let weak: Weak<dyn StopSwitch> = Arc::downgrade(&(stops.clone() as Arc<dyn StopSwitch>));
        assert!(book.bind_stops(weak));
        book.rebuild(now).await.unwrap();
        let scopes = RepoScopeLookup::new(
            OrgId::default(),
            ScopeRepos {
                projects: store.clone(),
                agents: store.clone(),
                tool_servers: store.clone(),
                approvals: store.clone(),
                step_ups: store.clone(),
                identity: store.clone(),
            },
        );
        let mut deps = ApiDeps::new(
            Arc::new(s.config),
            Arc::new(FakeAuthn::default()),
            authz,
            Arc::new(scopes),
            Arc::new(RecordingSink::default()),
            dyn_clock.clone(),
        );
        let idp = Arc::new(Script::new(dyn_clock));
        let oidc = s.oidc.unwrap_or_else(|| idp.clone());
        let (shutdown, tasks) = (CancellationToken::new(), TaskTracker::new());
        let counted = Arc::new(Counted::new(store.clone()));
        let parts = ApprovalParts {
            org: OrgId::default(),
            book: book.clone(),
            approvals: api_repo.clone(),
            step_ups: api_repo.clone(),
            agents: counted.clone(),
            identity: counted.clone(),
            oidc,
            notifier: Arc::new(Quiet),
            tasks: tasks.clone(),
            shutdown: shutdown.clone(),
        };
        let (feed, events) = broadcast::channel(1024);
        let pass = Arc::new(AtomicBool::new(true));
        let mut from_book = book.subscribe();
        let (tx, open) = (feed.clone(), pass.clone());
        tokio::spawn(async move {
            while let Ok(ev) = from_book.recv().await {
                if open.load(Ordering::SeqCst) {
                    let _ = tx.send(ev);
                }
            }
        });
        let nonce_fails = Arc::new(AtomicBool::new(false));
        let (fails, drawn) = (nonce_fails.clone(), AtomicU32::new(0));
        let nonce = Nonce::from_fn(move |buf| {
            if fails.load(Ordering::SeqCst) {
                return Err(());
            }
            let n = drawn.fetch_add(1, Ordering::SeqCst).to_be_bytes();
            buf.iter_mut()
                .zip(n.iter().cycle())
                .for_each(|(b, n)| *b = *n);
            Ok(())
        });
        let api = ApprovalApi::with_events(parts, &deps, events, nonce);
        deps.approvals = Some(api.clone());
        Self {
            store,
            book,
            stops,
            api,
            deps,
            authz: fake,
            idp,
            book_repo,
            api_repo,
            counted,
            clock,
            feed,
            pass,
            nonce_fails,
            agents,
            opening_apply,
            tasks,
            shutdown,
            asks: AtomicU32::new(0),
        }
    }

    pub(crate) fn now(&self) -> TimestampMs {
        fort_core::Clock::now(&*self.clock)
    }

    /// Moves tokio's clock, and with it Fort's, then lets every woken task run.
    pub(crate) async fn advance(&self, d: Duration) {
        tokio::time::advance(d).await;
        settle().await;
    }

    /// Gives user `n` permission `p` on agent `a`'s project.
    pub(crate) fn grant(&self, n: u8, p: Permission, a: usize) {
        self.authz
            .grant(n, p, Scope::Project(self.agents[a].project_id));
    }

    /// Takes back every grant of user `n` on agent `a`'s project.
    pub(crate) fn revoke(&self, n: u8, a: usize) {
        let p = Scope::Project(self.agents[a].project_id);
        let mut grants = self.authz.grants.lock().unwrap();
        grants.retain(|(g, _, s)| !(*g == n && *s == p));
    }

    /// Opens a pending approval on agent `a` (any step-up, no run grant).
    pub(crate) async fn open(&self, a: usize) -> ApprovalId {
        self.open_with(a, None, None).await
    }

    /// `args` is the canonical call's JCS; a fresh `{"arguments":{"n":<k>},…}` when `None`.
    pub(crate) async fn open_with(
        &self,
        a: usize,
        args: Option<String>,
        ttl: Option<Duration>,
    ) -> ApprovalId {
        self.open_req(a, args, ttl, 1).await
    }

    /// Opens a pending approval on agent `a` that needs `n` approvers.
    pub(crate) async fn open_quorum(&self, a: usize, n: u8) -> ApprovalId {
        self.open_req(a, None, None, n).await
    }

    /// Opens a pending approval on agent `a` whose rule asks for `step_up`.
    pub(crate) async fn open_step_up(&self, a: usize, step_up: StepUpRequirement) -> ApprovalId {
        self.open_full(a, None, None, 1, step_up).await
    }

    async fn open_req(
        &self,
        a: usize,
        args: Option<String>,
        ttl: Option<Duration>,
        required_approvals: u8,
    ) -> ApprovalId {
        self.open_full(a, args, ttl, required_approvals, StepUpRequirement::Any)
            .await
    }

    async fn open_full(
        &self,
        a: usize,
        args: Option<String>,
        ttl: Option<Duration>,
        required_approvals: u8,
        step_up: StepUpRequirement,
    ) -> ApprovalId {
        let k = self.asks.fetch_add(1, Ordering::SeqCst);
        let agent = &self.agents[a];
        let args = args.unwrap_or_else(|| {
            format!(r#"{{"arguments":{{"n":{k}}},"server":"ops","tool":"restart"}}"#)
        });
        let call = CanonicalCall::from_jcs(args.into_bytes()).unwrap();
        let req = OpenApproval {
            project_id: agent.project_id,
            agent_id: agent.id,
            generation: Generation::FIRST,
            bundle_hash: seed::bundle_hash(),
            opening_apply: Some(self.opening_apply),
            server: ServerRef {
                scheme: "http".to_owned(),
                host: "host.openshell.internal".to_owned(),
                port: 7450,
                path: "/tools/ops/mcp".to_owned(),
            },
            tool: "restart".to_owned(),
            grant_hash: fort_warden_inspect::grant::grant_hash(&agent.id, Generation::FIRST, &call),
            canonical_call: call,
            rule_ids: Vec::new(),
            ttl,
            widen_allowed: false,
            step_up,
            required_approvals,
            origin: ApprovalOrigin {
                sandbox_id: SandboxId::new(format!("sbx-{}", a + 1)).unwrap(),
                decision_id: DecisionId::from_ulid(ulid::Ulid::from_parts(2, u128::from(k))),
                request_id: format!("req-{k}"),
            },
            engine_id: EngineId::new("cedar@4.14.0").unwrap(),
            call_hash: Hash32::from_bytes([7; 32]),
        };
        let out = self.book.open_or_reuse(req, self.now()).await.unwrap();
        let OpenOutcome::Opened(id) = out else {
            panic!("not opened: {out:?}");
        };
        settle().await;
        id
    }
}

/// Lets tasks run, without moving time, until `f` holds.
pub(crate) async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..10_000 {
        if f() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("never: {what}");
}

/// Runs every task that can run, without moving time.
pub(crate) async fn settle() {
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
}

/// The detail of a refused call: its code, error code and sub-reason.
pub(crate) fn refused(st: &Status) -> (tonic::Code, pb::ErrorCode, String) {
    let d = crate::error::tests::detail_of(st);
    (st.code(), d.code(), d.reason)
}

/// Asserts that `st` refused its call with `code`, `ec` and the sub-reason `reason`.
#[track_caller]
pub(crate) fn assert_refused(st: &Status, code: tonic::Code, ec: pb::ErrorCode, reason: &str) {
    assert_eq!(refused(st), (code, ec, reason.to_owned()), "{st:?}");
}
