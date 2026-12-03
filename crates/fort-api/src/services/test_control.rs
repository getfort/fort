//! The M08h2 fixture, on M08h's `world_tweaked`: the real `Stops` over `FakeStore` (behind
//! [`FaultyStops`]), a `RequestBacklog` over [`FaultyRequests`] on a `TestClock`, and a fleet of
//! `alpha` {a1, a2} and `beta` {b1} applied through the API by caller 1, who holds everything.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{StopRecord, StopScope, StopSwitch};
use fort_core::notify::{ApprovalEvent, ApprovalNotifier};
use fort_core::runtime::OpId;
use fort_core::{AgentId, Clock, StopId, SystemClock, TimestampMs};
use fort_proto::v1::{
    ReleaseAgentRequest, ReleaseAllRequest, RestartAgentRequest, StopAgentRequest, StopAllRequest,
};
use fort_store::StoreError;
use fort_store::repos::{ApiRequestRepo, StopRepo};
use fort_store::types::{
    AgentRecord, ApiRequest, EngageRow, ReleaseUnit, RequestKey, Reserve, StopUnit,
};
use fort_testkit::clock::TestClock;
use fort_testkit::ledger::FakeLedger;
use fort_testkit::repos::FakeStore;
use fort_warden_approvals::stop::RepoAgents;
use fort_warden_approvals::{ApprovalBook, BookDeps, Stops, StopsDeps};
use prost::Message;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tonic::Status;
use tower::ServiceExt as _;

use super::agent_keyed;
use super::apply_tests::{apply, grant_all};
use super::project_tests::agent_id;
use super::request_backlog::RequestBacklog;
use super::test_world::{Files, World, messages, projects, with_agent, world_tweaked};
use crate::authz::layer_tests::grpc;
use crate::authz::test_support::FakeAuthz;
use crate::router;

pub const STOP: &str = "/fort.v1.AgentService/StopAgent";
pub const STOP_ALL: &str = "/fort.v1.AgentService/StopAll";
pub const RELEASE: &str = "/fort.v1.AgentService/ReleaseAgent";
pub const RELEASE_ALL: &str = "/fort.v1.AgentService/ReleaseAll";
pub const RESTART: &str = "/fort.v1.AgentService/RestartAgent";

/// The `ApiRequestRepo` methods [`FaultyRequests`] can fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Req {
    Get,
    Reserve,
    Finish,
    Abandon,
}

/// What a faulted call does: answer `Io`, or never answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    Fail,
    Hang,
}

/// `FakeStore`'s request records, whose chosen calls fail or hang.
pub struct FaultyRequests {
    inner: Arc<FakeStore>,
    plan: Mutex<Vec<(Req, u32, Fault)>>,
    seen: Mutex<HashMap<Req, u32>>,
    down: Mutex<Option<Fault>>,
}

impl FaultyRequests {
    fn new(inner: Arc<FakeStore>) -> Self {
        Self {
            inner,
            plan: Mutex::default(),
            seen: Mutex::default(),
            down: Mutex::default(),
        }
    }

    /// The `nth` call of `m` from now (0 = the next one) does `f`.
    pub fn on(&self, m: Req, nth: u32, f: Fault) {
        let seen = *self.seen.lock().unwrap().get(&m).unwrap_or(&0);
        self.plan.lock().unwrap().push((m, seen + nth, f));
    }

    /// Every call does `f` (an outage) until `down(None)`.
    pub fn down(&self, f: Option<Fault>) {
        *self.down.lock().unwrap() = f;
    }

    async fn check(&self, m: Req) -> Result<(), StoreError> {
        let n = {
            let mut seen = self.seen.lock().unwrap();
            let n = seen.entry(m).or_insert(0);
            *n += 1;
            *n - 1
        };
        let planned = {
            let mut plan = self.plan.lock().unwrap();
            let at = plan.iter().position(|(pm, pn, _)| *pm == m && *pn == n);
            at.map(|i| plan.remove(i).2)
        };
        let down = *self.down.lock().unwrap();
        match planned.or(down) {
            None => Ok(()),
            Some(Fault::Fail) => Err(StoreError::Io),
            Some(Fault::Hang) => std::future::pending().await,
        }
    }
}

#[async_trait]
impl ApiRequestRepo for FaultyRequests {
    async fn get(&self, id: &OpId, since: TimestampMs) -> Result<Option<ApiRequest>, StoreError> {
        self.check(Req::Get).await?;
        ApiRequestRepo::get(&*self.inner, id, since).await
    }

    async fn purge_before(&self, before: TimestampMs, limit: u32) -> Result<u64, StoreError> {
        self.inner.purge_before(before, limit).await
    }

    async fn reserve(
        &self,
        key: &RequestKey,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<Reserve, StoreError> {
        self.check(Req::Reserve).await?;
        self.inner.reserve(key, at, since).await
    }

    async fn finish(
        &self,
        key: &RequestKey,
        json: &str,
        at: TimestampMs,
        since: TimestampMs,
    ) -> Result<(), StoreError> {
        self.check(Req::Finish).await?;
        ApiRequestRepo::finish(&*self.inner, key, json, at, since).await
    }

    async fn abandon(&self, key: &RequestKey) -> Result<(), StoreError> {
        self.check(Req::Abandon).await?;
        self.inner.abandon(key).await
    }
}

/// `FakeStore`'s stop rows: engages fail while `engage_down`, the next `release_fails` releases
/// fail, and a release waits on `release_hold` (after `release_started`) while one is set; an
/// engage waits on `engage_hold` (after `engage_started`) the same way.
#[derive(Default)]
pub struct FaultyStops {
    inner: Arc<FakeStore>,
    pub engage_down: AtomicBool,
    pub exists_fails: AtomicBool,
    pub engage_hold: Mutex<Option<Arc<Notify>>>,
    pub engage_started: Notify,
    pub release_fails: AtomicU32,
    pub release_hold: Mutex<Option<Arc<Notify>>>,
    pub release_started: Notify,
    pub releases: AtomicU32,
}

#[async_trait]
impl StopRepo for FaultyStops {
    async fn engage(&self, u: &StopUnit) -> Result<EngageRow, StoreError> {
        self.engage_started.notify_waiters();
        let hold = self.engage_hold.lock().unwrap().clone();
        if let Some(h) = hold {
            h.notified().await;
        }
        if self.engage_down.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        self.inner.engage(u).await
    }

    async fn release(&self, u: &ReleaseUnit) -> Result<(), StoreError> {
        self.release_started.notify_waiters();
        let hold = self.release_hold.lock().unwrap().clone();
        if let Some(h) = hold {
            h.notified().await;
        }
        let failing = self.release_fails.load(Ordering::SeqCst);
        if failing > 0 {
            self.release_fails.store(failing - 1, Ordering::SeqCst);
            return Err(StoreError::Io);
        }
        self.releases.fetch_add(1, Ordering::SeqCst);
        self.inner.release(u).await
    }

    async fn load_active(&self) -> Result<Vec<StopRecord>, StoreError> {
        self.inner.load_active().await
    }

    async fn exists(&self, id: StopId) -> Result<bool, StoreError> {
        if self.exists_fails.load(Ordering::SeqCst) {
            return Err(StoreError::Io);
        }
        self.inner.exists(id).await
    }
}

struct Quiet;

impl ApprovalNotifier for Quiet {
    fn notify(&self, _: ApprovalEvent) {}
}

struct NoKick;

impl fort_core::runtime::ReconcileTrigger for NoKick {
    fn enqueue(&self, _: AgentId) {}
}

/// The world with the real stop switch and the faultable records.
pub struct Control {
    pub w: World,
    pub stops: Arc<Stops>,
    pub stop_repo: Arc<FaultyStops>,
    pub requests: Arc<FaultyRequests>,
    pub backlog: Arc<RequestBacklog>,
    /// The backlog writer's clock, at the wall time the handlers use.
    pub clock: TestClock,
}

/// `alpha` {a1, a2}, `beta` {b1}.
pub fn fleet() -> Files {
    let f = with_agent(projects(&["alpha", "beta"]), "alpha", "a1", "");
    with_agent(with_agent(f, "alpha", "a2", ""), "beta", "b1", "")
}

/// [`control_with`] with the default backlog limit.
pub async fn control() -> Control {
    control_with(10_000).await
}

/// The world, its backlog holding at most `cap` outage stops, with [`fleet`] applied.
pub async fn control_with(cap: usize) -> Control {
    let c = over(Arc::new(FakeStore::new()), cap).await;
    apply(&c.w, &fleet(), "").await.unwrap();
    c
}

/// fortd restarted over `c`'s store: a new stop switch loaded from the stop rows, and new
/// services; memory (unwritten stops, the backlog) is gone. The active bundle is loaded into the
/// new gate as fortd's start-up does, here by a no-change apply.
pub async fn reboot(c: &Control) -> Control {
    let c = over(c.w.store.clone(), 10_000).await;
    apply(&c.w, &fleet(), "").await.unwrap();
    c
}

/// The services over `store`, with nothing applied.
async fn over(store: Arc<FakeStore>, cap: usize) -> Control {
    let clock = TestClock::new(SystemClock.now());
    let requests = Arc::new(FaultyRequests::new(store.clone()));
    let backlog = Arc::new(RequestBacklog::with_cap(
        requests.clone(),
        Arc::new(clock.clone()),
        cap,
    ));
    let stop_repo = Arc::new(FaultyStops {
        inner: store.clone(),
        ..FaultyStops::default()
    });
    let book = Arc::new(ApprovalBook::new(BookDeps {
        permissions: Arc::new(FakeAuthz::default()),
        notifier: Arc::new(Quiet),
        clock: Arc::new(SystemClock),
        approval_repo: store.clone(),
        grant_repo: store.clone(),
        step_up_repo: store.clone(),
        agent_repo: store.clone(),
        bundle_repo: store.clone(),
        identity_repo: store.clone(),
        local_accounts: Some(store.clone() as _),
        ledger: Arc::new(FakeLedger::new()),
        config: ApprovalsConfig::default(),
        group_max_age: std::time::Duration::from_hours(168),
    }));
    let stops = Arc::new(Stops::new(StopsDeps {
        book: book.clone(),
        stop_repo: stop_repo.clone(),
        reconcile: Arc::new(NoKick),
        agents: Arc::new(RepoAgents(store.clone())),
        clock: Arc::new(SystemClock),
    }));
    stops.load().await.unwrap();
    let weak = Arc::downgrade(&(stops.clone() as Arc<dyn StopSwitch>));
    assert!(book.bind_stops(weak));
    book.rebuild(SystemClock.now()).await.unwrap();
    let (s, b, r) = (stops.clone(), backlog.clone(), stop_repo.clone());
    let w = world_tweaked(store, move |d| {
        d.stops = s;
        d.api_requests = b;
        d.stop_records = r;
    });
    grant_all(&w, 1);
    Control {
        w,
        stops,
        stop_repo,
        requests,
        backlog,
        clock,
    }
}

impl Control {
    /// One unary call as caller `n`.
    pub async fn call<M: Message + Default>(
        &self,
        n: u8,
        path: &str,
        req: &impl Message,
    ) -> Result<M, Status> {
        Ok(self.w.call_as::<M>(n, path, req).await?.remove(0))
    }

    /// Agent `p/a`'s id.
    pub async fn id(&self, p: &str, a: &str) -> AgentId {
        agent_id(&self.w.store, p, a).await
    }

    /// Agent `a`'s row.
    pub async fn rec(&self, a: AgentId) -> AgentRecord {
        let got = fort_store::repos::AgentRepo::get(&*self.w.store, a).await;
        got.unwrap().unwrap()
    }

    /// What the gate reads for `a` (the real switch's set).
    pub fn stopped(&self, a: AgentId) -> Option<StopScope> {
        self.stops.is_stopped(a)
    }

    /// The store's record of `rid` (not the backlog's).
    pub async fn row(&self, rid: &str) -> Option<ApiRequest> {
        let since = TimestampMs::from_millis(0);
        ApiRequestRepo::get(&*self.w.store, &rid.parse().unwrap(), since)
            .await
            .unwrap()
    }

    /// Waits until every stop in effect is persisted (the switch retries every second).
    pub async fn persisted(&self) {
        let s = self.stops.clone();
        super::apply_tests::eventually(move || s.unpersisted() == 0).await;
    }

    /// One call as caller `n` on its own task, so it can be raced or cancelled.
    pub fn spawn<M: Message + Default + 'static>(
        &self,
        n: u8,
        path: &'static str,
        req: impl Message + 'static,
    ) -> JoinHandle<Result<M, Status>> {
        let deps = self.w.deps.clone();
        tokio::spawn(async move {
            let bearer = format!("Bearer {n}");
            let resp = router(&deps)
                .oneshot(grpc(path, &req, Some(&bearer)))
                .await
                .unwrap();
            Ok(messages::<M>(resp).await?.remove(0))
        })
    }

    /// The trigger's `enqueue_all` calls so far.
    pub fn triggers(&self) -> usize {
        self.w.trigger.calls.load(Ordering::SeqCst)
    }
}

pub fn stop(a: AgentId, rid: &str) -> StopAgentRequest {
    StopAgentRequest {
        agent_id: a.to_string(),
        reason: String::new(),
        request_id: rid.to_owned(),
    }
}

pub fn stop_all(rid: &str) -> StopAllRequest {
    StopAllRequest {
        reason: String::new(),
        request_id: rid.to_owned(),
    }
}

pub fn release(a: AgentId, rid: &str) -> ReleaseAgentRequest {
    ReleaseAgentRequest {
        agent_id: a.to_string(),
        reason: String::new(),
        request_id: rid.to_owned(),
    }
}

pub fn release_all(rid: &str) -> ReleaseAllRequest {
    ReleaseAllRequest {
        reason: String::new(),
        request_id: rid.to_owned(),
    }
}

pub fn restart(a: AgentId, rid: &str) -> RestartAgentRequest {
    RestartAgentRequest {
        agent_id: a.to_string(),
        mode: 0,
        request_id: rid.to_owned(),
    }
}

/// `StopAgent`'s record key for `req`, as the handler computes it.
pub fn stop_key(req: &StopAgentRequest) -> RequestKey {
    let rid = req.request_id.parse().unwrap();
    agent_keyed::key(rid, agent_keyed::STOP_AGENT, req, |m| m.request_id.clear())
}
