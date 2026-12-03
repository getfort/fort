//! Stops while the store is down (API-007 and STP-001 under owner decisions 2, 4, 5 and 6 on
//! #166): a stop never waits on the store, its record waits in the backlog, and the backlog
//! answers retries until the writer has stored it; releases and restarts refuse.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use fort_core::approval::{StopCode, StopScope};
use fort_core::runtime::IntentHashes;
use fort_core::{AgentId, OrgId, SystemClock};
use fort_proto::v1::{
    ErrorCode, PutToolSecretRequest, PutToolSecretResponse, ReleaseAgentResponse,
    ReleaseAllResponse, RestartAgentResponse, StopAgentResponse, StopAllResponse, ToolSecretHeader,
    ToolSecretKind, put_tool_secret_request::Part,
};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, ToolSecretRepo as _};
use fort_store::types::{
    AgentQuery, AgentRecord, AgentStatus, AgentTransition, BeginGeneration, PageOf, RestartWrite,
    RuntimeOp,
};
use fort_testkit::repos::FakeStore;
use fort_toolhost::{FileKek, SealedSecrets};
use tokio::sync::Notify;
use tonic::Code;
use tower::{Layer as _, ServiceExt as _};

use super::agent_control_tests::{
    gate, not_persisted, released, released_all, stop_all_as, stop_as,
};
use super::agent_keyed::{STOP_ALL, STOP_DEADLINE};
use super::apply_tests::{eventually, key, parts};
use super::project_tests::{project_id, set_status};
use super::test_control::{
    Control, Fault, RELEASE, RELEASE_ALL, RESTART, STOP, STOP_ALL as STOP_ALL_PATH, control,
    control_with, release, release_all, restart, stop, stop_all,
};
use super::test_world::messages;
use super::tool_secrets::{SecretLedger, ToolSecretApi};
use crate::authz::layer_tests::{frame, raw};
use crate::authz::{RepoScopeLookup, ScopeRepos};
use crate::router;
use crate::server::DeadlineLayer;

#[track_caller]
fn store_busy<T: std::fmt::Debug>(r: Result<T, tonic::Status>) {
    let st = r.unwrap_err();
    assert_eq!(
        (parts(&st).0, parts(&st).1),
        (Code::Unavailable, ErrorCode::StoreBusy)
    );
}

fn outage(c: &Control, f: Option<Fault>) {
    c.requests.down(f);
}

/// The three agents' ids.
async fn ids(c: &Control) -> [AgentId; 3] {
    [
        c.id("alpha", "a1").await,
        c.id("alpha", "a2").await,
        c.id("beta", "b1").await,
    ]
}

// contract: API-007
#[tokio::test]
async fn api_007_stop_works_when_store_down() {
    // contract: API-007
    let c = control().await;
    let [a1, a2, b1] = ids(&c).await;
    // A store that errors: the stop skips its records and holds the answer.
    outage(&c, Some(Fault::Fail));
    let rid = key();
    let got = stop_as(&c, a1, &rid).await.unwrap();
    assert!(got.runtime_stop_pending);
    assert_eq!(gate(&c, a1), Some(StopCode::AgentStopped));
    assert_eq!((c.backlog.held_count(), c.row(&rid).await), (1, None));
    // A store that hangs, its stop rows failing too: in the gate once the deadline passes.
    outage(&c, Some(Fault::Hang));
    c.stop_repo.engage_down.store(true, Ordering::SeqCst);
    let t = Instant::now();
    let call = c.spawn::<StopAgentResponse>(1, STOP, stop(a2, &key()));
    eventually(|| gate(&c, a2).is_some()).await;
    let in_gate = t.elapsed();
    let slack = Duration::from_millis(750);
    assert!(
        in_gate >= STOP_DEADLINE && in_gate < STOP_DEADLINE + slack,
        "{in_gate:?}"
    );
    not_persisted(call.await.unwrap());
    assert!(t.elapsed() < STOP_DEADLINE + slack, "{:?}", t.elapsed());
    let t = Instant::now();
    let all = stop_all_as(&c, &key()).await;
    assert!(t.elapsed() < STOP_DEADLINE + slack, "{:?}", t.elapsed());
    assert!(!all.persisted);
    assert_eq!(gate(&c, b1), Some(StopCode::AllStopped));
    assert_eq!(c.backlog.held_count(), 3);
}

/// `ToolService`'s secret RPCs, reading request records through `c`'s backlog.
fn secrets(c: &mut Control) {
    struct NoIr;
    impl fort_toolhost::relay::ActiveIr for NoIr {
        fn active_ir(&self) -> Option<Arc<fort_core::policy_ir::PolicyIr>> {
            None
        }
    }
    let kek = Arc::new(FileKek::from_test_bytes(&[7; 32]));
    let ledger = Arc::new(SecretLedger::new(Arc::new(SystemClock)));
    let sealed = SealedSecrets::new(c.w.store.clone(), kek, ledger);
    c.w.deps.tool_secrets = Some(ToolSecretApi::new(
        Arc::new(sealed),
        Arc::new(NoIr),
        c.w.store.clone(),
        c.backlog.clone(),
        Arc::new(SystemClock),
        OrgId::default(),
    ));
}

async fn put(c: &Control, rid: &str) -> Result<PutToolSecretResponse, tonic::Status> {
    let header = PutToolSecretRequest {
        part: Some(Part::Header(ToolSecretHeader {
            project: "alpha".into(),
            name: "db".into(),
            kind: ToolSecretKind::Opaque.into(),
            request_id: rid.into(),
        })),
    };
    let chunk = PutToolSecretRequest {
        part: Some(Part::Chunk(b"a-secret-value-0123456789".to_vec().into())),
    };
    let frames = [frame(&header), frame(&chunk)].concat();
    let path = "/fort.v1.ToolService/PutToolSecret";
    let resp = router(&c.w.deps)
        .oneshot(raw(path, frames, Some("Bearer 1")))
        .await
        .unwrap();
    messages::<PutToolSecretResponse>(resp)
        .await
        .map(|mut m| m.remove(0))
}

// contract: API-007
#[tokio::test]
async fn api_007_outage_entry_honoured_after_recovery() {
    // contract: API-007
    let mut c = control().await;
    secrets(&mut c);
    let [a1, ..] = ids(&c).await;
    outage(&c, Some(Fault::Fail));
    let r = key();
    let first = stop_all_as(&c, &r).await;
    assert_eq!(c.backlog.held_count(), 1);
    // The store recovers before the writer runs; another id releases everything.
    outage(&c, None);
    assert_eq!(released_all(&c).await, 1);
    let again = stop_all_as(&c, &r).await;
    assert_eq!(again, first, "R's answer");
    assert_eq!(c.stopped(a1), None, "nothing engaged");
    // The same backlog answers PutToolSecret: another method's record.
    let st = put(&c, &r).await.unwrap_err();
    assert_eq!(parts(&st).1, ErrorCode::IdempotencyMismatch);
    let alpha = project_id(&c.w.store, "alpha").await;
    assert!(
        c.w.store.list_meta(&alpha).await.unwrap().is_empty(),
        "nothing written"
    );
    // The writer then stores it.
    c.backlog.flush().await;
    assert_eq!(c.backlog.held_count(), 0);
    assert_eq!(c.row(&r).await.unwrap().method, STOP_ALL);
}

// contract: API-007
#[tokio::test]
async fn api_007_stop_recorded_after_cancellation() {
    // contract: API-007
    // Gate 3 round 1: a client that gives up while the switch persists an outage stop must not
    // lose the stop's record, or a retry after a release would stop everything again.
    let c = control().await;
    let [a1, ..] = ids(&c).await;
    outage(&c, Some(Fault::Fail));
    let hold = Arc::new(Notify::new());
    *c.stop_repo.engage_hold.lock().unwrap() = Some(hold.clone());
    let r = key();
    let started = c.stop_repo.engage_started.notified();
    let call = tokio::time::timeout(Duration::from_millis(500), stop_all_as(&c, &r));
    let ((), cancelled) = tokio::join!(started, call);
    assert!(
        cancelled.is_err(),
        "the client gave up while the stop persisted"
    );
    *c.stop_repo.engage_hold.lock().unwrap() = None;
    hold.notify_waiters();
    eventually(|| c.backlog.held_count() == 1).await;
    outage(&c, None);
    assert_eq!(released_all(&c).await, 1);
    let again = stop_all_as(&c, &r).await;
    assert!(again.persisted, "R's answer, from the record");
    assert_eq!(c.stopped(a1), None, "nothing engaged again");
}

// contract: API-007
#[tokio::test]
async fn api_007_outage_exceptions() {
    // contract: API-007
    let c = control().await;
    let [a1, a2, b1] = ids(&c).await;
    // Decision 4: a pre-outage id, retried as a stop in an outage, can't be checked: the agent
    // was released since, so it is stopped again.
    let r = key();
    stop_as(&c, a1, &r).await.unwrap();
    assert_eq!(released(&c, a1).await, 1);
    outage(&c, Some(Fault::Fail));
    stop_as(&c, a1, &r).await.unwrap();
    assert_eq!(c.stopped(a1), Some(StopScope::Agent(a1)));
    // Another RPC's id, retried as a stop in an outage: the stop takes effect.
    outage(&c, None);
    let rr = key();
    c.call::<RestartAgentResponse>(1, RESTART, &restart(b1, &rr))
        .await
        .unwrap();
    outage(&c, Some(Fault::Fail));
    stop_as(&c, b1, &rr).await.unwrap();
    assert_eq!(c.stopped(b1), Some(StopScope::Agent(b1)));
    // Releases and restarts are never repeated: in an outage they refuse, with no effect.
    outage(&c, None);
    let rel = key();
    let got: ReleaseAgentResponse = c.call(1, RELEASE, &release(a1, &rel)).await.unwrap();
    assert_eq!(got.released, 1);
    stop_as(&c, a1, &key()).await.unwrap();
    let rs = key();
    c.call::<RestartAgentResponse>(1, RESTART, &restart(a2, &rs))
        .await
        .unwrap();
    set_status(&c.w.store, a2, AgentStatus::Running, 0).await;
    let releases = c.stop_repo.releases.load(Ordering::SeqCst);
    outage(&c, Some(Fault::Fail));
    for rid in [rel, key()] {
        store_busy(
            c.call::<ReleaseAgentResponse>(1, RELEASE, &release(a1, &rid))
                .await,
        );
        store_busy(
            c.call::<ReleaseAllResponse>(1, RELEASE_ALL, &release_all(&rid))
                .await,
        );
    }
    for rid in [rs, key()] {
        store_busy(
            c.call::<RestartAgentResponse>(1, RESTART, &restart(a2, &rid))
                .await,
        );
    }
    assert_eq!(c.stop_repo.releases.load(Ordering::SeqCst), releases);
    assert_eq!(c.stopped(a1), Some(StopScope::Agent(a1)));
    assert_eq!(c.rec(a2).await.restart_request, None);
}

// contract: API-007
#[tokio::test]
async fn api_007_backlog_full_still_stops() {
    // contract: API-007
    let c = control_with(2).await;
    let [a1, a2, b1] = ids(&c).await;
    outage(&c, Some(Fault::Fail));
    let (r1, r2, r3) = (key(), key(), key());
    stop_as(&c, a1, &r1).await.unwrap();
    stop_as(&c, a2, &r2).await.unwrap();
    // Decision 5: the third outage stop takes effect; only its id is not kept.
    let all = stop_all_as(&c, &r3).await;
    assert!(all.persisted);
    assert_eq!(gate(&c, b1), Some(StopCode::AllStopped));
    assert_eq!(c.backlog.held_count(), 2);
    outage(&c, None);
    c.backlog.flush().await;
    assert!(c.row(&r1).await.is_some() && c.row(&r2).await.is_some());
    assert_eq!(c.row(&r3).await, None, "not remembered");
}

/// `FakeStore`'s agents, whose `get` (the scope lookup's read) fails or hangs.
struct ColdAgents(Arc<FakeStore>, Fault);

#[async_trait]
impl AgentRepo for ColdAgents {
    async fn list(&self, q: AgentQuery) -> Result<PageOf<AgentRecord>, StoreError> {
        AgentRepo::list(&*self.0, q).await
    }

    async fn get(&self, _: AgentId) -> Result<Option<AgentRecord>, StoreError> {
        match self.1 {
            Fault::Fail => Err(StoreError::Busy),
            Fault::Hang => std::future::pending().await,
        }
    }

    async fn desired_all(&self) -> Result<Vec<AgentRecord>, StoreError> {
        AgentRepo::desired_all(&*self.0).await
    }

    async fn transition(&self, t: AgentTransition) -> Result<AgentRecord, StoreError> {
        self.0.transition(t).await
    }

    async fn begin_generation(
        &self,
        b: BeginGeneration,
    ) -> Result<(AgentRecord, RuntimeOp), StoreError> {
        self.0.begin_generation(b).await
    }

    async fn refresh_intent_hashes(
        &self,
        u: &[(AgentId, IntentHashes)],
    ) -> Result<u32, StoreError> {
        self.0.refresh_intent_hashes(u).await
    }

    async fn request_restart(&self, r: RestartWrite) -> Result<(), StoreError> {
        self.0.request_restart(r).await
    }
}

// contract: STP-001
#[tokio::test]
async fn stp_001_stop_all_through_router_when_store_down() {
    // contract: STP-001
    for fault in [Fault::Fail, Fault::Hang] {
        let mut c = control().await;
        let all = ids(&c).await;
        let store = c.w.store.clone();
        // A cold scope cache over agent reads that fail or hang (decision 6).
        c.w.deps.scopes = Arc::new(RepoScopeLookup::new(
            OrgId::default(),
            ScopeRepos {
                projects: store.clone(),
                agents: Arc::new(ColdAgents(store.clone(), fault)),
                tool_servers: store.clone(),
                approvals: store.clone(),
                step_ups: store.clone(),
                identity: store,
            },
        ));
        outage(&c, Some(fault));
        c.stop_repo.engage_down.store(true, Ordering::SeqCst);
        let layer = DeadlineLayer::new(
            c.w.deps.config.api.clone(),
            Duration::from_mins(4),
            c.w.deps.metrics.clone(),
        );
        let served = layer.layer(router(&c.w.deps));
        let call = |path: &str, body: Vec<u8>| {
            let mut r = raw(path, body, Some("Bearer 1"));
            r.headers_mut()
                .insert("grpc-timeout", "2S".parse().unwrap());
            served.clone().oneshot(r)
        };
        // StopAgent needs the agent's project, which nothing can say now: refused, no effect.
        let resp = call(STOP, frame(&stop(all[0], &key()))).await.unwrap();
        let st = messages::<StopAgentResponse>(resp).await.unwrap_err();
        let want = match fault {
            Fault::Fail => Code::Unavailable,
            Fault::Hang => Code::DeadlineExceeded,
        };
        assert_eq!(st.code(), want, "{fault:?}: {st:?}");
        assert_eq!(gate(&c, all[0]), None, "{fault:?}");
        // StopAll is checked at global scope and reads nothing about agents: it stops them all.
        let resp = call(STOP_ALL_PATH, frame(&stop_all(&key()))).await.unwrap();
        let got = messages::<StopAllResponse>(resp).await.unwrap().remove(0);
        assert!(!got.persisted, "{fault:?}");
        for a in all {
            assert_eq!(gate(&c, a), Some(StopCode::AllStopped), "{fault:?}");
        }
    }
}
