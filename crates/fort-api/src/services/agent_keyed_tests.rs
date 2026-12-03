//! The request records of stop, release and restart through `router()` (API-007, owner decisions
//! 1–3 on #166): one effect per id, a reused id, failures with no effect, and a failed `finish`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::Ordering;

use fort_core::approval::{StopError, StopScope};
use fort_core::{AgentId, Clock as _, SystemClock, TimestampMs};
use fort_proto::v1::{
    ErrorCode, ReleaseAgentResponse, ReleaseAllResponse, RestartAgentResponse, StopAgentResponse,
    StopAllResponse,
};
use fort_store::repos::ApiRequestRepo as _;
use fort_store::types::{AgentStatus, RequestKey};
use prost::Message;
use tonic::{Code, Status};

use super::agent_keyed::{self as keyed, RELEASE_AGENT, RESTART_AGENT, STOP_ALL};
use super::apply_tests::{apply, grant_all, key, parts};
use super::project_tests::{agent_id, set_status};
use super::request_backlog::{DAY_MS, RequestBacklog};
use super::test_control::{
    Control, Fault, RELEASE, RELEASE_ALL, RESTART, Req, STOP, STOP_ALL as STOP_ALL_PATH, control,
    fleet, release, release_all, restart, stop, stop_all, stop_key,
};
use super::test_world::world;

fn key_of<M: Message + Clone>(
    method: &'static str,
    rid: &str,
    req: &M,
    clear: impl FnOnce(&mut M),
) -> RequestKey {
    keyed::key(rid.parse().unwrap(), method, req, clear)
}

/// RPC `i` of the five on `a` with `rid`, as caller 1: its error, if any.
async fn send(c: &Control, i: usize, a: AgentId, rid: &str) -> Result<(), Status> {
    match i {
        0 => c
            .call::<StopAgentResponse>(1, STOP, &stop(a, rid))
            .await
            .map(drop),
        1 => c
            .call::<StopAllResponse>(1, STOP_ALL_PATH, &stop_all(rid))
            .await
            .map(drop),
        2 => c
            .call::<ReleaseAgentResponse>(1, RELEASE, &release(a, rid))
            .await
            .map(drop),
        3 => c
            .call::<ReleaseAllResponse>(1, RELEASE_ALL, &release_all(rid))
            .await
            .map(drop),
        _ => c
            .call::<RestartAgentResponse>(1, RESTART, &restart(a, rid))
            .await
            .map(drop),
    }
}

/// The record key RPC `i` computes for `(a, rid)`.
fn key_for(i: usize, a: AgentId, rid: &str) -> RequestKey {
    let clear = |r: &mut String| r.clear();
    match i {
        0 => stop_key(&stop(a, rid)),
        1 => key_of(STOP_ALL, rid, &stop_all(rid), |m| clear(&mut m.request_id)),
        2 => key_of(RELEASE_AGENT, rid, &release(a, rid), |m| {
            clear(&mut m.request_id);
        }),
        3 => key_of(keyed::RELEASE_ALL, rid, &release_all(rid), |m| {
            clear(&mut m.request_id);
        }),
        _ => key_of(RESTART_AGENT, rid, &restart(a, rid), |m| {
            clear(&mut m.request_id);
        }),
    }
}

/// A pending record of `key` reserved at `at`.
async fn pending(c: &Control, key: &RequestKey, at: TimestampMs) {
    let since = TimestampMs::from_millis(0);
    c.w.store.reserve(key, at, since).await.unwrap();
}

async fn released(c: &Control, a: AgentId, rid: &str) -> u32 {
    let got: ReleaseAgentResponse = c.call(1, RELEASE, &release(a, rid)).await.unwrap();
    got.released
}

async fn released_all(c: &Control, rid: &str) -> u32 {
    let got: ReleaseAllResponse = c.call(1, RELEASE_ALL, &release_all(rid)).await.unwrap();
    got.released
}

// contract: API-007
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "the five RPCs, each retried")]
async fn api_007_stop_release_restart_once() {
    // contract: API-007
    let c = control().await;
    let (a1, a2, b1) = (
        c.id("alpha", "a1").await,
        c.id("alpha", "a2").await,
        c.id("beta", "b1").await,
    );
    // StopAgent, interleaved with another id: each retry answers its own record and, after a
    // release, stops nothing again.
    let (r1, r2) = (key(), key());
    let first: StopAgentResponse = c.call(1, STOP, &stop(a1, &r1)).await.unwrap();
    let other: StopAgentResponse = c.call(1, STOP, &stop(b1, &r2)).await.unwrap();
    assert!(first.runtime_stop_pending && other.runtime_stop_pending);
    let rel = key();
    assert_eq!(released(&c, a1, &rel).await, 1);
    let again: StopAgentResponse = c.call(1, STOP, &stop(a1, &r1)).await.unwrap();
    assert!(again.runtime_stop_pending, "the recorded answer");
    assert_eq!(again.agent.unwrap().id, a1.to_string());
    assert_eq!(c.stopped(a1), None, "the retry stopped nothing");
    let other_again: StopAgentResponse = c.call(1, STOP, &stop(b1, &r2)).await.unwrap();
    assert_eq!(other_again.runtime_stop_pending, other.runtime_stop_pending);
    // ReleaseAgent: b1 is stopped again under a fresh id; the old release's retry keeps it.
    let rb = key();
    assert_eq!(released(&c, b1, &rb).await, 1);
    c.call::<StopAgentResponse>(1, STOP, &stop(b1, &key()))
        .await
        .unwrap();
    assert_eq!(released(&c, b1, &rb).await, 1, "the recorded answer");
    assert_eq!(released(&c, a1, &rel).await, 1);
    assert_eq!(
        c.stopped(b1),
        Some(StopScope::Agent(b1)),
        "not released again"
    );
    assert_eq!(c.stop_repo.releases.load(Ordering::SeqCst), 2);
    // StopAll and ReleaseAll, the same way.
    let (sa, ra) = (key(), key());
    let all: StopAllResponse = c.call(1, STOP_ALL_PATH, &stop_all(&sa)).await.unwrap();
    assert_eq!(released_all(&c, &ra).await, 1);
    let all_again: StopAllResponse = c.call(1, STOP_ALL_PATH, &stop_all(&sa)).await.unwrap();
    assert_eq!(all_again, all);
    assert_eq!(c.stopped(a2), None, "no global stop again");
    c.call::<StopAllResponse>(1, STOP_ALL_PATH, &stop_all(&key()))
        .await
        .unwrap();
    assert_eq!(released_all(&c, &ra).await, 1, "the recorded answer");
    assert_eq!(c.stopped(a2), Some(StopScope::All), "not released again");
    assert_eq!(released_all(&c, &key()).await, 1);
    // RestartAgent: one request, one trigger; the planner consumes it, and the retry adds none.
    let rr = key();
    let triggers = c.triggers();
    c.call::<RestartAgentResponse>(1, RESTART, &restart(a2, &rr))
        .await
        .unwrap();
    let rec = c.rec(a2).await;
    assert_eq!(
        rec.restart_request.map(|r| r.request_id),
        Some(rr.parse().unwrap())
    );
    set_status(&c.w.store, a2, AgentStatus::Running, 0).await;
    let got: RestartAgentResponse = c.call(1, RESTART, &restart(a2, &rr)).await.unwrap();
    assert_eq!(got.agent.unwrap().id, a2.to_string());
    let rec = c.rec(a2).await;
    assert_eq!(rec.restart_request, None, "not requested again");
    assert_eq!(c.triggers(), triggers + 1);
    // A pending record: in progress, then, past 60 s, outcome unknown; neither has an effect.
    let before = c.stops.snapshot();
    let now = SystemClock.now();
    let stale = TimestampMs::from_millis(now.as_millis() - 61_000);
    for i in 0..5 {
        let rid = key();
        pending(&c, &key_for(i, a2, &rid), now).await;
        let st = send(&c, i, a2, &rid).await.unwrap_err();
        let want = (
            Code::Unavailable,
            ErrorCode::StoreBusy,
            "request_in_progress",
        );
        assert_eq!(parts(&st), (want.0, want.1, want.2.to_owned()), "rpc {i}");
        let rid = key();
        pending(&c, &key_for(i, a2, &rid), stale).await;
        let st = send(&c, i, a2, &rid).await.unwrap_err();
        assert_eq!(parts(&st).0, Code::FailedPrecondition, "rpc {i}");
        assert_eq!(parts(&st).2, "outcome_unknown", "rpc {i}");
    }
    assert_eq!(c.stops.snapshot(), before, "no stop or release");
    let rec = c.rec(a2).await;
    assert_eq!(rec.restart_request, None, "no restart");
}

// contract: API-007
#[tokio::test]
async fn api_007_reused_id_other_payload() {
    // contract: API-007
    let c = control().await;
    let (a1, a2) = (c.id("alpha", "a1").await, c.id("alpha", "a2").await);
    let rid = key();
    c.call::<StopAgentResponse>(1, STOP, &stop(a1, &rid))
        .await
        .unwrap();
    let mismatch = |r: Result<(), Status>| {
        let st = r.unwrap_err();
        assert_eq!(st.code(), Code::AlreadyExists, "{st:?}");
        assert_eq!(parts(&st).1, ErrorCode::IdempotencyMismatch);
    };
    // Another payload: another agent.
    mismatch(send(&c, 0, a2, &rid).await);
    assert_eq!(c.stopped(a2), None);
    // Another method: each of the other four.
    for i in 1..5 {
        mismatch(send(&c, i, a1, &rid).await);
    }
    assert_eq!(c.stopped(a2), None, "no global stop");
    assert_eq!(c.stopped(a1), Some(StopScope::Agent(a1)), "no release");
    let rec = c.rec(a1).await;
    assert_eq!(rec.restart_request, None, "no restart");
    // Another key id, same method and fingerprint.
    let rid = key();
    let mut k = stop_key(&stop(a2, &rid));
    k.key_id = "hmac-sha256:k1".to_owned();
    let since = TimestampMs::from_millis(0);
    let at = SystemClock.now();
    c.w.store.finish(&k, "{}", at, since).await.unwrap();
    mismatch(send(&c, 0, a2, &rid).await);
    assert_eq!(c.stopped(a2), None);
}

// contract: API-007
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "four failures, each retried")]
async fn api_007_no_effect_failure_abandons() {
    // contract: API-007
    // An unknown agent (the switch's own answer; the layer answers NOT_FOUND before a handler
    // for an agent it can't find, so the fake switch says it).
    let w = world();
    grant_all(&w, 1);
    apply(&w, &fleet(), "").await.unwrap();
    let a1 = agent_id(&w.store, "alpha", "a1").await;
    *w.stops.fail_next.lock().unwrap() = Some(StopError::UnknownAgent);
    let rid = key();
    let st = w.unary::<StopAgentResponse>(STOP, &stop(a1, &rid)).await;
    assert_eq!(st.unwrap_err().code(), Code::NotFound);
    let id = rid.parse().unwrap();
    let none = w.store.get(&id, TimestampMs::from_millis(0)).await.unwrap();
    assert_eq!(none, None, "the reservation is undone");
    w.unary::<StopAgentResponse>(STOP, &stop(a1, &rid))
        .await
        .unwrap();
    assert_eq!(
        w.stops.calls.lock().unwrap().len(),
        2,
        "the retry is a fresh call"
    );
    // A release whose persistence fails.
    let c = control().await;
    let (a1, a2) = (c.id("alpha", "a1").await, c.id("alpha", "a2").await);
    c.call::<StopAgentResponse>(1, STOP, &stop(a1, &key()))
        .await
        .unwrap();
    c.stop_repo.release_fails.store(1, Ordering::SeqCst);
    let rid = key();
    let st = c
        .call::<ReleaseAgentResponse>(1, RELEASE, &release(a1, &rid))
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::Unavailable, "{st:?}");
    assert_eq!(parts(&st).1, ErrorCode::StoreBusy);
    assert_eq!(c.stopped(a1), Some(StopScope::Agent(a1)), "still stopped");
    assert_eq!(c.row(&rid).await, None, "the reservation is undone");
    assert_eq!(released(&c, a1, &rid).await, 1, "the retry is a fresh call");
    assert_eq!(c.stopped(a1), None);
    // `policy_not_loaded`: the gate holds no bundle.
    c.call::<StopAllResponse>(1, STOP_ALL_PATH, &stop_all(&key()))
        .await
        .unwrap();
    let held = c.w.gate.active.lock().unwrap().take();
    let rid = key();
    let st = c
        .call::<ReleaseAllResponse>(1, RELEASE_ALL, &release_all(&rid))
        .await
        .unwrap_err();
    assert_eq!(parts(&st).2, "policy_not_loaded");
    assert_eq!(c.row(&rid).await, None);
    *c.w.gate.active.lock().unwrap() = held;
    assert_eq!(released_all(&c, &rid).await, 1, "the retry is a fresh call");
    // A stopped agent's restart.
    c.call::<StopAgentResponse>(1, STOP, &stop(a2, &key()))
        .await
        .unwrap();
    let rid = key();
    let st = c
        .call::<RestartAgentResponse>(1, RESTART, &restart(a2, &rid))
        .await
        .unwrap_err();
    assert_eq!(parts(&st).2, "agent_stopped");
    assert_eq!(c.row(&rid).await, None);
    assert_eq!(released(&c, a2, &key()).await, 1);
    c.call::<RestartAgentResponse>(1, RESTART, &restart(a2, &rid))
        .await
        .unwrap();
    let rec = c.rec(a2).await;
    assert_eq!(
        rec.restart_request.map(|r| r.request_id),
        Some(rid.parse().unwrap())
    );
}

// contract: API-007
#[tokio::test]
async fn api_007_finish_failure_still_recorded() {
    // contract: API-007
    let c = control().await;
    let a1 = c.id("alpha", "a1").await;
    let rid = key();
    c.requests.on(Req::Finish, 0, Fault::Fail);
    let first: StopAgentResponse = c.call(1, STOP, &stop(a1, &rid)).await.unwrap();
    assert!(
        c.row(&rid).await.unwrap().is_pending(),
        "the store kept the reservation"
    );
    assert_eq!(c.backlog.held_count(), 1);
    // The backlog answers the retry: released in between, nothing is stopped again.
    assert_eq!(released(&c, a1, &key()).await, 1);
    let again: StopAgentResponse = c.call(1, STOP, &stop(a1, &rid)).await.unwrap();
    assert_eq!(again.runtime_stop_pending, first.runtime_stop_pending);
    assert_eq!(c.stopped(a1), None);
    // The writer commits it, and the store answers from then on.
    c.backlog.flush().await;
    assert_eq!(c.backlog.held_count(), 0);
    let row = c.row(&rid).await.unwrap();
    assert!(!row.is_pending());
    let again: StopAgentResponse = c.call(1, STOP, &stop(a1, &rid)).await.unwrap();
    assert_eq!(again.runtime_stop_pending, first.runtime_stop_pending);
    assert_eq!(c.stopped(a1), None);
    // A release's record, the same way.
    c.call::<StopAgentResponse>(1, STOP, &stop(a1, &key()))
        .await
        .unwrap();
    let rid = key();
    c.requests.on(Req::Finish, 0, Fault::Fail);
    assert_eq!(released(&c, a1, &rid).await, 1);
    c.call::<StopAgentResponse>(1, STOP, &stop(a1, &key()))
        .await
        .unwrap();
    assert_eq!(released(&c, a1, &rid).await, 1, "the backlog's answer");
    assert_eq!(
        c.stopped(a1),
        Some(StopScope::Agent(a1)),
        "not released again"
    );
    c.backlog.flush().await;
    assert!(!c.row(&rid).await.unwrap().is_pending());
}

// contract: API-007
#[tokio::test]
async fn api_007_retry_after_the_purge_gets_the_first_answer() {
    // contract: API-007 (the API half of the retry proof; fortd's maintenance job issues this
    // purge, `api_007_maintenance_purge_issues_the_window_cutoff`)
    let c = control().await;
    let (a1, a2) = (c.id("alpha", "a1").await, c.id("alpha", "a2").await);
    // `a1` is stopped under `r1`, then released under another id, so a retry that ran the stop
    // again would show as `a1` stopped again.
    let (r1, r2) = (key(), key());
    let first: StopAgentResponse = c.call(1, STOP, &stop(a1, &r1)).await.unwrap();
    assert!(first.runtime_stop_pending);
    assert_eq!(released(&c, a1, &key()).await, 1);
    assert_eq!(c.stopped(a1), None);
    assert!(c.row(&r1).await.is_some(), "the first answer is recorded");
    // `r2` is a pending record from 25 hours ago, past the window.
    let now = SystemClock.now();
    let day = TimestampMs::from_millis(DAY_MS);
    let old = TimestampMs::from_millis(now.as_millis() - day.as_millis() - 3_600_000);
    pending(&c, &stop_key(&stop(a2, &r2)), old).await;
    // The call the maintenance job makes: records committed before the replay window.
    let cutoff = RequestBacklog::since(now);
    assert_eq!(
        cutoff,
        TimestampMs::from_millis(now.as_millis() - DAY_MS),
        "the window is 24 hours, the number the job's cutoff uses"
    );
    c.w.store.purge_before(cutoff, 10_000).await.unwrap();
    // The retry inside the window gets the first answer, and nothing runs twice.
    let again: StopAgentResponse = c.call(1, STOP, &stop(a1, &r1)).await.unwrap();
    assert!(again.runtime_stop_pending, "the recorded answer");
    assert_eq!(again.agent.unwrap().id, a1.to_string());
    assert_eq!(c.stopped(a1), None, "the retry did not stop it again");
    assert!(
        c.row(&r1).await.is_some(),
        "a record inside the window stays"
    );
    // The record past the window is physically gone, and the same id is a new request.
    assert!(c.row(&r2).await.is_none(), "an expired record is purged");
    c.call::<StopAgentResponse>(1, STOP, &stop(a2, &r2))
        .await
        .unwrap();
    assert_eq!(c.stopped(a2), Some(StopScope::Agent(a2)));
}
