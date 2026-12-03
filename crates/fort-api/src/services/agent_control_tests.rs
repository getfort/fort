//! `StopAgent` and `StopAll` through `router()` over the real stop switch (STP-001, STP-004,
//! STP-007): the gate sees a stop before the answer, who may call the five controls, and a stop
//! that is in effect but not yet persisted, on its first answer and on every retry.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::Ordering;

use fort_core::AgentId;
use fort_core::approval::{StopCode, StopScope};
use fort_core::identity::{Permission, Scope};
use fort_proto::v1::{
    self as pb, ErrorCode, ReleaseAgentResponse, ReleaseAllResponse, RestartAgentResponse,
    StopAgentResponse, StopAllResponse,
};
use tonic::{Code, Status};

use super::apply_tests::{key, parts};
use super::project_tests::project_id;
use super::test_control::{
    Control, RELEASE, RELEASE_ALL, RESTART, STOP, STOP_ALL, control, reboot, release, release_all,
    restart, stop, stop_all,
};

#[path = "agent_release_tests.rs"]
mod release_tests;

/// What the gate decides for `a` from the switch's set right now: the stop code, if any.
pub(super) fn gate(c: &Control, a: AgentId) -> Option<StopCode> {
    c.stops.snapshot().unwrap().covering(&a, &[])
}

/// `stop_not_persisted`: UNAVAILABLE, retry in 1 s, the stop is in effect.
#[track_caller]
pub(super) fn not_persisted(r: Result<StopAgentResponse, Status>) {
    let st = r.unwrap_err();
    let want = (Code::Unavailable, ErrorCode::StoreBusy);
    assert_eq!((parts(&st).0, parts(&st).1), want, "{st:?}");
    assert_eq!(parts(&st).2, "stop_not_persisted");
    assert!(st.message().contains("not yet persisted"), "{st:?}");
}

#[track_caller]
fn denied<T: std::fmt::Debug>(r: Result<T, Status>) {
    assert_eq!(r.unwrap_err().code(), Code::PermissionDenied);
}

pub(super) async fn stop_as(
    c: &Control,
    a: AgentId,
    rid: &str,
) -> Result<StopAgentResponse, Status> {
    c.call(1, STOP, &stop(a, rid)).await
}

pub(super) async fn stop_all_as(c: &Control, rid: &str) -> StopAllResponse {
    c.call(1, STOP_ALL, &stop_all(rid)).await.unwrap()
}

pub(super) async fn released(c: &Control, a: AgentId) -> u32 {
    let got: ReleaseAgentResponse = c.call(1, RELEASE, &release(a, &key())).await.unwrap();
    got.released
}

pub(super) async fn released_all(c: &Control) -> u32 {
    let got: ReleaseAllResponse = c.call(1, RELEASE_ALL, &release_all(&key())).await.unwrap();
    got.released
}

pub(super) fn engage_fails(c: &Control, down: bool) {
    c.stop_repo.engage_down.store(down, Ordering::SeqCst);
}

// contract: STP-001
#[tokio::test]
async fn stp_001_stop_denies_before_response() {
    // contract: STP-001
    let c = control().await;
    let (a1, a2, b1) = (
        c.id("alpha", "a1").await,
        c.id("alpha", "a2").await,
        c.id("beta", "b1").await,
    );
    assert_eq!(gate(&c, a1), None);
    let got = stop_as(&c, a1, &key()).await.unwrap();
    // V29: the next gate decision on a1, made as soon as the call answers, is denied.
    assert_eq!(gate(&c, a1), Some(StopCode::AgentStopped));
    let agent = got.agent.unwrap();
    assert_eq!(agent.id, a1.to_string());
    assert_eq!(agent.stop_scope, i32::from(pb::StopScope::Agent));
    assert!(got.runtime_stop_pending);
    assert_eq!(gate(&c, a2), None, "only a1");
    let twice = stop_as(&c, a1, &key()).await.unwrap();
    assert!(
        !twice.runtime_stop_pending,
        "already stopped: nothing new for the runtime"
    );
    // Without a request id, the same.
    stop_as(&c, b1, "").await.unwrap();
    assert_eq!(gate(&c, b1), Some(StopCode::AgentStopped));
    // StopAll: every agent.
    let all = stop_all_as(&c, &key()).await;
    assert!(all.persisted);
    assert_eq!(all.affected_agents, 3);
    assert_eq!(gate(&c, a2), Some(StopCode::AllStopped));
}

// contract: STP-004
#[tokio::test]
#[allow(clippy::too_many_lines, reason = "the five RPCs, three callers each")]
async fn stp_004_api_matrix() {
    // contract: STP-004
    let c = control().await;
    let (a1, b1) = (c.id("alpha", "a1").await, c.id("beta", "b1").await);
    let alpha = Scope::Project(project_id(&c.w.store, "alpha").await);
    let beta = Scope::Project(project_id(&c.w.store, "beta").await);
    let grant = |n, p, s| c.w.authz.grant(n, p, s);
    // V31, RestartAgent: `agents:restart` on the agent's project.
    grant(2, Permission::AgentsRestart, alpha);
    grant(3, Permission::AgentsRestart, beta);
    for n in [3, 4] {
        denied(
            c.call::<RestartAgentResponse>(n, RESTART, &restart(a1, &key()))
                .await,
        );
    }
    assert_eq!(c.rec(a1).await.restart_request, None);
    c.call::<RestartAgentResponse>(2, RESTART, &restart(a1, &key()))
        .await
        .unwrap();
    assert!(c.rec(a1).await.restart_request.is_some());
    // StopAgent: `agents:stop` on the agent's project.
    grant(2, Permission::AgentsStop, alpha);
    grant(3, Permission::AgentsStop, beta);
    for n in [3, 4] {
        denied(
            c.call::<StopAgentResponse>(n, STOP, &stop(a1, &key()))
                .await,
        );
    }
    assert_eq!(c.stopped(a1), None);
    c.call::<StopAgentResponse>(2, STOP, &stop(a1, &key()))
        .await
        .unwrap();
    assert_eq!(c.stopped(a1), Some(StopScope::Agent(a1)));
    // StopAll: `agents:stop` at global scope; a grant in every project is not enough.
    grant(3, Permission::AgentsStop, alpha);
    for n in [2, 3, 4] {
        denied(
            c.call::<StopAllResponse>(n, STOP_ALL, &stop_all(&key()))
                .await,
        );
    }
    assert_eq!(c.stopped(b1), None);
    grant(2, Permission::AgentsStop, Scope::Global);
    c.call::<StopAllResponse>(2, STOP_ALL, &stop_all(&key()))
        .await
        .unwrap();
    assert_eq!(c.stopped(b1), Some(StopScope::All));
    // ReleaseAgent and ReleaseAll: `system:admin`, global; `agents:stop` never releases.
    grant(3, Permission::SystemAdmin, alpha);
    for n in [2, 3, 4] {
        denied(
            c.call::<ReleaseAgentResponse>(n, RELEASE, &release(a1, &key()))
                .await,
        );
        denied(
            c.call::<ReleaseAllResponse>(n, RELEASE_ALL, &release_all(&key()))
                .await,
        );
    }
    assert_eq!(c.stopped(b1), Some(StopScope::All));
    grant(5, Permission::SystemAdmin, Scope::Global);
    let all: ReleaseAllResponse = c.call(5, RELEASE_ALL, &release_all(&key())).await.unwrap();
    assert_eq!(all.released, 1);
    assert_eq!(c.stopped(b1), None);
    let one: ReleaseAgentResponse = c.call(5, RELEASE, &release(a1, &key())).await.unwrap();
    assert_eq!(one.released, 1);
    assert_eq!(c.stopped(a1), None);
}

// contract: STP-007
#[tokio::test]
async fn stp_007_unpersisted_stop_still_in_effect() {
    // contract: STP-007
    let c = control().await;
    let (a1, b1) = (c.id("alpha", "a1").await, c.id("beta", "b1").await);
    engage_fails(&c, true);
    not_persisted(stop_as(&c, a1, &key()).await);
    assert_eq!(gate(&c, a1), Some(StopCode::AgentStopped), "in effect");
    assert_eq!(gate(&c, b1), None);
    let all = stop_all_as(&c, &key()).await;
    assert!(!all.persisted);
    assert!(!all.stop_id.is_empty());
    assert_eq!(gate(&c, b1), Some(StopCode::AllStopped), "in effect");
    assert_eq!(c.stops.unpersisted(), 2);
}

// contract: STP-007
#[tokio::test]
async fn stp_007_retry_keeps_warning_until_persisted() {
    // contract: STP-007
    let c = control().await;
    let (a1, b1) = (c.id("alpha", "a1").await, c.id("beta", "b1").await);
    // StopAgent: the warning on every retry until the switch has written the stop.
    engage_fails(&c, true);
    let (r1, r2) = (key(), key());
    not_persisted(stop_as(&c, a1, &r1).await);
    not_persisted(stop_as(&c, a1, &r1).await);
    engage_fails(&c, false);
    c.persisted().await;
    let ok = stop_as(&c, a1, &r1).await.unwrap();
    assert!(ok.runtime_stop_pending, "the recorded success");
    // StopAll: its counts with the flag as it is now.
    engage_fails(&c, true);
    let first = stop_all_as(&c, &r2).await;
    assert!(!first.persisted);
    let again = stop_all_as(&c, &r2).await;
    assert_eq!(again, first, "still unpersisted");
    engage_fails(&c, false);
    c.persisted().await;
    let now = stop_all_as(&c, &r2).await;
    assert_eq!(
        (now.stop_id.as_str(), now.affected_agents, now.persisted),
        (first.stop_id.as_str(), first.affected_agents, true)
    );
    // A released target gets the recorded success.
    assert_eq!(released_all(&c).await, 1);
    engage_fails(&c, true);
    let r3 = key();
    not_persisted(stop_as(&c, b1, &r3).await);
    engage_fails(&c, false);
    c.persisted().await;
    assert_eq!(released(&c, b1).await, 1);
    let ok = stop_as(&c, b1, &r3).await.unwrap();
    assert!(ok.runtime_stop_pending);
    assert_eq!(c.stopped(b1), None, "not stopped again");
}

// contract: STP-007
#[tokio::test]
async fn stp_007_retry_after_restart_completes_a_lost_stop() {
    // contract: STP-007
    // Gate 3 round 3: the stop's row never committed, its request record did, and fortd
    // restarted. The retry must not answer success while the agents run: it finds no stop row,
    // and engages the stop again.
    let c = control().await;
    let a1 = c.id("alpha", "a1").await;
    engage_fails(&c, true);
    let (r1, r2) = (key(), key());
    not_persisted(stop_as(&c, a1, &r1).await);
    assert!(!stop_all_as(&c, &r2).await.persisted);
    let c = reboot(&c).await;
    assert_eq!(c.stopped(a1), None, "the unwritten stops were lost");
    stop_as(&c, a1, &r1).await.unwrap();
    assert_eq!(
        c.stopped(a1),
        Some(StopScope::Agent(a1)),
        "a1 stopped again"
    );
    let again = stop_all_as(&c, &r2).await;
    assert!(again.persisted);
    assert!(
        c.stops.snapshot().unwrap().global.is_some(),
        "everything stopped again"
    );
    // Gate 3 round 4: the replacements are recorded under the original ids, so once an admin
    // releases them, a further retry finds their rows and stops nothing again.
    assert_eq!(released_all(&c).await, 1);
    assert_eq!(released(&c, a1).await, 1);
    stop_as(&c, a1, &r1).await.unwrap();
    let last = stop_all_as(&c, &r2).await;
    assert_eq!((last.stop_id, last.persisted), (again.stop_id, true));
    assert_eq!(c.stopped(a1), None, "the releases stand");
}

// contract: STP-007
#[tokio::test]
async fn stp_007_retry_engages_when_the_stop_row_cannot_be_read() {
    // contract: STP-007
    // COORDINATOR DECISION on #166: an unknown stop state fails closed (ENF-011). The stop row
    // can't be read after a restart, so the retry engages the stop again and warns until written.
    let c = control().await;
    let a1 = c.id("alpha", "a1").await;
    engage_fails(&c, true);
    let r = key();
    not_persisted(stop_as(&c, a1, &r).await);
    let c = reboot(&c).await;
    engage_fails(&c, true);
    c.stop_repo.exists_fails.store(true, Ordering::SeqCst);
    not_persisted(stop_as(&c, a1, &r).await);
    assert_eq!(c.stopped(a1), Some(StopScope::Agent(a1)), "engaged again");
}

// contract: STP-007
#[tokio::test]
async fn stp_007_recheck_never_engages_a_new_stop() {
    // contract: STP-007
    // StopAgent(a1) persists late; a1 is released; a global stop engages; the retry finds a1's
    // stop row (it was written), answers the recorded success and re-issues nothing, so
    // ReleaseAll leaves a1 running.
    let c = control().await;
    let a1 = c.id("alpha", "a1").await;
    let r = key();
    engage_fails(&c, true);
    not_persisted(stop_as(&c, a1, &r).await);
    engage_fails(&c, false);
    c.persisted().await;
    assert_eq!(released(&c, a1).await, 1);
    stop_all_as(&c, &key()).await;
    stop_as(&c, a1, &r).await.unwrap();
    assert!(
        !c.stops.snapshot().unwrap().agents.contains_key(&a1),
        "no per-agent stop"
    );
    assert_eq!(released_all(&c).await, 1);
    assert_eq!(c.stopped(a1), None, "a1 runs");
    stop_as(&c, a1, &r).await.unwrap();
    assert_eq!(c.stopped(a1), None, "the recorded success, nothing stopped");
    // StopAll persists late, is released, a1 is stopped alone: the retry engages no global stop.
    let c = control().await;
    let (a1, b1) = (c.id("alpha", "a1").await, c.id("beta", "b1").await);
    let r = key();
    engage_fails(&c, true);
    let first = stop_all_as(&c, &r).await;
    engage_fails(&c, false);
    c.persisted().await;
    assert_eq!(released_all(&c).await, 1);
    stop_as(&c, a1, &key()).await.unwrap();
    let again = stop_all_as(&c, &r).await;
    assert_eq!((again.stop_id, again.persisted), (first.stop_id, true));
    assert_eq!(c.stops.snapshot().unwrap().global, None);
    assert_eq!(c.stopped(b1), None);
    // StopAgent(a1) and StopAll both unpersisted: the retry warns and adds no stop.
    let c = control().await;
    let a1 = c.id("alpha", "a1").await;
    let r = key();
    engage_fails(&c, true);
    not_persisted(stop_as(&c, a1, &r).await);
    stop_all_as(&c, &key()).await;
    let before = c.stops.snapshot();
    not_persisted(stop_as(&c, a1, &r).await);
    assert_eq!(c.stops.snapshot(), before, "no new stop");
    assert_eq!(c.stops.unpersisted(), 2);
}
