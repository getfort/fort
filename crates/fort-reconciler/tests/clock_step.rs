//! SPA-640: a forward wall-clock step past the gateway JWT TTL (3600 s). The sandbox tokens the
//! gateway minted before the step are expired, so each supervisor exits and OpenShell leaves its
//! sandbox in `Error` with reason `ControlSupervisorExited`. `StartSandbox` mints the sandbox a
//! fresh credential, so fortd restarts it in place (row 17d): same sandbox, same generation, no
//! recreate. While the gateway's own extension credential is expired too, nothing is started.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests: a failed setup or assertion should panic"
)]

mod support;

use std::collections::BTreeMap;
use std::time::Duration;

use fort_core::TimestampMs;
use fort_core::policy_ir::EnvName;
use fort_core::provider::{ProviderName, ProviderRotation, SecretString};
use fort_core::runtime::{Condition, OpId, RuntimeError, SandboxPhase, WorkspaceRef};
use fort_reconciler::QueueKey;
use fort_reconciler::model::{DesiredAgent, ObservedAgent};
use fort_reconciler::plan::{Action, AgentPlan, plan};
use fort_store::types::AgentStatus;
use fort_testkit::RuntimeMethod as M;
use support::exec::ExecWorld;
use support::faults::{ids, sref};
use support::gated::Event;
use support::{at, cfg, converged, hashes};

/// The gateway JWT TTL (`gateway_jwt.ttl_secs`) plus one minute: every token minted before the
/// step is expired after it.
const STEP: Duration = Duration::from_mins(61);

/// What the Docker driver reports when a supervisor exits (OpenShell v0.1.5 and v0.1.9).
fn supervisor_exited() -> Condition {
    Condition {
        kind: "Ready".into(),
        status: "False".into(),
        reason: "ControlSupervisorExited".into(),
        message: "Docker supervisor container exited with status 1".into(),
    }
}

/// The wall clock jumps forward; the monotonic clock does not (an NTP step, a VM resume).
fn step_forward(x: &ExecWorld) {
    let now = fort_core::Clock::now(x.clock.as_ref());
    let step = i64::try_from(STEP.as_millis()).unwrap();
    x.clock
        .set_wall(TimestampMs::from_millis(now.as_millis() + step));
}

/// The gate registry calls so far (stage, bind, commit, end, remove, superseded).
fn gate_events(x: &ExecWorld) -> usize {
    let all = x.log.all().into_iter();
    all.filter(|e| !matches!(e, Event::Runtime { .. })).count()
}

fn rotation(n: u8) -> ProviderRotation {
    ProviderRotation::Static {
        name: ProviderName::new("anthropic").unwrap(),
        credentials: BTreeMap::from([(
            EnvName::new("ANTHROPIC_API_KEY").unwrap(),
            SecretString::new("k".to_owned()),
        )]),
        request_id: OpId::from_random([n; 16]),
    }
}

// The supervisor's token expired with the step: one Stop+Start in place gets the sandbox a new
// credential from OpenShell. On main this was row 18: `sandbox_lost`, delete, recreate.
#[tokio::test]
async fn clock_step_expired_supervisor_restarts_in_place() {
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let before = x.live(a).await;
    let s = sref(&before);
    let gate_calls = gate_events(&x);
    step_forward(&x);
    x.runtime.inner.oob_error(&s, supervisor_exited()).unwrap();
    x.until(&h, QueueKey::Agent(a), "the restart in place", async || {
        !ids(&x, M::Start).is_empty()
    })
    .await;
    x.status_is(&h, a, AgentStatus::Running).await;
    let kinds = x.kinds(a);
    assert!(
        kinds.iter().any(|k| k == "sandbox_restart_after_gateway"),
        "{kinds:?}"
    );
    assert!(!kinds.iter().any(|k| k == "sandbox_lost"), "{kinds:?}");
    assert!(ids(&x, M::Delete).is_empty(), "not deleted");
    assert_eq!(ids(&x, M::CreateAgent).len(), 1, "not recreated");
    let after = x.live(a).await;
    assert_eq!(after.sandbox_id, before.sandbox_id, "the same sandbox");
    assert_eq!(after.generation, before.generation, "the same generation");
    // As after a gateway restart (row 17a), the restart touches no gate registry entry: nothing
    // is staged or bound that could admit a call, and every call after the Start is verified
    // afresh on the new supervisor's token (`enf_014_clock_step_expires_the_supervisor_token`).
    assert_eq!(gate_events(&x), gate_calls, "no gate registry call");
    drop(h);
}

// ENF-011: the step expired the gateway's own extension credential too (writes are denied with
// `gateway_extension_auth`). While that lasts fortd starts, deletes and creates nothing; once a
// write is validated again, the sandbox gets its one Stop+Start.
#[tokio::test]
async fn clock_step_holds_while_gateway_credential_expired() {
    // contract: ENF-011
    let x = ExecWorld::new();
    let (agents, h) = x.running(&["worker"]).await;
    let a = agents[0].id;
    let s = sref(&x.live(a).await);
    let (rt, ws) = (x.w.deps.runtime.clone(), WorkspaceRef::new("proj").unwrap());
    step_forward(&x);
    let denied = RuntimeError::Denied {
        reason: "gateway_extension_auth".to_owned(),
    };
    x.runtime.inner.fail_next(M::RotateProvider, denied, 3);
    for n in 1..=3 {
        let _ = rt
            .rotate_provider(&ws, rotation(n), OpId::from_random([n; 16]))
            .await;
    }
    assert!(x.w.deps.status.snapshot().degraded);
    x.runtime.inner.oob_error(&s, supervisor_exited()).unwrap();
    x.passes(&h, QueueKey::Agent(a), 20).await;
    assert!(ids(&x, M::Start).is_empty(), "no start while degraded");
    assert!(ids(&x, M::Delete).is_empty(), "no delete while degraded");
    assert_eq!(ids(&x, M::CreateAgent).len(), 1, "no create while degraded");
    // The gateway refreshed its credential: the next write is answered past validate.
    let _ = rt
        .rotate_provider(&ws, rotation(9), OpId::from_random([9; 16]))
        .await;
    assert!(!x.w.deps.status.snapshot().degraded);
    x.until(
        &h,
        QueueKey::Agent(a),
        "the restart after the outage",
        async || !ids(&x, M::Start).is_empty(),
    )
    .await;
    assert!(ids(&x, M::Delete).is_empty(), "restarted, not replaced");
    drop(h);
}

/// A running agent whose sandbox is in `Error` after its supervisor exited.
fn exited() -> (DesiredAgent, ObservedAgent) {
    let (d, mut o) = converged(hashes(1, 1));
    let mut rt = support::runtime(SandboxPhase::Error);
    rt.conditions = vec![supervisor_exited()];
    o.runtime = Some(rt);
    (d, o)
}

fn ledger_kinds(p: &AgentPlan) -> Vec<&str> {
    p.actions
        .iter()
        .filter_map(|a| match a {
            Action::Ledger { kind, .. } => Some(*kind),
            _ => None,
        })
        .collect()
}

// Row 17d in the planner: Stop+Start counted as one failure; held while degraded; past
// `recreate_limit` row 18's `crashed`; a non-zero workload exit under `restart: never` stays
// row 17c's `failed`.
#[test]
fn row_17d_restart_in_place_is_a_counted_failure() {
    let (d, o) = exited();
    let p = plan(&d, &o, at(1_000), &cfg());
    assert_eq!(ledger_kinds(&p), ["sandbox_restart_after_gateway"]);
    assert!(p.actions.ends_with(&[Action::Stop, Action::Start]));
    assert!(!p.actions.contains(&Action::Delete));
    let next = p.next.unwrap();
    assert_eq!(next.status, AgentStatus::Restarting);
    assert_eq!(next.failure_count, 1);
    // The attempt waits out its `ready_timeout`, then row 18.
    let mut r = d.record.clone();
    next.reason.clone_into(&mut r.status_reason);
    r.status = next.status;
    r.next_attempt_at = next.next_attempt_at;
    r.failure_count = next.failure_count;
    r.failure_window_start = next.failure_window_start;
    let again = DesiredAgent::new(r, None, |_| None);
    assert_eq!(plan(&again, &o, at(2_000), &cfg()), AgentPlan::default());
    let late = plan(&again, &o, at(1_000 + 600_001), &cfg());
    assert_eq!(ledger_kinds(&late), ["sandbox_lost"]);
}

#[test]
fn row_17d_held_while_degraded() {
    let (d, mut o) = exited();
    o.extension_auth.degraded = true;
    assert_eq!(plan(&d, &o, at(1_000), &cfg()), AgentPlan::default());
}

#[test]
fn row_17d_past_recreate_limit_crashes() {
    let (d, o) = exited();
    let mut r = d.record.clone();
    r.failure_count = cfg().recreate_limit;
    r.failure_window_start = Some(at(0));
    let d = DesiredAgent::new(r, None, |_| None);
    let p = plan(&d, &o, at(1_000), &cfg());
    assert_eq!(p.next.map(|n| n.status), Some(AgentStatus::Crashed));
    assert!(!p.actions.contains(&Action::Start));
}

#[test]
fn row_17d_not_for_a_workload_exit_under_restart_never() {
    let (d, mut o) = exited();
    let mut r = d.record.clone();
    r.spec_json = r.spec_json.replace("\"on_failure\"", "\"never\"");
    let d = DesiredAgent::new(r, None, |_| None);
    if let Some(rt) = o.runtime.as_mut() {
        rt.exit_code = Some(1);
    }
    let p = plan(&d, &o, at(1_000), &cfg());
    assert_eq!(p.next.map(|n| n.status), Some(AgentStatus::Failed));
    assert!(!p.actions.contains(&Action::Start));
}

// The trigger is exactly `Error` with `ControlSupervisorExited`: another error reason is row 18,
// and the reason outside `Error` is no trigger.
#[test]
fn row_17d_only_for_error_with_control_supervisor_exited() {
    let (d, mut o) = exited();
    if let Some(rt) = o.runtime.as_mut() {
        rt.conditions[0].reason = "ContainerExited".into();
    }
    let p = plan(&d, &o, at(1_000), &cfg());
    assert_eq!(ledger_kinds(&p), ["sandbox_lost"]);
    let (d, mut o) = exited();
    if let Some(rt) = o.runtime.as_mut() {
        rt.phase = SandboxPhase::Ready;
    }
    assert!(
        !plan(&d, &o, at(1_000), &cfg())
            .actions
            .contains(&Action::Start)
    );
}

// Codex P1 on #444: an outage that ended unconfirmed (the quiet exit, no write validated) does
// not spend row 17d's one Stop+Start while the gateway's credential may still be expired: it
// waits for a confirmed exit, or for an hour of hold.
#[test]
fn row_17d_waits_for_a_confirmed_exit_or_an_hour() {
    use fort_reconciler::model::AuthExit;
    let (d, mut o) = exited();
    o.extension_auth.held_since = Some(at(0));
    o.extension_auth.exit = Some(AuthExit {
        confirmed: false,
        at: at(500),
    });
    let p = plan(&d, &o, at(1_000), &cfg());
    assert_eq!(p, AgentPlan::default(), "unconfirmed: no Stop+Start yet");
    let almost = at(0).saturating_add(
        cfg()
            .quiet_exit_after
            .saturating_sub(Duration::from_millis(1)),
    );
    assert_eq!(plan(&d, &o, almost, &cfg()), AgentPlan::default());
    let hour = at(0).saturating_add(cfg().quiet_exit_after);
    let p = plan(&d, &o, hour, &cfg());
    assert!(
        p.actions.ends_with(&[Action::Stop, Action::Start]),
        "held an hour"
    );
    o.extension_auth.exit = Some(AuthExit {
        confirmed: true,
        at: at(500),
    });
    let p = plan(&d, &o, at(1_000), &cfg());
    assert!(
        p.actions.ends_with(&[Action::Stop, Action::Start]),
        "confirmed"
    );
}
