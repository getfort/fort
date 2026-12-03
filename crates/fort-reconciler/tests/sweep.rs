//! The planner over every state it can meet (design/06 §3.5): each agent status × every sandbox
//! phase (and gone, ungoverned, none) × stop or release × restart request × before or past the
//! deadlines × the deployment current or superseded × one unusual input at a time (removed,
//! governance or readiness unknown, an open op, deps not ready, degraded extension auth,
//! admission rejected, configuration pending, at the crash-loop or recreate limit, in backoff,
//! a non-zero exit under `on_failure` or `never`).
//!
//! - `expected`: the planned transition and actions for every status × phase × stop, with
//!   no request and nothing unusual — reviewed line by line, so any change shows in the diff.
//! - `rules`: what every case keeps, including each transition being in `state.rs`'s table.
//! - `passes`: several passes against a small runtime model: stop then release (STP-008,
//!   RTM-009), and every state reaching a settled one.
//!
//! The planner has no restart-policy input: OpenShell applies the policy, and reports
//! `Completed` only for an exit it does not restart (row 17). The restart dimension here is
//! the `RestartAgent` request (none, `IN_PLACE`, `RECREATE`).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::indexing_slicing
)]

mod support;

#[path = "sweep/expected.rs"]
mod expected;
#[path = "sweep/passes.rs"]
mod passes;
#[path = "sweep/rules.rs"]
mod rules;

use fort_core::approval::StopScope;
use fort_core::runtime::{OpId, SandboxPhase as P};
use fort_reconciler::model::{DesiredAgent, Governance, ObservedAgent, Readiness};
use fort_reconciler::plan::{Action, AgentPlan, plan};
use fort_store::types::{AgentStatus as S, Desired, RestartMode, RestartRequest, RuntimeOp};
use support::*;

/// What the runtime shows. `External`: Ready on an ungoverned runtime (started outside Fort's
/// control); `Missing`: mapped but confirmed gone; `Absent`: no sandbox mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Seen {
    Phase(P),
    Missing,
    External,
    Absent,
}

pub(crate) const SEEN: [Seen; 12] = [
    Seen::Phase(P::Provisioning),
    Seen::Phase(P::Starting),
    Seen::Phase(P::Ready),
    Seen::Phase(P::Stopping),
    Seen::Phase(P::Stopped),
    Seen::Phase(P::Completed),
    Seen::Phase(P::Error),
    Seen::Phase(P::Deleting),
    Seen::Phase(P::Unknown),
    Seen::Missing,
    Seen::External,
    Seen::Absent,
];

pub(crate) const STATUSES: [S; 11] = [
    S::Pending,
    S::Creating,
    S::Running,
    S::Updating,
    S::Restarting,
    S::Stopping,
    S::Stopped,
    S::Deleting,
    S::Completed,
    S::Crashed,
    S::Failed,
];

pub(crate) const REQUESTS: [Option<RestartMode>; 3] = [
    None,
    Some(RestartMode::InPlace),
    Some(RestartMode::Recreate),
];

/// One unusual input; `None` for the plain case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Extra {
    None,
    Removed,
    GovernanceUnknown,
    ReadinessUnknown,
    OpenOp,
    DepsNotReady,
    Degraded,
    AdmissionRejected,
    ConfigurationPending,
    CrashLoop,
    RecreateLimit,
    Backoff,
    /// The workload exited 1 (under the default `on_failure`).
    ExitNonZero,
    /// The workload exited 1 under `restart: never`.
    NeverExitNonZero,
}

pub(crate) const EXTRAS: [Extra; 14] = [
    Extra::None,
    Extra::Removed,
    Extra::GovernanceUnknown,
    Extra::ReadinessUnknown,
    Extra::OpenOp,
    Extra::DepsNotReady,
    Extra::Degraded,
    Extra::AdmissionRejected,
    Extra::ConfigurationPending,
    Extra::CrashLoop,
    Extra::RecreateLimit,
    Extra::Backoff,
    Extra::ExitNonZero,
    Extra::NeverExitNonZero,
];

/// Late enough for every deadline (`ready_timeout`, the restart attempt's), and before the
/// backoff of `Extra::Backoff`.
pub(crate) const LATE: i64 = 10_000_000;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Case {
    pub(crate) status: S,
    pub(crate) seen: Seen,
    pub(crate) stop: bool,
    pub(crate) request: Option<RestartMode>,
    pub(crate) late: bool,
    /// An apply changed a static field since the sandbox was created (row 13).
    pub(crate) newer: bool,
    pub(crate) extra: Extra,
}

impl Case {
    pub(crate) fn plain(status: S, seen: Seen, stop: bool) -> Self {
        Self {
            status,
            seen,
            stop,
            request: None,
            late: false,
            newer: false,
            extra: Extra::None,
        }
    }

    pub(crate) fn now(self) -> i64 {
        if self.late { LATE } else { 1_000 }
    }
}

pub(crate) fn open_op(r: &fort_store::types::AgentRecord) -> RuntimeOp {
    use fort_store::types::{OpKind, OpState};
    RuntimeOp {
        id: OpId::from_random([4; 16]),
        org_id: r.org_id.clone(),
        kind: OpKind::CreateSandbox,
        agent_id: Some(r.agent.id),
        project_id: Some(r.agent.project_id),
        generation: r.generation,
        target: String::new(),
        payload_digest: [0; 32],
        state: OpState::Issued,
        attempts: 1,
        last_error: String::new(),
        created_at: at(0),
        updated_at: at(0),
    }
}

pub(crate) fn inputs(c: Case) -> (DesiredAgent, ObservedAgent) {
    let mut r = record(c.status, 1, hashes(if c.newer { 2 } else { 1 }, 1));
    if c.status == S::Failed {
        // A failed workload, or the last-known-good sandbox of a failed update.
        let exited = matches!(c.extra, Extra::ExitNonZero | Extra::NeverExitNonZero);
        let reason = if exited {
            "exited_with_error"
        } else {
            "policy_update_failed"
        };
        reason.clone_into(&mut r.status_reason);
    }
    r.restart_request = c.request.map(|mode| RestartRequest {
        mode,
        request_id: OpId::from_random([3; 16]),
    });
    let (_, mut o) = converged(hashes(1, 1));
    o.sandbox = Some(sandbox_row(&r, hashes(1, 1)));
    match c.seen {
        Seen::Phase(phase) => o.runtime = Some(runtime(phase)),
        Seen::Missing => o.runtime = None,
        Seen::External => o.governance = Governance::Ungoverned,
        Seen::Absent => (o.runtime, o.sandbox) = (None, None),
    }
    let limit = cfg().crash_loop_limit;
    let rt = o.runtime.as_mut();
    match c.extra {
        Extra::None => {}
        Extra::Removed => r.desired = Desired::Absent,
        Extra::GovernanceUnknown => o.governance = Governance::Unknown,
        Extra::ReadinessUnknown => o.readiness = Readiness::Unknown,
        Extra::OpenOp => o.open_op = Some(open_op(&r)),
        Extra::DepsNotReady => o.tools_ready = false,
        Extra::Degraded => o.extension_auth.degraded = true,
        Extra::AdmissionRejected
        | Extra::ConfigurationPending
        | Extra::CrashLoop
        | Extra::ExitNonZero
        | Extra::NeverExitNonZero => {
            if c.extra == Extra::NeverExitNonZero {
                r.spec_json = r.spec_json.replace("\"on_failure\"", "\"never\"");
            }
            if let Some(s) = rt {
                match c.extra {
                    Extra::ExitNonZero | Extra::NeverExitNonZero => s.exit_code = Some(1),
                    Extra::AdmissionRejected => s
                        .conditions
                        .push(condition("ConfigurationAdmission", "Rejected")),
                    Extra::ConfigurationPending => s
                        .conditions
                        .push(condition("ConfigurationReady", "ConfigurationPending")),
                    _ => s.restart_count = limit,
                }
            }
        }
        Extra::RecreateLimit => {
            r.failure_count = cfg().recreate_limit;
            r.failure_window_start = Some(at(c.now() - 1));
        }
        Extra::Backoff => r.next_attempt_at = Some(at(LATE * 2)),
    }
    let d = DesiredAgent::new(r, c.stop.then_some(StopScope::All), |_| None);
    (d, o)
}

pub(crate) fn run(c: Case) -> AgentPlan {
    let (d, o) = inputs(c);
    plan(&d, &o, at(c.now()), &cfg())
}

pub(crate) fn kind(a: &Action) -> String {
    match a {
        Action::Ledger { kind, .. } => (*kind).to_owned(),
        other => format!("{other:?}")
            .split([' ', '{', '('])
            .next()
            .unwrap_or("")
            .to_owned(),
    }
}

/// `"<next status or ->: <actions>"`.
pub(crate) fn outcome(p: &AgentPlan) -> String {
    let next = p
        .next
        .as_ref()
        .map_or("-".to_owned(), |n| format!("{:?}", n.status));
    let acts: Vec<String> = p.actions.iter().map(kind).collect();
    format!("{next}: {}", acts.join(" ")).trim_end().to_owned()
}

pub(crate) fn has(p: &AgentPlan, k: &str) -> bool {
    p.actions.iter().any(|a| kind(a) == k)
}

fn seen_name(s: Seen) -> String {
    match s {
        Seen::Phase(p) => format!("{p:?}"),
        other => format!("{other:?}"),
    }
}

/// One `expected` line: `<status> <seen> <stop|released> => <outcome>`.
fn line(c: Case) -> String {
    let stop = if c.stop { "stop" } else { "released" };
    format!(
        "{:?} {} {stop} => {}",
        c.status,
        seen_name(c.seen),
        outcome(&run(c))
    )
}

#[test]
fn state_sweep_table() {
    let want: Vec<&str> = expected::EXPECTED
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    let got: Vec<String> = [false, true]
        .into_iter()
        .flat_map(|stop| {
            STATUSES.into_iter().flat_map(move |status| {
                SEEN.into_iter()
                    .map(move |seen| line(Case::plain(status, seen, stop)))
            })
        })
        .collect();
    assert_eq!(got.len(), want.len(), "one line per case");
    for (g, w) in got.iter().zip(&want) {
        assert_eq!(g, w);
    }
}
