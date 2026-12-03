//! Several passes against a small runtime model: Stop stops, Start starts, Delete removes,
//! `CreateAgent` creates a Ready sandbox with the policy loaded, and a deleting sandbox is gone
//! by the next pass. Any other phase stays as it is until an action changes it.

use std::time::Duration;

use fort_core::approval::StopScope;
use fort_core::runtime::{PolicyLoadStatus, SandboxPhase as P};
use fort_reconciler::model::{DesiredAgent, ObservedAgent};
use fort_reconciler::plan::{Action, AgentPlan, plan};
use fort_store::types::{AgentRecord, AgentStatus as S};

use super::support::{at, cfg, policy, runtime, sandbox_row};
use super::{Case, SEEN, STATUSES, Seen, has, inputs, outcome};

struct World {
    r: AgentRecord,
    o: ObservedAgent,
    stop: bool,
    now: i64,
}

impl World {
    fn new(status: S, seen: Seen) -> Self {
        let (d, o) = inputs(Case::plain(status, seen, false));
        Self {
            r: d.record,
            o,
            stop: false,
            now: 1_000,
        }
    }

    fn phase(&self) -> Option<P> {
        self.o.runtime.as_ref().map(|s| s.phase)
    }

    fn set_phase(&mut self, phase: P) {
        if let Some(s) = self.o.runtime.as_mut() {
            s.phase = phase;
        }
    }

    /// One pass, then `step` later.
    fn pass(&mut self, step: Duration) -> AgentPlan {
        if self.phase() == Some(P::Deleting) {
            (self.o.sandbox, self.o.runtime) = (None, None);
        }
        let d = DesiredAgent::new(self.r.clone(), self.stop.then_some(StopScope::All), |_| {
            None
        });
        let p = plan(&d, &self.o, at(self.now), &cfg());
        if let Some(n) = &p.next {
            let r = &mut self.r;
            r.status = n.status;
            n.reason.clone_into(&mut r.status_reason);
            r.failure_count = n.failure_count;
            r.failure_window_start = n.failure_window_start;
            r.next_attempt_at = n.next_attempt_at;
            r.last_restart_count = n.last_restart_count;
            r.updated_at = at(self.now);
            if n.restart_consumed {
                r.restart_request = None;
            }
        }
        for a in &p.actions {
            match a {
                Action::Stop => self.set_phase(P::Stopped),
                Action::Start => self.set_phase(P::Ready),
                Action::Delete => (self.o.sandbox, self.o.runtime) = (None, None),
                Action::CreateAgent { generation } => {
                    self.r.generation = Some(*generation);
                    let mut sbx = sandbox_row(&self.r, self.r.hashes);
                    sbx.created_at = at(self.now);
                    self.o.sandbox = Some(sbx);
                    self.o.runtime = Some(runtime(P::Ready));
                    self.o.policy = Some(policy(PolicyLoadStatus::Loaded));
                }
                _ => {}
            }
        }
        let ms = i64::try_from(step.as_millis()).unwrap();
        self.now = self.now.saturating_add(ms);
        p
    }

    fn settled(&self) -> bool {
        match self.r.status {
            S::Running => self.phase() == Some(P::Ready),
            S::Completed | S::Crashed | S::Failed => true,
            _ => false,
        }
    }
}

const SECOND: Duration = Duration::from_secs(1);

/// A stop, held for an hour, then released: nothing starts while it holds, the sandbox ends
/// stopped, and the release restarts it in place with its generation and failure count unchanged
/// (STP-008), from wherever the stop found it. A `pending` agent's leftover sandbox is replaced
/// instead (rows 2–3), and a `failed` agent's last-known-good one runs again (row 12).
#[test]
fn state_stop_then_release() {
    let cases = [
        (S::Running, P::Ready, S::Running, 0),
        (S::Restarting, P::Starting, S::Running, 0),
        (S::Creating, P::Provisioning, S::Running, 0),
        (S::Creating, P::Ready, S::Running, 0),
        (S::Stopped, P::Ready, S::Running, 0),
        (S::Failed, P::Ready, S::Failed, 0),
        (S::Pending, P::Ready, S::Running, 1),
    ];
    for (status, phase, end, generations) in cases {
        let mut w = World::new(status, Seen::Phase(phase));
        let generation = w.r.generation;
        let failures = w.r.failure_count;
        w.stop = true;
        for _ in 0..4 {
            let p = w.pass(SECOND);
            let starts = has(&p, "Start") || has(&p, "CreateAgent");
            assert!(!starts, "{status:?}/{phase:?}: {}", outcome(&p));
        }
        assert_eq!(w.phase(), Some(P::Stopped), "{status:?}/{phase:?}: stopped");
        w.now += 3_600_000;
        w.stop = false;
        for _ in 0..8 {
            w.pass(SECOND);
        }
        let label = format!("{status:?}/{phase:?} -> {:?}/{:?}", w.r.status, w.phase());
        assert_eq!((w.r.status, w.phase()), (end, Some(P::Ready)), "{label}");
        let g = |x: Option<fort_core::Generation>| x.map_or(0, fort_core::Generation::get);
        assert_eq!(g(w.r.generation), g(generation) + generations, "{label}");
        assert_eq!(w.r.failure_count, failures, "{label}: a stop is no failure");
    }
}

/// A backoff a stop interrupted still applies after the release (§3.7).
#[test]
fn state_backoff_survives_a_stop() {
    let mut w = World::new(S::Pending, Seen::Absent);
    w.r.next_attempt_at = Some(at(61_000));
    w.stop = true;
    w.pass(SECOND);
    assert_eq!(w.r.status, S::Stopped);
    w.stop = false;
    for _ in 0..5 {
        let p = w.pass(SECOND);
        assert!(
            !has(&p, "CreateAgent"),
            "{}: within the backoff",
            outcome(&p)
        );
    }
    w.now = 62_000;
    w.pass(SECOND);
    assert_eq!(w.r.status, S::Creating, "after it");
}

/// Every state has an exit (§3.5): with no stop, each status and phase reaches running and
/// Ready, `completed`, or an operator-gated status, as passes go by past every deadline.
/// `Unknown` is held (no observation is no reason to replace a sandbox), and an ungoverned
/// runtime holds everything (row 29).
#[test]
fn state_every_state_settles() {
    let step = cfg().ready_timeout + SECOND;
    for status in STATUSES {
        for seen in SEEN {
            if matches!(seen, Seen::Phase(P::Unknown) | Seen::External) {
                continue;
            }
            let mut w = World::new(status, seen);
            let mut trail = Vec::new();
            for _ in 0..40 {
                if w.settled() {
                    break;
                }
                let p = w.pass(step);
                trail.push(format!("{:?} {}", w.r.status, outcome(&p)));
            }
            assert!(w.settled(), "{status:?}/{seen:?} never settles: {trail:?}");
        }
    }
}
