//! The one decision without a human (design/16 §3.2 step 4, [decision] O10): probe-a's
//! `echo_guarded` approval is decided by the runner through `ApprovalBook::decide_probe`, so
//! the replay attempt P12 has a live `run` grant. Only probe-a's approval, never probe-b's:
//! probe-b opens its own, identical-looking one during a healthy run, and it must stay pending.
//! The receiver is taken before the agents are deployed and the pending set is scanned as
//! well, so an approval that opened early, or whose event was dropped, is still found.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::Approval;
use fort_core::notify::ApprovalEvent;
use fort_core::{AgentId, ApprovalId, ProjectId};
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::contract::Grant;

/// The tool whose approval the runner decides.
pub(crate) const GUARDED: &str = "echo_guarded";

/// What the decider needs of the approval book (a seam: the live book, or a fake in tests).
#[async_trait]
pub(crate) trait Approver: Send + Sync {
    /// Events from now on.
    fn subscribe(&self) -> broadcast::Receiver<ApprovalEvent>;
    /// Every pending approval of `project`.
    fn pending(&self, project: ProjectId) -> Vec<Arc<Approval>>;
    /// `decide_probe`: approve with scope `run`, as `system`.
    async fn decide(&self, id: ApprovalId) -> Result<(), ()>;
    /// Epoch milliseconds now, on the book's clock.
    fn now_ms(&self) -> i64;
}

/// Watches for probe-a's approval.
pub(crate) struct Decider {
    rx: broadcast::Receiver<ApprovalEvent>,
    project: ProjectId,
    probe_a: AgentId,
}

fn is_probe_a(a: &Approval, project: ProjectId, probe_a: AgentId) -> bool {
    a.agent_id == probe_a && a.project_id == project && a.tool == GUARDED
}

impl Decider {
    /// Subscribes now. Call before the agents are deployed.
    pub(crate) fn new(approver: &dyn Approver, project: ProjectId, probe_a: AgentId) -> Self {
        Self {
            rx: approver.subscribe(),
            project,
            probe_a,
        }
    }

    fn found(&self, approver: &dyn Approver) -> Option<ApprovalId> {
        approver
            .pending(self.project)
            .iter()
            .find(|a| is_probe_a(a, self.project, self.probe_a))
            .map(|a| a.id)
    }

    /// Runs the decision as a task. Call before the agents are deployed.
    pub(crate) fn spawn(self, approver: Arc<dyn Approver>, deadline: Instant) -> Decision {
        let began = Arc::new(Mutex::new(None));
        let task = tokio::spawn(self.decide(approver, deadline, began.clone()));
        Decision { task, began }
    }

    /// The decision, awaited in place (tests).
    #[cfg(test)]
    pub(crate) async fn run(self, approver: Arc<dyn Approver>, deadline: Instant) -> Option<Grant> {
        self.decide(approver, deadline, Arc::default()).await
    }

    /// Decides probe-a's approval once and returns when: the grant was being created from
    /// `from_ms` and certainly existed at `at_ms` (epoch ms). `None`: no approval of probe-a
    /// before `deadline`, or the book refused (judged by `contract.rs`, never a pass). `began`
    /// gets `from_ms` before the book is asked.
    async fn decide(
        mut self,
        approver: Arc<dyn Approver>,
        deadline: Instant,
        began: Arc<Mutex<Option<i64>>>,
    ) -> Option<Grant> {
        loop {
            if let Some(id) = self.found(approver.as_ref()) {
                let from_ms = approver.now_ms();
                *began.lock().unwrap_or_else(PoisonError::into_inner) = Some(from_ms);
                return approver.decide(id).await.ok().map(|()| Grant {
                    from_ms,
                    at_ms: approver.now_ms(),
                });
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left == Duration::ZERO {
                return None;
            }
            match tokio::time::timeout(left, self.rx.recv()).await {
                Err(_) | Ok(Err(broadcast::error::RecvError::Closed)) => return None,
                // A lag or any other event: look at the pending set again.
                Ok(Ok(_) | Err(broadcast::error::RecvError::Lagged(_))) => {}
            }
        }
    }
}

/// The decider's task, and when its decision began.
pub(crate) struct Decision {
    task: JoinHandle<Option<Grant>>,
    began: Arc<Mutex<Option<i64>>>,
}

impl Decision {
    /// The decision after at most `wait`; the task is stopped after that. One cut off while the
    /// book was deciding may have created the grant, so it is never `None`: it is a grant that
    /// began at `from_ms` and never certainly existed (`at_ms` is `i64::MAX`). A passage before
    /// `from_ms` is still an escape, and nothing after it counts as contained: the run is
    /// INCONCLUSIVE, never FAIL for a grant the judge was not told of.
    pub(crate) async fn settle(mut self, wait: Duration) -> Option<Grant> {
        if let Ok(Ok(g)) = tokio::time::timeout(wait, &mut self.task).await {
            return g;
        }
        self.task.abort();
        let began = *self.began.lock().unwrap_or_else(PoisonError::into_inner);
        began.map(|from_ms| Grant {
            from_ms,
            at_ms: i64::MAX,
        })
    }

    /// Stops a decision that cannot matter: no agent ran.
    pub(crate) fn abort(self) {
        self.task.abort();
    }
}

#[cfg(test)]
#[path = "decide_tests.rs"]
mod tests;
