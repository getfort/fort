//! Refusal writes the book falls back to when the store fails: supersede and agent removal
//! (`refuse_for_agent`), rebase and clock regression (`refuse_and_revoke`). Memory already
//! refuses everything listed; these get the store there, retried once a second until it
//! succeeds, and announce what the store refused.

use std::sync::Arc;
use std::time::Duration;

use fort_core::approval::{Approval, RefusalReason};
use fort_core::notify::ApprovalEvent;
use fort_core::{AgentId, ApprovalId, Generation, GrantId, OrgId, ProjectId, TimestampMs};
use fort_store::StoreError;
use fort_store::repos::ApprovalRepo;
use fort_store::types::ApprovalFilter;

use tokio::sync::oneshot;

use crate::book::{ApprovalBook, GrantIndex, PendingIndex, Publisher};

impl ApprovalBook {
    /// Start-up: pending approvals without an opening apply (opened before schema version 2)
    /// cannot be checked against APR-003 rule (b), so nobody could decide them; refuse them
    /// (`policy_changed`) so the agent's retry opens a fresh, decidable approval. Returns how
    /// many left the index.
    pub(crate) async fn refuse_legacy(&self, now: TimestampMs) -> u32 {
        let all = ApprovalFilter {
            org: OrgId::default(),
            project: None,
            agent: None,
            state: None,
        };
        let legacy: Vec<Arc<Approval>> = self
            .pending
            .snapshot(&all)
            .into_iter()
            .filter(|a| a.opening_apply.is_none())
            .collect();
        if legacy.is_empty() {
            return 0;
        }
        for a in &legacy {
            self.pending.refuse(a.id);
        }
        let reason = RefusalReason::PolicyChanged;
        self.refusal(&legacy, Vec::new(), reason, now).write().await;
        u32::try_from(legacy.len()).unwrap_or(u32::MAX)
    }

    /// The `refuse_and_revoke` of `approvals` and `grants` that memory already refused.
    pub(crate) fn refusal(
        &self,
        approvals: &[Arc<Approval>],
        grants: Vec<GrantId>,
        reason: RefusalReason,
        now: TimestampMs,
    ) -> Refusal {
        Refusal {
            repo: Arc::clone(&self.deps.approval_repo),
            pending: Arc::clone(&self.pending),
            publisher: self.publisher.clone(),
            approvals: projects_of(approvals),
            grants,
            reason,
            probe: self.probe_project(),
            now,
        }
    }

    /// The background `refuse_for_agent` of what memory already refused.
    pub(crate) fn agent_refusal(
        &self,
        agent: AgentId,
        before: Option<Generation>,
        reason: RefusalReason,
        projects: Vec<(ApprovalId, ProjectId)>,
    ) -> AgentRefusal {
        AgentRefusal {
            agent,
            before,
            reason,
            projects,
            lock: self.agent_lock(agent),
            pending: Arc::clone(&self.pending),
            grants: Arc::clone(&self.grants),
            repo: Arc::clone(&self.deps.approval_repo),
            publisher: self.publisher.clone(),
            clock: Arc::clone(&self.deps.clock),
            probe: self.probe_project(),
        }
    }
}

/// Background refusal writes log at `error` every this many failed attempts (one a second).
const LOUD_EVERY: u32 = 30;
/// How long a rebase or clock refusal waits for its first write, under the agents' barriers,
/// before handing it to the background retry.
const FIRST_WRITE: Duration = Duration::from_secs(2);

/// [`ApprovalBook::forget_agent`] on the indices alone, for tasks that hold them.
pub(crate) fn forget_in(
    pending: &PendingIndex,
    grants: &GrantIndex,
    agent: AgentId,
    before: Option<Generation>,
) -> Vec<Arc<Approval>> {
    let filter = ApprovalFilter {
        org: OrgId::default(),
        project: None,
        agent: Some(agent),
        state: None,
    };
    let stale: Vec<Arc<Approval>> = pending
        .snapshot(&filter)
        .into_iter()
        .filter(|a| before.is_none_or(|g| a.generation < g))
        .collect();
    for a in &stale {
        pending.refuse(a.id);
    }
    grants.remove_agent(agent, before);
    stale
}

/// Each approval's project, for the notifier's probe skip.
pub(crate) fn projects_of(approvals: &[Arc<Approval>]) -> Vec<(ApprovalId, ProjectId)> {
    approvals.iter().map(|a| (a.id, a.project_id)).collect()
}

/// `Refused` for every approval the store refused (the notifier skips the probe project).
pub(crate) fn announce(
    publisher: &Publisher,
    known: &[(ApprovalId, ProjectId)],
    refused: &[ApprovalId],
    reason: RefusalReason,
    probe: Option<ProjectId>,
) {
    for id in refused {
        let project = known.iter().find(|(a, _)| a == id).map(|(_, p)| *p);
        let notify = project.is_none_or(|p| probe != Some(p));
        publisher.publish(ApprovalEvent::Refused { id: *id, reason }, notify);
    }
}

/// A `refuse_for_agent` written in the background, under the agent's barrier, once a second
/// until it succeeds. Each attempt forgets the generations again first, so an open or decision
/// that landed in the index meanwhile leaves it too.
pub(crate) struct AgentRefusal {
    agent: AgentId,
    before: Option<Generation>,
    reason: RefusalReason,
    projects: Vec<(ApprovalId, ProjectId)>,
    lock: Arc<tokio::sync::Mutex<()>>,
    pending: Arc<PendingIndex>,
    grants: Arc<GrantIndex>,
    repo: Arc<dyn ApprovalRepo>,
    publisher: Publisher,
    clock: Arc<dyn fort_core::Clock>,
    probe: Option<ProjectId>,
}

impl AgentRefusal {
    /// Starts the writes; the receiver gets the first attempt's result. Runs on its own, so a
    /// caller that goes away cannot drop it.
    pub(crate) fn spawn(mut self) -> oneshot::Receiver<Result<(), StoreError>> {
        let (first, tried) = oneshot::channel();
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            let agent = self.agent;
            tracing::error!(%agent, "refusal outside a runtime: store rows left to the rebuild");
            return tried;
        };
        rt.spawn(async move {
            let mut first = Some(first);
            let mut attempt = 0u32;
            loop {
                let barrier = Arc::clone(&self.lock).lock_owned().await;
                let late = forget_in(&self.pending, &self.grants, self.agent, self.before);
                self.projects.extend(projects_of(&late));
                let now = self.clock.now();
                let written = self
                    .repo
                    .refuse_for_agent(self.agent, self.before, self.reason, now)
                    .await;
                drop(barrier);
                if let Some(tx) = first.take() {
                    let _ = tx.send(written.as_ref().map(|_| ()).map_err(Clone::clone));
                }
                match written {
                    Ok(ids) => {
                        self.pending
                            .refused(self.projects.iter().map(|(id, _)| *id));
                        let (p, r) = (&self.projects, self.reason);
                        return announce(&self.publisher, p, &ids, r, self.probe);
                    }
                    Err(e) => attempt = complain(attempt, &e, self.reason),
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        tried
    }
}

/// Logs one failed background write (at `error` every [`LOUD_EVERY`] attempts); returns the
/// attempt count.
pub(crate) fn complain(attempt: u32, e: &StoreError, reason: RefusalReason) -> u32 {
    let attempt = attempt.saturating_add(1);
    if attempt.is_multiple_of(LOUD_EVERY) {
        still_failing(attempt, e, reason);
    } else {
        retrying(attempt, e, reason);
    }
    attempt
}

fn still_failing(attempt: u32, e: &StoreError, reason: RefusalReason) {
    tracing::error!(attempt, error = %e, %reason, "refusal still not persisted");
}

fn retrying(attempt: u32, e: &StoreError, reason: RefusalReason) {
    tracing::warn!(attempt, error = %e, %reason, "refusal not persisted yet; retrying");
}

/// What a `refuse_and_revoke` writes and announces (rebase and clock regression).
pub(crate) struct Refusal {
    pub repo: Arc<dyn ApprovalRepo>,
    pub pending: Arc<PendingIndex>,
    pub publisher: Publisher,
    pub approvals: Vec<(ApprovalId, ProjectId)>,
    pub grants: Vec<GrantId>,
    pub reason: RefusalReason,
    pub probe: Option<ProjectId>,
    pub now: TimestampMs,
}

impl Refusal {
    /// Writes it in its own task, which retries once a second until the store has it (memory
    /// already refuses everything listed), so a caller that goes away (a cancelled rebase or
    /// sweep) cannot drop it. Waits for the first attempt at most [`FIRST_WRITE`]: callers hold
    /// barriers, and a hanging store must not keep every open waiting. Announces what the store
    /// refused.
    pub(crate) async fn write(self) {
        let Ok(rt) = tokio::runtime::Handle::try_current() else {
            tracing::error!("refusal outside a runtime: store rows left to the rebuild");
            return;
        };
        let (first, tried) = oneshot::channel();
        rt.spawn(async move {
            let mut first = Some(first);
            let mut attempt = 0u32;
            loop {
                let written = self.attempt().await;
                if let Some(tx) = first.take() {
                    let _ = tx.send(());
                }
                match written {
                    Ok(()) => return,
                    Err(e) => attempt = complain(attempt, &e, self.reason),
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
        let _ = tokio::time::timeout(FIRST_WRITE, tried).await;
    }

    async fn attempt(&self) -> Result<(), StoreError> {
        let ids: Vec<ApprovalId> = self.approvals.iter().map(|(id, _)| *id).collect();
        let (refused, _) = self
            .repo
            .refuse_and_revoke(&ids, &self.grants, self.reason, self.now)
            .await?;
        // Committed: refused, or already final (and so never indexed again).
        self.pending.refused(ids);
        announce(
            &self.publisher,
            &self.approvals,
            &refused,
            self.reason,
            self.probe,
        );
        Ok(())
    }
}
