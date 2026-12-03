//! The common decision path and `DecisionUnit` construction (design/03 §3.3), generation
//! supersede and agent removal (§3.14, APR-016), and the background refusal writes that
//! supersede, rebase and the clock check fall back to when the store fails.

use std::sync::Arc;
use std::time::Duration;

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalState, Decision, GenerationListener, Grant, GrantKey,
    GrantScope, RefusalReason, StepUpVia,
};
use fort_core::notify::ApprovalEvent;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::stepup::{StepUpBinding, StepUpProof};
use fort_core::{AgentId, ApprovalId, Generation, GrantId, TimestampMs};
use fort_store::StoreError;
use fort_store::types::{DecideRow, DecisionUnit};
use tokio::sync::{OwnedMutexGuard, oneshot};

use crate::book::{
    ApprovalBook, BookError, DecideOutcome, DecisionInput, DeclinedIndex, GrantIndex,
    Ineligibility, PendingIndex, Publisher, new_ulid,
};
use crate::eligibility::Eligible;
use crate::model::{ApprovalStep, new_grant};
use crate::outbox::{decided_draft, grant_draft, recorded_draft};
use crate::quorum;
use crate::refuse::{forget_in, projects_of};

/// Builds a decision's unit at the decision time, which `commit_decision` reads from the clock
/// only once it holds the agent's barrier.
pub(crate) type BuildUnit =
    Box<dyn FnOnce(TimestampMs, &ApprovalsConfig) -> Result<DecisionUnit, BookError> + Send>;

/// A checked decision: its approval, how to build its unit once the decision time is known,
/// and the human decision checked again under the barrier (`None` for the probe).
pub(crate) struct Prepared {
    pub approval: Arc<Approval>,
    pub build: BuildUnit,
    pub human: Option<Human>,
}

/// A human decision: the proof whose principal is checked again, and what it decides.
pub(crate) struct Human {
    pub proof: StepUpProof,
    pub decision: Decision,
    pub scope: GrantScope,
}

/// What a decision's write task updates once the store answers.
struct Landing {
    pending: Arc<PendingIndex>,
    grants: Arc<GrantIndex>,
    declined: Arc<DeclinedIndex>,
    publisher: Publisher,
    cooldown: Duration,
    notify: bool,
}

impl ApprovalBook {
    /// Applies a decision after a completed step-up (design/03 §3.3). Checks 1–11 run in order
    /// and the first failure answers; then one `decide_and_grant` unit of work (APR-006), and
    /// the index changes only after it commits (APR-014). The decision is taken at the book's
    /// clock time; `input.now` is advisory.
    pub async fn decide(&self, input: DecisionInput) -> Result<DecideOutcome, BookError> {
        if !self.is_ready() {
            return Err(BookError::Internal);
        }
        let now = self.deps.clock.now();
        let a = self.pending_approval(input.approval_id).await?;
        if self.probe_project() == Some(a.project_id) {
            return Err(BookError::Ineligible(Ineligibility::ProbeOnly));
        }
        self.check_live(&a, now)?;
        check_binding(&a, &input)?;
        if input.scope == GrantScope::Run && !a.widen_allowed {
            return Err(BookError::Ineligible(Ineligibility::WidenNotAllowed));
        }
        if a.step_up == StepUpRequirement::Oidc && input.proof.via() != StepUpVia::Oidc {
            return Err(BookError::Ineligible(Ineligibility::NotHuman));
        }
        let eligible = self.check_decider(&a, &input.proof).await?;
        quorum::check_scope(&a, input.decision, input.scope, &eligible.decided)?;
        let human = Some(Human {
            proof: input.proof.clone(),
            decision: input.decision,
            scope: input.scope,
        });
        let build = human_unit(Arc::clone(&a), input, eligible);
        let p = Prepared {
            approval: a,
            build,
            human,
        };
        self.commit_decision(p).await
    }

    /// The pending approval `id` from the index, which mirrors the store once the book is ready.
    /// An approval the index lacks is not decidable: it is final, or a refusal (stop, rebase,
    /// clock, supersede) already took it out of memory and is still being written.
    pub(crate) async fn pending_approval(
        &self,
        id: ApprovalId,
    ) -> Result<Arc<Approval>, BookError> {
        if let Some(a) = self.pending.get(id) {
            return Ok(a);
        }
        Err(self.missing(id).await)
    }

    /// Why `id` is not in the index, for the caller's error.
    async fn missing(&self, id: ApprovalId) -> BookError {
        match self.deps.approval_repo.get(id).await {
            Ok(Some((a, _))) if a.state == ApprovalState::Pending => {
                BookError::NotPending(ApprovalState::Refused)
            }
            Ok(Some((a, _))) => BookError::NotPending(a.state),
            Ok(None) => BookError::Store(StoreError::NotFound),
            Err(e) => BookError::Store(e),
        }
    }

    /// Checks 2 and 3: unexpired and not stopped (the store re-checks both).
    pub(crate) fn check_live(&self, a: &Approval, now: TimestampMs) -> Result<(), BookError> {
        if now >= a.expires_at {
            return Err(BookError::Expired);
        }
        if self.stop_code(a.agent_id).is_some() {
            return Err(BookError::Stopped);
        }
        Ok(())
    }

    /// Writes the unit under the agent's open barrier and updates the indices once it commits.
    /// The write and the index update run in their own task, so a caller that goes away (an
    /// API client disconnecting) cannot leave a committed decision out of the index. Under the
    /// barrier the approval must still be indexed (a refusal that took it out meanwhile wins),
    /// and the decision time is read from the clock there, so time spent on eligibility lookups
    /// or waiting for the barrier cannot let an approval or challenge that expired meanwhile
    /// through: liveness is checked again, and the unit, grant and outbox are stamped with it.
    /// So is the deciding principal: still an active human with `approvals:decide` who made
    /// neither the agent's last policy change nor the opening apply (APR-002, APR-003). An
    /// approve that would reach the quorum lists the earlier approvers that no longer count,
    /// which the store voids in the same unit (APR-022, R116).
    pub(crate) async fn commit_decision(&self, p: Prepared) -> Result<DecideOutcome, BookError> {
        let Prepared {
            approval: a,
            build,
            human,
        } = p;
        let barrier = self.agent_barrier(a.agent_id).await;
        if self.pending.get(a.id).is_none() {
            drop(barrier);
            return Err(self.missing(a.id).await);
        }
        // Checks 7–11 again: the principal may have been disabled or unbound, or have made
        // the agent's last policy change (rule a binds a deny too), while this waited; another
        // approver may have fixed the scope.
        let mut void = Vec::new();
        if let Some(h) = &human {
            let eligible = self.check_decider(&a, &h.proof).await?;
            quorum::check_scope(&a, h.decision, h.scope, &eligible.decided)?;
            void = self
                .stale_approvers(&a, h.decision, &eligible.decided)
                .await?;
        }
        // Read after the last lookup, so nothing between this and the store can outlast it.
        let now = self.deps.clock.now();
        self.check_live(&a, now)?;
        let mut unit = build(now, &self.deps.config)?;
        unit.void = void;
        let land = Landing {
            pending: Arc::clone(&self.pending),
            grants: Arc::clone(&self.grants),
            declined: Arc::clone(&self.declined),
            publisher: self.publisher.clone(),
            cooldown: self.deps.config.declined_cooldown.get(),
            notify: self.probe_project() != Some(a.project_id),
        };
        let repo = Arc::clone(&self.deps.approval_repo);
        let (answer, answered) = oneshot::channel();
        tokio::spawn(async move {
            let row = repo.decide_and_grant(&unit).await;
            let (out, event) = match row {
                Ok(row) => land.apply(&a, &unit, row),
                Err(e) => (Err(e.into()), None),
            };
            drop(barrier);
            // Answer first: the notifier never delays the decision's caller.
            let _ = answer.send(out);
            if let Some(ev) = event {
                land.publisher.publish(ev, land.notify);
            }
        });
        answered.await.map_err(|_| BookError::Internal)?
    }

    /// Refuses pending approvals and revokes grants of generations before `new_gen` (APR-016):
    /// out of memory first (fail closed, as the stop), then `refuse_for_agent` in one unit of
    /// work with its outbox rows, under the agent's barrier.
    pub async fn supersede(
        &self,
        agent: AgentId,
        new_gen: Generation,
        now: TimestampMs,
    ) -> Result<(), BookError> {
        self.refuse_agent(agent, Some(new_gen), RefusalReason::Superseded, now)
            .await
    }

    /// Refuses and revokes everything of an agent removed from the bundle (RTM-004).
    pub async fn remove_agent(&self, agent: AgentId, now: TimestampMs) -> Result<(), BookError> {
        self.refuse_agent(agent, None, RefusalReason::AgentRemoved, now)
            .await
    }

    async fn refuse_agent(
        &self,
        agent: AgentId,
        before: Option<Generation>,
        reason: RefusalReason,
        now: TimestampMs,
    ) -> Result<(), BookError> {
        // The write task stamps each attempt with the clock; `now` is the caller's view.
        let _ = now;
        let barrier = self.agent_barrier(agent).await;
        let projects = projects_of(&self.forget_agent(agent, before));
        drop(barrier);
        // Its own task (it takes the barrier again for the write), so a caller that goes away
        // cannot drop it; this answers with the first attempt, retries continue until it lands.
        let first = self.agent_refusal(agent, before, reason, projects).spawn();
        match first.await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(e.into()),
            Err(_) => Err(BookError::Internal),
        }
    }

    /// Takes the agent's pending approvals and grants of generations before `before` (all when
    /// `None`) out of the index; returns the approvals.
    fn forget_agent(&self, agent: AgentId, before: Option<Generation>) -> Vec<Arc<Approval>> {
        forget_in(&self.pending, &self.grants, agent, before)
    }

    /// Every agent that has an active grant or a slot in the pending index, which includes
    /// any whose first open is in flight.
    pub(crate) fn known_agents(&self) -> Vec<AgentId> {
        let granted = self.grants.snapshot().into_iter().map(|(k, _)| k.agent_id);
        self.pending.agents().into_iter().chain(granted).collect()
    }

    /// The open barriers of `agents`, taken in ascending id order (the order every holder of
    /// more than one barrier uses, so they cannot deadlock).
    pub(crate) async fn agent_barriers(
        &self,
        mut agents: Vec<AgentId>,
    ) -> Vec<OwnedMutexGuard<()>> {
        agents.sort_unstable();
        agents.dedup();
        let mut held = Vec::with_capacity(agents.len());
        for agent in agents {
            held.push(self.agent_barrier(agent).await);
        }
        held
    }
}

impl Landing {
    /// The store's answer applied to the indices; the event to publish once answered.
    fn apply(
        &self,
        a: &Approval,
        unit: &DecisionUnit,
        row: DecideRow,
    ) -> (Result<DecideOutcome, BookError>, Option<ApprovalEvent>) {
        let out = match row {
            DecideRow::Approved { grant } => {
                let Some(g) = unit.grant.as_ref().filter(|g| g.id == grant) else {
                    return (Err(BookError::Internal), None);
                };
                self.pending
                    .settle(a.id, ApprovalStep::Approve { quorum_met: true });
                self.grants.insert(g, a);
                DecideOutcome::Approved { grant }
            }
            DecideRow::Denied => {
                self.pending.settle(a.id, ApprovalStep::Deny);
                self.declined
                    .insert(key_of(a), a.id, unit.now, self.cooldown);
                DecideOutcome::Denied
            }
            // Below the quorum: the approval stays pending, with no grant (APR-023).
            DecideRow::Recorded { have, need } => DecideOutcome::Recorded { have, need },
            refused => return (Err(self.refusal(a.id, refused)), None),
        };
        let mut decided = a.clone();
        decided.state = match out {
            DecideOutcome::Approved { .. } => ApprovalState::Approved,
            DecideOutcome::Denied => ApprovalState::Denied,
            DecideOutcome::Recorded { .. } => ApprovalState::Pending,
        };
        if decided.state != ApprovalState::Pending {
            decided.decided_at = Some(unit.now);
        }
        let ev = ApprovalEvent::Decided {
            approval: Arc::new(decided),
            decided_by: unit.decided_by.clone(),
            via: unit.via,
            decision: unit.decision,
            scope: unit.scope,
        };
        (Ok(out), Some(ev))
    }

    /// The error a refused unit maps to (design/03 §3.3); nothing was written.
    fn refusal(&self, id: ApprovalId, row: DecideRow) -> BookError {
        match row {
            DecideRow::NotPending(state) => {
                // The index disagrees with the store: drop the stale entry (fail closed).
                self.pending.settle(id, ApprovalStep::Refuse);
                BookError::NotPending(state)
            }
            DecideRow::Expired => BookError::Expired,
            DecideRow::Stopped => BookError::Stopped,
            DecideRow::AlreadyDecided => BookError::Ineligible(Ineligibility::AlreadyDecided),
            DecideRow::ChallengeMismatch | DecideRow::CredentialChanged => {
                BookError::BindingMismatch
            }
            DecideRow::NotProbe => BookError::Ineligible(Ineligibility::NotProbe),
            DecideRow::ProbeOnly => BookError::Ineligible(Ineligibility::ProbeOnly),
            DecideRow::PolicyApplyMoved => BookError::Ineligible(Ineligibility::AppliedBundle),
            DecideRow::ScopeMismatch => BookError::Ineligible(Ineligibility::ScopeMismatch),
            DecideRow::Approved { .. } | DecideRow::Denied | DecideRow::Recorded { .. } => {
                BookError::Internal
            }
        }
    }
}

/// The unit of a human decision, built at the decision time `commit_decision` reads.
pub(crate) fn human_unit(
    approval: Arc<Approval>,
    input: DecisionInput,
    eligible: Eligible,
) -> BuildUnit {
    Box::new(move |now, cfg| {
        let a = &approval;
        let rec = ApprovalDecisionRecord::human(
            a,
            &input.proof,
            input.decision,
            input.scope,
            input.comment.clone(),
            now,
        )
        // Proof and binding were checked above; what is left is a comment over 512
        // characters or a deny of scope `run`, which the API refuses before a step-up starts.
        .map_err(|_| BookError::Internal)?;
        let grant = match input.decision {
            Decision::Approve => Some(grant_at(a, input.scope, now, cfg)?),
            Decision::Deny => None,
        };
        let proof = Some(&input.proof);
        let mut outbox = vec![decided_draft(
            a,
            eligible.engine_id,
            &rec,
            proof,
            grant.as_ref(),
        )?];
        if let Some(g) = &grant {
            outbox.push(grant_draft(a, &rec, proof, g)?);
            // Written instead of the two above when the approve stays below the quorum; the
            // store keeps the drafts that match its answer (R112).
            outbox.push(recorded_draft(a, &rec, &input.proof)?);
        }
        Ok(DecisionUnit {
            local_credential_epoch: rec.local_credential_epoch,
            approval_id: a.id,
            decided_by: rec.decided_by,
            principal_id: rec.principal_id,
            via: rec.via,
            step_up_ref: rec.step_up_ref,
            decision: rec.decision,
            scope: rec.scope,
            comment: rec.comment,
            challenge_id: input.proof.challenge,
            binding_digest: input.proof.challenge.map(|_| input.expected),
            grant,
            expected_policy_apply: eligible.expected_policy_apply,
            void: vec![],
            outbox,
            now,
        })
    })
}

/// The grant an approve of `a` with `scope` creates at `now`; `run` needs `widen_allowed`.
pub(crate) fn grant_at(
    a: &Approval,
    scope: GrantScope,
    now: TimestampMs,
    cfg: &ApprovalsConfig,
) -> Result<Grant, BookError> {
    let id = GrantId::from_ulid(new_ulid(now));
    new_grant(a, scope, id, now, cfg).ok_or(BookError::Ineligible(Ineligibility::WidenNotAllowed))
}

/// Check 4 (APR-011): the step-up is bound to this approval, call, decision, scope and
/// principal, and the caller's expected digest is that same binding.
fn check_binding(a: &Approval, input: &DecisionInput) -> Result<(), BookError> {
    let proof = &input.proof;
    let binding = StepUpBinding {
        approval_id: a.id,
        grant_hash: a.grant_hash,
        decision: input.decision,
        grant_scope: input.scope,
        principal: proof.principal,
    }
    .digest();
    let oidc_has_challenge = proof.via() != StepUpVia::Oidc || proof.challenge.is_some();
    if proof.is_consistent()
        && oidc_has_challenge
        && proof.binding_digest == binding
        && input.expected == binding
    {
        Ok(())
    } else {
        Err(BookError::BindingMismatch)
    }
}

fn key_of(a: &Approval) -> GrantKey {
    GrantKey {
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
    }
}

/// The reconciler's executor reports generation changes here (design/03 §3.14): the older
/// generations' approvals and grants leave the index at once, and `refuse_for_agent` runs in
/// the background (`AgentRefusal`), since this callback cannot wait.
impl GenerationListener for ApprovalBook {
    fn superseded(&self, agent: AgentId, old: Generation) {
        let Some(new_gen) = old.next() else {
            return;
        };
        let reason = RefusalReason::Superseded;
        let projects = projects_of(&self.forget_agent(agent, Some(new_gen)));
        // Nobody waits on it here; it retries until the store has it.
        drop(
            self.agent_refusal(agent, Some(new_gen), reason, projects)
                .spawn(),
        );
    }
}

#[cfg(test)]
#[path = "decide_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "race_tests.rs"]
mod race_tests;
