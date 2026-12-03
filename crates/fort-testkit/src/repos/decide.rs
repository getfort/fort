//! `ApprovalRepo::decide_and_grant` (APR-006): every check of the trait's doc, in its order,
//! before anything is written, and the quorum rules of design/03 §3.15 (R111, R112, R116).

use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalState, ChallengeState, Decision, Grant, GrantScope,
    GrantState, MAX_COMMENT_CHARS, StepUpVia,
};
use fort_core::ledger::payload::{ApprovalDecisionVoided, EntryBody, EntryKind};
use fort_core::ledger::{Actor, LedgerDraft, StreamRef};
use fort_core::runtime::ApplyId;
use fort_core::{ActorRef, AgentId};
use fort_store::StoreError;
use fort_store::types::{DecideRow, DecisionUnit};

use super::State;

/// A grant as a decision creates it: active, every use left, a `once` grant used at most once
/// (APR-004, APR-015), expiring after it was created. The `grants` CHECKs and the M05c
/// derivation rule; the fake refuses the rest so a book that builds a wrong grant fails here.
fn fresh(g: &Grant) -> bool {
    g.state == GrantState::Active
        && g.max_uses >= 1
        && g.remaining_uses == g.max_uses
        && (g.scope != GrantScope::Once || g.max_uses == 1)
        && g.expires_at > g.created_at
}

/// Rule 1: the unit agrees with itself and with the approval row.
fn check_unit(a: &Approval, u: &DecisionUnit) -> Result<(), StoreError> {
    if u.challenge_id.is_some() != u.binding_digest.is_some() {
        return Err(StoreError::Constraint("decision_binding_digest"));
    }
    if matches!(u.via, StepUpVia::Oidc | StepUpVia::LocalPassword) != u.challenge_id.is_some() {
        return Err(StoreError::Constraint("decision_via_challenge"));
    }
    let actor_ok = match (u.via, u.principal_id) {
        (StepUpVia::Probe, None) => u.decided_by == ActorRef::system(),
        (StepUpVia::Probe, Some(_)) | (_, None) => false,
        (_, Some(p)) => u.decided_by == ActorRef::principal(p),
    };
    if !actor_ok {
        return Err(StoreError::Constraint("decision_actor"));
    }
    let grant_ok = match (u.decision, &u.grant) {
        (Decision::Approve, Some(g)) => {
            g.approval_id == a.id
                && g.agent_id == a.agent_id
                && g.generation == a.generation
                && g.grant_hash == a.grant_hash
                && g.scope == u.scope
        }
        (Decision::Deny, None) => true,
        _ => false,
    };
    if !grant_ok {
        return Err(StoreError::Constraint("decision_grant"));
    }
    // `void` lists earlier approvers of an approve: never the decider, never twice.
    let mut listed: Vec<_> = u.void.iter().map(|(p, _)| *p).collect();
    listed.sort_unstable();
    listed.dedup();
    let void_ok = u.void.is_empty()
        || (u.decision == Decision::Approve
            && listed.len() == u.void.len()
            && u.principal_id.is_none_or(|me| !listed.contains(&me)));
    if void_ok {
        Ok(())
    } else {
        Err(StoreError::Constraint("decision_void"))
    }
}

/// R112, LED-006: below the quorum only `approval_decision_recorded`; otherwise every other
/// draft, `grant_created` only with its grant. The store's voided facts follow; one the unit
/// supplies is never written (R116).
fn written(u: &DecisionUnit, row: DecideRow) -> impl Iterator<Item = LedgerDraft> + '_ {
    let granted = matches!(row, DecideRow::Approved { .. });
    let recorded = matches!(row, DecideRow::Recorded { .. });
    u.outbox
        .iter()
        .filter(move |d| match d.kind() {
            EntryKind::ApprovalDecisionRecorded => recorded,
            EntryKind::GrantCreated => granted,
            EntryKind::ApprovalDecisionVoided => false,
            _ => !recorded,
        })
        .cloned()
}

impl State {
    /// Rules 2 to 5; `Some(row)` is a refusal.
    fn refusal(&self, a: &Approval, u: &DecisionUnit) -> Option<DecideRow> {
        let probe_project = self.is_probe_project(&a.project_id);
        if u.via == StepUpVia::Probe {
            // R113: the probe's one decision can only meet a quorum of one.
            let probe_unit = u.decision == Decision::Approve
                && u.scope == GrantScope::Run
                && u.challenge_id.is_none()
                && a.required_approvals == 1;
            if !probe_project || !probe_unit {
                return Some(DecideRow::NotProbe);
            }
        } else if probe_project {
            return Some(DecideRow::ProbeOnly);
        }
        if a.state != ApprovalState::Pending {
            return Some(DecideRow::NotPending(a.state));
        }
        if u.now >= a.expires_at {
            return Some(DecideRow::Expired);
        }
        if self.stopped(a.agent_id) {
            return Some(DecideRow::Stopped);
        }
        let current = self.agents.get(&a.agent_id).and_then(|r| r.policy_apply_id);
        if current != u.expected_policy_apply {
            return Some(DecideRow::PolicyApplyMoved);
        }
        if let Some(id) = u.challenge_id {
            // R103: the challenge must be this decision's, waiting, unconsumed and in time.
            let matches = self.challenges.get(&id).is_some_and(|c| {
                c.approval_id == u.approval_id
                    && Some(c.principal_id) == u.principal_id
                    && c.local_credential_epoch == u.local_credential_epoch
                    && matches!(
                        (&c.method, u.via),
                        (
                            fort_core::approval::StepUpMethod::OidcDevice { .. },
                            StepUpVia::Oidc
                        ) | (
                            fort_core::approval::StepUpMethod::LocalPassword,
                            StepUpVia::LocalPassword,
                        )
                    )
                    && c.decision == u.decision
                    && c.scope == u.scope
                    && c.state == ChallengeState::Waiting
                    && c.consumed_at.is_none()
                    && Some(c.binding_digest) == u.binding_digest
                    && c.expires_at > u.now
            });
            if !matches {
                return Some(DecideRow::ChallengeMismatch);
            }
        }
        let decided = self
            .decisions
            .iter()
            .any(|d| d.approval_id == u.approval_id && d.decided_by == u.decided_by);
        decided.then_some(DecideRow::AlreadyDecided)
    }

    pub(crate) fn decide(&mut self, u: &DecisionUnit) -> Result<DecideRow, StoreError> {
        let a = self
            .approvals
            .get(&u.approval_id)
            .ok_or(StoreError::NotFound)?;
        check_unit(a, u)?;
        if let Some(row) = self.local_refusal(a, u)? {
            return Ok(row);
        }
        if let Some(row) = self.refusal(a, u) {
            return Ok(row);
        }
        // R111: the first approve fixes the scope, voided or not.
        let other_scope = self.decisions.iter().any(|d| {
            d.approval_id == u.approval_id && d.decision == Decision::Approve && d.scope != u.scope
        });
        if u.decision == Decision::Approve && other_scope {
            return Ok(DecideRow::ScopeMismatch);
        }
        if self
            .decisions
            .iter()
            .any(|d| d.step_up_ref == u.step_up_ref)
        {
            return Err(StoreError::Constraint("approval_decisions_step_up"));
        }
        if u.comment
            .as_ref()
            .is_some_and(|c| c.chars().count() > MAX_COMMENT_CHARS)
        {
            return Err(StoreError::Constraint("approval_decisions_comment"));
        }
        if u.principal_id
            .is_some_and(|p| !self.principals.contains_key(&p))
        {
            return Err(StoreError::Constraint("approval_decisions_principal"));
        }
        let (need, agent) = (a.required_approvals, a.agent_id);
        let current = self.agents.get(&agent).and_then(|r| r.policy_apply_id);
        self.decision_applies.insert(u.step_up_ref.clone(), current);
        self.record_decision(u);
        let (row, voided) = match u.decision {
            // APR-024: one deny ends the approval, whatever approves came before.
            Decision::Deny => (
                self.close(u, ApprovalState::Denied, DecideRow::Denied),
                Vec::new(),
            ),
            Decision::Approve => self.approve(u, need, agent, current)?,
        };
        self.outbox(written(u, row).chain(voided));
        Ok(row)
    }

    fn record_decision(&mut self, u: &DecisionUnit) {
        self.decisions.push(ApprovalDecisionRecord {
            local_credential_epoch: u.local_credential_epoch,
            approval_id: u.approval_id,
            decided_by: u.decided_by.clone(),
            principal_id: u.principal_id,
            via: u.via,
            step_up_ref: u.step_up_ref.clone(),
            decision: u.decision,
            scope: u.scope,
            comment: u.comment.clone(),
            at: u.now,
            voided: None,
        });
        if let Some(c) = u.challenge_id.and_then(|id| self.challenges.get_mut(&id)) {
            c.state = ChallengeState::Completed;
            c.consumed_at = Some(u.now);
        }
    }

    fn local_refusal(
        &self,
        a: &fort_core::approval::Approval,
        u: &DecisionUnit,
    ) -> Result<Option<DecideRow>, StoreError> {
        let local = u.via == StepUpVia::LocalPassword;
        if local != u.local_credential_epoch.is_some() {
            return Err(StoreError::Constraint("local_decision_epoch"));
        }
        if !local
            && u.principal_id.is_some_and(|p| {
                self.principals
                    .get(&p)
                    .is_some_and(|p| p.kind == fort_core::identity::PrincipalKind::LocalUser)
            })
        {
            return Err(StoreError::Constraint("local_method_required"));
        }
        if local && a.step_up == fort_core::policy_ir::StepUpRequirement::Oidc {
            return Err(StoreError::Constraint("decision_via"));
        }
        if local
            && !u
                .principal_id
                .zip(u.local_credential_epoch)
                .is_some_and(|(p, e)| self.local_active(&p, e, &a.org_id))
        {
            return Ok(Some(DecideRow::CredentialChanged));
        }
        Ok(None)
    }

    /// An approve: at the quorum it first voids earlier approves (R116) and counts again.
    fn approve(
        &mut self,
        u: &DecisionUnit,
        need: u8,
        agent: AgentId,
        current: Option<ApplyId>,
    ) -> Result<(DecideRow, Vec<LedgerDraft>), StoreError> {
        let mut have = self.counting(u);
        let mut voided = Vec::new();
        if have >= need {
            voided = self.void_earlier(u, agent, current)?;
            have = self.counting(u);
        }
        let row = match &u.grant {
            Some(g) if have >= need => self.grant(u, g)?,
            _ => DecideRow::Recorded { have, need },
        };
        Ok((row, voided))
    }

    /// Approves of `u`'s approval that still count (APR-021: one per principal).
    fn counting(&self, u: &DecisionUnit) -> u8 {
        let n = self
            .decisions
            .iter()
            .filter(|d| {
                d.approval_id == u.approval_id
                    && d.decision == Decision::Approve
                    && d.voided.is_none()
            })
            .count();
        u8::try_from(n).unwrap_or(u8::MAX)
    }

    /// R116: voids each approve `u.void` lists, then each other counting approve whose verified
    /// apply is not `current` (identities, never timestamps); one System draft per void.
    fn void_earlier(
        &mut self,
        u: &DecisionUnit,
        agent: AgentId,
        current: Option<ApplyId>,
    ) -> Result<Vec<LedgerDraft>, StoreError> {
        let mut voided = Vec::new();
        for (principal, reason) in &u.void {
            let row = self.decisions.iter_mut().find(|d| {
                d.approval_id == u.approval_id
                    && d.principal_id == Some(*principal)
                    && d.decision == Decision::Approve
            });
            match row {
                Some(d) if d.voided.is_none() => {
                    d.voided = Some((u.now, *reason));
                    voided.push((*principal, *reason));
                }
                Some(_) => {}
                // The book lists only principals it read as approvers of this approval.
                None => return Err(StoreError::Constraint("decision_void")),
            }
        }
        let reason = fort_core::approval::VoidReason::PolicyChanged;
        for d in &mut self.decisions {
            let moved = self.decision_applies.get(&d.step_up_ref).copied().flatten() != current;
            if let Some(principal) = d.principal_id
                && d.approval_id == u.approval_id
                && d.decision == Decision::Approve
                && d.voided.is_none()
                && d.step_up_ref != u.step_up_ref
                && (moved
                    || (d.via == StepUpVia::LocalPassword
                        && !self.local_accounts.get(&principal).is_some_and(|a| {
                            Some(a.credential_epoch) == d.local_credential_epoch
                                && a.state == fort_store::types::LocalAccountState::Active
                                && a.person.is_some()
                                && self.principals.get(&principal).is_some_and(|p| {
                                    p.kind == fort_core::identity::PrincipalKind::LocalUser
                                        && p.disabled_at.is_none()
                                })
                        })))
            {
                let reason = if moved {
                    reason
                } else if self
                    .principals
                    .get(&principal)
                    .is_some_and(|p| p.disabled_at.is_some())
                {
                    fort_core::approval::VoidReason::Disabled
                } else {
                    fort_core::approval::VoidReason::CredentialChanged
                };
                d.voided = Some((u.now, reason));
                voided.push((principal, reason));
            }
        }
        void_drafts(u, agent, voided)
    }

    /// Inserts the approve's grant (`grants_approval`, `grants_check`) and closes the approval.
    fn grant(&mut self, u: &DecisionUnit, g: &Grant) -> Result<DecideRow, StoreError> {
        let taken = self.grants.values();
        if taken
            .into_iter()
            .any(|x| x.id == g.id || x.approval_id == g.approval_id)
        {
            return Err(StoreError::Constraint("grants_approval"));
        }
        if !fresh(g) {
            return Err(StoreError::Constraint("grants_check"));
        }
        self.grants.insert(g.id, g.clone());
        let row = DecideRow::Approved { grant: g.id };
        Ok(self.close(u, ApprovalState::Approved, row))
    }

    fn close(&mut self, u: &DecisionUnit, state: ApprovalState, row: DecideRow) -> DecideRow {
        if let Some(a) = self.approvals.get_mut(&u.approval_id) {
            a.state = state;
            a.decided_at = Some(u.now);
        }
        row
    }
}

fn void_drafts(
    u: &DecisionUnit,
    agent: AgentId,
    voided: Vec<(fort_core::PrincipalId, fort_core::approval::VoidReason)>,
) -> Result<Vec<LedgerDraft>, StoreError> {
    voided
        .into_iter()
        .map(|(principal_id, reason)| {
            let body = EntryBody::ApprovalDecisionVoided(ApprovalDecisionVoided {
                approval_id: u.approval_id,
                principal_id,
                reason,
            });
            LedgerDraft::new(
                StreamRef::Agent(agent).id(),
                u.now,
                Actor::System {},
                None,
                body,
            )
            .map_err(|_| StoreError::Corrupt)
        })
        .collect()
}
