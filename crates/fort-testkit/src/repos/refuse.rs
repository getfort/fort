//! Refusing approvals, revoking grants and failing challenges, each with its outbox fact, as
//! `refuse_for_agent`, `refuse_and_revoke`, `ProbeRepo::remove_rows` and `StopRepo` do; and
//! `StopRepo` itself (STP-002, STP-003).

use async_trait::async_trait;
use fort_core::approval::{
    Approval, ApprovalState, ChallengeState, GrantState, RefusalReason, StepUpFailure, StopRecord,
    StopScope,
};
use fort_core::{AgentId, ApprovalId, ChallengeId, Generation, GrantId, OrgId, StopId};
use fort_store::StoreError;
use fort_store::repos::StopRepo;
use fort_store::types::{EngageRow, ReleaseUnit, StopUnit, TimestampMs, step_up_cause};

use super::drafts::{approval_refused, grant_revoked};
use super::{FakeStore, State};

fn failure_for(r: RefusalReason) -> StepUpFailure {
    match r {
        RefusalReason::AgentStopped | RefusalReason::GlobalStop => StepUpFailure::AgentStopped,
        _ => StepUpFailure::NotPending,
    }
}

impl State {
    /// A pending approval → `refused(r)`, its waiting challenges → failed; `false` when it was
    /// not pending.
    pub(crate) fn refuse_approval(
        &mut self,
        id: ApprovalId,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<bool, StoreError> {
        let Some(a) = self.approvals.get_mut(&id) else {
            return Ok(false);
        };
        if a.state != ApprovalState::Pending {
            return Ok(false);
        }
        a.state = ApprovalState::Refused;
        a.refusal_reason = Some(r);
        a.decided_at = Some(now);
        let draft = approval_refused(a, r, now)?;
        let waiting = self.waiting_challenges(|a| a.id == id);
        self.fail_challenges(waiting, r, now)?;
        self.outbox([draft]);
        Ok(true)
    }

    /// An active grant → revoked(r); `false` when it was not active.
    pub(crate) fn revoke_grant(
        &mut self,
        id: GrantId,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<bool, StoreError> {
        let Some(g) = self.grants.get_mut(&id) else {
            return Ok(false);
        };
        if g.state != GrantState::Active {
            return Ok(false);
        }
        g.state = GrantState::Revoked;
        g.revoked_reason = Some(r);
        let draft = grant_revoked(g, r, now)?;
        self.outbox([draft]);
        Ok(true)
    }

    /// Refuses the agent's pending approvals and revokes its active grants, of generations
    /// before `before` (or all); returns what it refused and revoked.
    pub(crate) fn refuse_agent(
        &mut self,
        agent: AgentId,
        before: Option<Generation>,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<EngageRow, StoreError> {
        let older = |g: Generation| before.is_none_or(|b| g < b);
        let approvals: Vec<ApprovalId> = self
            .approvals
            .values()
            .filter(|a| a.agent_id == agent && older(a.generation))
            .map(|a| a.id)
            .collect();
        let grants: Vec<GrantId> = self
            .grants
            .values()
            .filter(|g| g.agent_id == agent && older(g.generation))
            .map(|g| g.id)
            .collect();
        let mut out = EngageRow::default();
        for id in approvals {
            if self.refuse_approval(id, r, now)? {
                out.refused.push(id);
            }
        }
        for id in grants {
            if self.revoke_grant(id, r, now)? {
                out.revoked.push(id);
            }
        }
        // Challenges still waiting on those generations' approvals, approved or expired ones
        // too (STP-005).
        let waiting = self.waiting_challenges(|a| a.agent_id == agent && older(a.generation));
        self.fail_challenges(waiting, r, now)?;
        Ok(out)
    }

    /// The waiting challenges on approvals that match `on`.
    fn waiting_challenges(&self, on: impl Fn(&Approval) -> bool) -> Vec<ChallengeId> {
        let mut ids: Vec<ChallengeId> = self
            .challenges
            .values()
            .filter(|c| c.state == ChallengeState::Waiting)
            .filter(|c| self.approvals.get(&c.approval_id).is_some_and(&on))
            .map(|c| c.id)
            .collect();
        ids.sort();
        ids
    }

    /// Waiting challenges `ids` → failed with `r`'s failure, each with its `step_up_failed`.
    fn fail_challenges(
        &mut self,
        ids: Vec<ChallengeId>,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<(), StoreError> {
        let f = failure_for(r);
        for id in ids {
            self.end_challenge(id, ChallengeState::Failed, Some(f), step_up_cause(f), now)?;
        }
        Ok(())
    }

    /// `ApprovalRepo::refuse_for_agent`.
    pub(crate) fn refuse_for_agent(
        &mut self,
        agent: AgentId,
        before: Option<Generation>,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        Ok(self.refuse_agent(agent, before, r, now)?.refused)
    }

    /// True when an active stop of the agent's org covers it.
    pub(crate) fn stopped(&self, agent: AgentId) -> bool {
        let org = self.agents.get(&agent).map(|a| &a.org_id);
        self.stops.values().any(|(o, s)| {
            s.released_at.is_none()
                && (s.scope == StopScope::Agent(agent)
                    || (s.scope == StopScope::All && Some(o) == org))
        })
    }

    fn engage(&mut self, u: &StopUnit) -> Result<EngageRow, StoreError> {
        let active = self
            .stops
            .values()
            .any(|(o, s)| o == &u.org_id && s.released_at.is_none() && s.scope == u.stop.scope);
        if active {
            return Err(StoreError::Constraint("stops_one_active"));
        }
        if u.stop.released_at.is_some() || u.stop.released_by.is_some() {
            return Err(StoreError::Constraint("stops_released"));
        }
        if self.stops.contains_key(&u.stop.id) {
            return Err(StoreError::Constraint("stops_pkey"));
        }
        self.stops
            .insert(u.stop.id, (u.org_id.clone(), u.stop.clone()));
        self.outbox(u.outbox.iter().cloned());
        let (covered, cause) = self.covered(&u.org_id, &u.stop);
        let mut out = EngageRow::default();
        for agent in covered {
            if let Some(a) = self.agents.get_mut(&agent) {
                a.stopped = true;
            }
            let row = self.refuse_agent(agent, None, cause, u.stop.stopped_at)?;
            out.refused.extend(row.refused);
            out.revoked.extend(row.revoked);
        }
        Ok(out)
    }

    fn covered(&self, org: &OrgId, stop: &StopRecord) -> (Vec<AgentId>, RefusalReason) {
        match stop.scope {
            StopScope::Agent(a) => (vec![a], RefusalReason::AgentStopped),
            StopScope::All => {
                let all = self.agents.values().filter(|a| &a.org_id == org);
                (all.map(|a| a.agent.id).collect(), RefusalReason::GlobalStop)
            }
        }
    }

    fn release(&mut self, u: &ReleaseUnit) -> Result<(), StoreError> {
        let (org, stop) = self.stops.get_mut(&u.stop_id).ok_or(StoreError::NotFound)?;
        if stop.released_at.is_some() {
            return Err(StoreError::Conflict);
        }
        stop.released_at = Some(u.released_at);
        stop.released_by = Some(u.released_by.clone());
        let (org, stop) = (org.clone(), stop.clone());
        let (covered, _) = self.covered(&org, &stop);
        for agent in covered {
            let still = self.stopped(agent);
            if let Some(a) = self.agents.get_mut(&agent) {
                a.stopped = still;
            }
        }
        self.outbox(u.outbox.iter().cloned());
        Ok(())
    }
}

#[async_trait]
impl StopRepo for FakeStore {
    async fn engage(&self, u: &StopUnit) -> Result<EngageRow, StoreError> {
        self.write(|s| s.engage(u))
    }

    async fn release(&self, u: &ReleaseUnit) -> Result<(), StoreError> {
        self.write(|s| s.release(u))
    }

    async fn load_active(&self) -> Result<Vec<StopRecord>, StoreError> {
        self.read(|s| {
            Ok(s.stops
                .values()
                .filter(|(_, st)| st.released_at.is_none())
                .map(|(_, st)| st.clone())
                .collect())
        })
    }

    async fn exists(&self, id: StopId) -> Result<bool, StoreError> {
        self.read(|s| Ok(s.stops.contains_key(&id)))
    }
}
