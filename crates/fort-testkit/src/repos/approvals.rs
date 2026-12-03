//! `ApprovalRepo` (`decide_and_grant`'s body is in `decide`, the refusals in `refuse`).

use async_trait::async_trait;
use fort_core::approval::{
    Approval, ApprovalDecisionRecord, ApprovalState, GrantKey, GrantState, RefusalReason, SlackRef,
};
use fort_core::ledger::LedgerDraft;
use fort_core::{AgentId, ApprovalId, Generation, GrantId};
use fort_store::StoreError;
use fort_store::repos::ApprovalRepo;
use fort_store::types::{
    ApprovalFilter, DecideRow, DecisionUnit, OpenRow, Page, PageOf, TimestampMs,
};

use super::drafts::approval_expired;
use super::{FakeStore, State, paged, ts_key_desc, ulid_key_desc};

impl State {
    /// The `approvals` row's keys and CHECKs (state/0001): its project, agent, bundle and
    /// origin sandbox exist, it expires after it was requested, and it needs 1 to 16 approvals.
    fn check_approval_row(&self, a: &Approval) -> Result<(), StoreError> {
        let checks: [(bool, &'static str); 7] = [
            (
                self.projects.contains_key(&a.project_id),
                "approvals_project",
            ),
            (self.agents.contains_key(&a.agent_id), "approvals_agent"),
            (
                self.bundles.contains_key(&a.bundle_hash),
                "approvals_bundle",
            ),
            (
                self.sandboxes.contains_key(&a.origin.sandbox_id),
                "approvals_origin_sandbox",
            ),
            (
                a.opening_apply
                    .is_none_or(|id| self.applies.contains_key(&id)),
                "approvals_opening_apply",
            ),
            (a.expires_at > a.requested_at, "approvals_expiry"),
            (
                (1..=16).contains(&a.required_approvals),
                "approvals_required",
            ),
        ];
        match checks.into_iter().find(|(ok, _)| !ok) {
            Some((_, name)) => Err(StoreError::Constraint(name)),
            None => Ok(()),
        }
    }

    fn open_approval(
        &mut self,
        a: &Approval,
        outbox: &[LedgerDraft],
    ) -> Result<OpenRow, StoreError> {
        // ENF-008, `approvals_one_pending`.
        let pending = self.approvals.values().find(|x| {
            x.state == ApprovalState::Pending
                && x.agent_id == a.agent_id
                && x.generation == a.generation
                && x.grant_hash == a.grant_hash
        });
        if let Some(x) = pending {
            return Ok(OpenRow::Existing(x.id));
        }
        if self.approvals.contains_key(&a.id) {
            return Err(StoreError::Constraint("approvals_pkey"));
        }
        self.check_approval_row(a)?;
        self.approvals.insert(a.id, a.clone());
        self.outbox(outbox.iter().cloned());
        Ok(OpenRow::Created)
    }

    fn expire_approvals(
        &mut self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        let due: Vec<ApprovalId> = self
            .approvals
            .values()
            .filter(|a| a.state == ApprovalState::Pending && a.expires_at <= now)
            .map(|a| a.id)
            .take(usize::try_from(limit).unwrap_or(usize::MAX))
            .collect();
        for id in &due {
            if let Some(a) = self.approvals.get_mut(id) {
                a.state = ApprovalState::Expired;
                let draft = approval_expired(a, now)?;
                self.outbox([draft]);
            }
        }
        Ok(due)
    }

    fn refuse_listed(
        &mut self,
        approvals: &[ApprovalId],
        grants: &[GrantId],
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<(Vec<ApprovalId>, Vec<GrantId>), StoreError> {
        let mut refused = vec![];
        for id in approvals {
            if self.refuse_approval(*id, r, now)? {
                refused.push(*id);
            }
        }
        // R72: the grants of the listed approvals too, in case one was approved meanwhile.
        let of_approvals = self
            .grants
            .values()
            .filter(|g| approvals.contains(&g.approval_id))
            .map(|g| g.id);
        let mut targets: Vec<GrantId> = grants.iter().copied().chain(of_approvals).collect();
        targets.dedup();
        let mut revoked = vec![];
        for id in targets {
            if !revoked.contains(&id) && self.revoke_grant(id, r, now)? {
                revoked.push(id);
            }
        }
        Ok((refused, revoked))
    }
}

#[async_trait]
impl ApprovalRepo for FakeStore {
    async fn open(&self, a: &Approval, outbox: &[LedgerDraft]) -> Result<OpenRow, StoreError> {
        self.write(|s| s.open_approval(a, outbox))
    }

    async fn decide_and_grant(&self, u: &DecisionUnit) -> Result<DecideRow, StoreError> {
        self.write(|s| s.decide(u))
    }

    async fn expire_due(
        &self,
        now: TimestampMs,
        limit: u32,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        self.write(|s| s.expire_approvals(now, limit))
    }

    async fn refuse_for_agent(
        &self,
        a: AgentId,
        before_gen: Option<Generation>,
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<Vec<ApprovalId>, StoreError> {
        self.write(|s| s.refuse_for_agent(a, before_gen, r, now))
    }

    async fn refuse_and_revoke(
        &self,
        approvals: &[ApprovalId],
        grants: &[GrantId],
        r: RefusalReason,
        now: TimestampMs,
    ) -> Result<(Vec<ApprovalId>, Vec<GrantId>), StoreError> {
        self.write(|s| s.refuse_listed(approvals, grants, r, now))
    }

    async fn set_slack_ref(&self, id: ApprovalId, r: &SlackRef) -> Result<(), StoreError> {
        self.write(|s| {
            s.approvals.get_mut(&id).ok_or(StoreError::NotFound)?.slack = Some(r.clone());
            Ok(())
        })
    }

    async fn load_pending(&self) -> Result<Vec<Approval>, StoreError> {
        self.read(|s| {
            Ok(s.approvals
                .values()
                .filter(|a| a.state == ApprovalState::Pending)
                .cloned()
                .collect())
        })
    }

    async fn load_declined_since(
        &self,
        since: TimestampMs,
    ) -> Result<Vec<(GrantKey, ApprovalId, TimestampMs)>, StoreError> {
        self.read(|s| {
            Ok(s.approvals
                .values()
                .filter(|a| a.state == ApprovalState::Denied)
                .filter_map(|a| {
                    let at = a.decided_at.filter(|t| *t >= since)?;
                    let key = GrantKey {
                        agent_id: a.agent_id,
                        generation: a.generation,
                        grant_hash: a.grant_hash,
                    };
                    Some((key, a.id, at))
                })
                .collect())
        })
    }

    async fn get(
        &self,
        id: ApprovalId,
    ) -> Result<Option<(Approval, Vec<ApprovalDecisionRecord>)>, StoreError> {
        self.read(|s| {
            Ok(s.approvals.get(&id).map(|a| {
                let decisions = s.decisions.iter().filter(|d| d.approval_id == id);
                (a.clone(), decisions.cloned().collect())
            }))
        })
    }

    async fn project_of(&self, id: ApprovalId) -> Result<Option<fort_core::ProjectId>, StoreError> {
        self.read(|s| Ok(s.approvals.get(&id).map(|a| a.project_id)))
    }

    async fn list(&self, f: &ApprovalFilter, page: Page) -> Result<PageOf<Approval>, StoreError> {
        self.read(|s| {
            let mut rows: Vec<(String, Approval)> = s
                .approvals
                .values()
                .filter(|a| {
                    a.org_id == f.org
                        && f.project.is_none_or(|p| a.project_id == p)
                        && f.agent.is_none_or(|x| a.agent_id == x)
                        && f.state.is_none_or(|st| a.state == st)
                })
                .map(|a| {
                    let key = format!(
                        "{}/{}",
                        ts_key_desc(a.requested_at),
                        ulid_key_desc(a.id.ulid())
                    );
                    (key, a.clone())
                })
                .collect();
            rows.sort_by(|a, b| a.0.cmp(&b.0));
            paged(rows, &page)
        })
    }

    async fn purge_terminal_before(
        &self,
        before: TimestampMs,
        limit: u32,
    ) -> Result<u64, StoreError> {
        self.write(|s| {
            let live = |id: ApprovalId| {
                let mut g = s.grants.values();
                g.any(|g| g.approval_id == id && g.state == GrantState::Active)
            };
            let doomed: Vec<ApprovalId> = s
                .approvals
                .values()
                .filter(|a| a.state != ApprovalState::Pending && !live(a.id))
                .filter(|a| a.decided_at.unwrap_or(a.expires_at) < before)
                .map(|a| a.id)
                .take(usize::try_from(limit).unwrap_or(usize::MAX))
                .collect();
            s.challenges.retain(|_, c| !doomed.contains(&c.approval_id));
            s.grants.retain(|_, g| !doomed.contains(&g.approval_id));
            s.decisions.retain(|d| !doomed.contains(&d.approval_id));
            s.approvals.retain(|id, _| !doomed.contains(id));
            Ok(u64::try_from(doomed.len()).unwrap_or(u64::MAX))
        })
    }
}
