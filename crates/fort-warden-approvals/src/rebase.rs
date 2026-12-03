//! Re-evaluation of pending approvals and grants after an apply (design/03 §3.10.1, APR-020, R72).

use std::collections::HashMap;
use std::sync::Arc;

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{Approval, GrantScope, RefusalReason};
use fort_core::policy_ir::{AskOptions, StepUpRequirement};
use fort_core::{ApprovalId, GrantId, OrgId, TimestampMs};
use fort_store::types::ApprovalFilter;

use crate::book::{ApprovalBook, BookError, CurrentAsk, CurrentAskResult, RebaseReport};
use crate::model::approval_expires_at;

impl ApprovalBook {
    /// Re-evaluates every pending approval and active grant against the new active bundle
    /// (design/03 §3.10.1, R72). Called by `GateRegistry::load_bundle` right after the swap.
    /// What the bundle no longer asks for, or asks for under stricter options, leaves memory
    /// first (a racing decision gets `NotPending`, a lookup finds no grant), then is refused or
    /// revoked `policy_changed` in one unit of work. A store failure is retried in the
    /// background once a second until it succeeds; the report lists what left memory either
    /// way, and `Refused` events follow the store's answer. Relaxed options
    /// change nothing; approvals and grants the bundle does not govern (the probe project) are
    /// skipped.
    pub async fn rebase(
        &self,
        current: &dyn CurrentAsk,
        now: TimestampMs,
    ) -> Result<RebaseReport, BookError> {
        if !self.is_ready() {
            return Err(BookError::NotReady);
        }
        // Every agent's barrier (including any whose first open is in flight), so no decision or
        // open lands between the removal and the write; one already in flight lands first and is
        // evaluated here. An open the gate evaluated under the old bundle but that queued behind
        // the barriers still lands after (left for the owner, see the PR brief).
        // Opens that enter from here on, or that wait across it, fail (they may carry the old
        // bundle's options); the guard ends it even if this future is dropped.
        let _rebasing = self.rebasing();
        // The grants' calls are read first, so the barriers are held only for evaluation; a
        // grant created while this waited for them is read before anything leaves memory, so a
        // rebase cancelled at an await has removed nothing (from the first removal on, nothing
        // awaits until the refusal's own task exists).
        let calls = self.grant_calls(HashMap::new()).await;
        let barriers = self.agent_barriers(self.known_agents()).await;
        let calls = self.grant_calls(calls).await;
        let refused = self.stale_pending(current);
        let revoked = self.stale_grants(current, &calls);
        let report = RebaseReport {
            refused: refused.iter().map(|a| a.id).collect(),
            revoked,
        };
        if !report.refused.is_empty() || !report.revoked.is_empty() {
            let reason = RefusalReason::PolicyChanged;
            self.refusal(&refused, report.revoked.clone(), reason, now)
                .write()
                .await;
        }
        drop(barriers);
        Ok(report)
    }

    /// Pending approvals the new bundle no longer asks for, or asks for more strictly; each
    /// leaves the index here.
    fn stale_pending(&self, current: &dyn CurrentAsk) -> Vec<Arc<Approval>> {
        let all = ApprovalFilter {
            org: OrgId::default(),
            project: None,
            agent: None,
            state: None,
        };
        let cfg = &self.deps.config;
        let mut stale = Vec::new();
        for a in self.pending.snapshot(&all) {
            let tighter = match self.verdict(current, &a) {
                Verdict::Skip => false,
                Verdict::NoAsk => true,
                Verdict::Ask(o) => stricter_pending(&o, &a, cfg),
            };
            if tighter {
                self.pending.refuse(a.id);
                stale.push(a);
            }
        }
        stale
    }

    /// The approval of every indexed grant, reading only those not in `known`; `None` when the
    /// store cannot produce it.
    async fn grant_calls(&self, mut known: Calls) -> Calls {
        for (_, g) in self.grants.snapshot() {
            if let std::collections::hash_map::Entry::Vacant(slot) = known.entry(g.approval_id) {
                let found = self.deps.approval_repo.get(g.approval_id).await;
                slot.insert(found.ok().flatten().map(|(a, _)| a));
            }
        }
        known
    }

    /// Active grants the new bundle no longer asks for, or asks for more strictly; each leaves
    /// the index here. The grant's call is its approval's stored canonical call; an approval
    /// the store could not produce leaves the grant unprovable, so it is revoked (fail closed).
    fn stale_grants(&self, current: &dyn CurrentAsk, calls: &Calls) -> Vec<GrantId> {
        let cfg = &self.deps.config;
        let mut stale = Vec::new();
        for (_, g) in self.grants.snapshot() {
            let tighter = match calls.get(&g.approval_id) {
                Some(Some(a)) => match self.verdict(current, a) {
                    Verdict::Skip => false,
                    Verdict::NoAsk => true,
                    Verdict::Ask(o) => stricter_grant(&o, a, g.scope, cfg),
                },
                Some(None) | None => true,
            };
            if tighter {
                self.grants.remove(&[g.id]);
                stale.push(g.id);
            }
        }
        stale
    }

    /// What the new bundle says about `a`'s call. `NotGoverned` skips only the book's probe
    /// project; elsewhere it counts as no ask.
    fn verdict(&self, current: &dyn CurrentAsk, a: &Approval) -> Verdict {
        match current.ask_options(a.agent_id, a.generation, &a.canonical_call) {
            CurrentAskResult::Ask(o) => Verdict::Ask(o),
            CurrentAskResult::NotGoverned if self.probe_project() == Some(a.project_id) => {
                Verdict::Skip
            }
            CurrentAskResult::NoAsk | CurrentAskResult::NotGoverned => Verdict::NoAsk,
        }
    }
}

/// Each grant's approval, by id.
type Calls = HashMap<ApprovalId, Option<Approval>>;

/// [`ApprovalBook::verdict`].
enum Verdict {
    Skip,
    NoAsk,
    Ask(AskOptions),
}

/// OIDC now required where the approval took any step-up.
fn oidc_now(o: &AskOptions, a: &Approval) -> bool {
    o.step_up == StepUpRequirement::Oidc && a.step_up == StepUpRequirement::Any
}

/// More approvers now needed than the approval needs: the rule's quorum or the install-wide
/// floor, whichever is larger, as `open_or_reuse` would set it (R114, ENF-023).
fn more_approvers_now(o: &AskOptions, a: &Approval, cfg: &ApprovalsConfig) -> bool {
    o.required_approvals.max(cfg.required_approvals) > a.required_approvals
}

/// A pending approval that still asks is stale when OIDC is now required, more approvers are
/// needed, run grants are no longer allowed where it allowed them, or the new expiry ends it
/// sooner.
fn stricter_pending(o: &AskOptions, a: &Approval, cfg: &ApprovalsConfig) -> bool {
    oidc_now(o, a)
        || more_approvers_now(o, a, cfg)
        || (!o.allow_run_grant && a.widen_allowed)
        || approval_expires_at(a.requested_at, Some(o.expiry), cfg) < a.expires_at
}

/// A grant whose call still asks is stale when OIDC is now required, more approvers are
/// needed, or run grants are no longer allowed where its approval allowed them or it is a run
/// grant.
fn stricter_grant(o: &AskOptions, a: &Approval, scope: GrantScope, cfg: &ApprovalsConfig) -> bool {
    oidc_now(o, a)
        || more_approvers_now(o, a, cfg)
        || (!o.allow_run_grant && (a.widen_allowed || scope == GrantScope::Run))
}

#[cfg(test)]
#[path = "rebase_tests.rs"]
mod tests;
