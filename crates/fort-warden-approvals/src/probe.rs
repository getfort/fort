//! `ProbeDecider`, `take_probe_decider` and `decide_probe` (\[decision\] O10 mechanics, R71).

use std::sync::Arc;
use std::sync::atomic::Ordering;

use fort_core::approval::{ApprovalDecisionRecord, GrantScope};
use fort_core::{ApprovalId, TimestampMs};
use fort_store::types::DecisionUnit;

use crate::book::{ApprovalBook, BookError, DecideOutcome, Ineligibility};
use crate::decide::{BuildUnit, Prepared, grant_at};
use crate::outbox::{decided_draft, grant_draft};

/// Proof of being `ProbeRunner` (R71). No public constructor and no `Clone`/`Default`: the only
/// value comes from `ApprovalBook::take_probe_decider`, which yields it once per book, and it
/// works only on that book.
///
/// ```compile_fail
/// let _ = fort_warden_approvals::ProbeDecider { book: 0 };
/// ```
#[derive(Debug)]
pub struct ProbeDecider {
    book: u64,
}

impl ProbeDecider {
    pub(crate) const fn new(book: u64) -> Self {
        Self { book }
    }

    pub(crate) const fn book(&self) -> u64 {
        self.book
    }
}

impl ApprovalBook {
    /// \[decision\] O10 (R71): the only decision without a human step-up. Approve-only, scope
    /// `Run`, decided by `system` via `Probe`; refuses any approval outside the probe project.
    /// Runs checks 1–3 and 5 (design/03 §3.3), then the same unit of work and index update as
    /// `decide`, so the gate finds the grant on the probe agent's next retry.
    pub async fn decide_probe(
        &self,
        d: &ProbeDecider,
        id: ApprovalId,
        now: TimestampMs,
    ) -> Result<DecideOutcome, BookError> {
        if d.book() != self.id {
            return Err(BookError::Ineligible(Ineligibility::NotProbe));
        }
        if !self.is_ready() {
            return Err(BookError::Internal);
        }
        // The book's clock decides, as for `decide`; `now` is advisory.
        let _ = now;
        let now = self.deps.clock.now();
        let a = self.pending_approval(id).await?;
        // The probe is one approver; an approval that needs more is never the probe's (R113).
        if self.probe_project() != Some(a.project_id) || a.required_approvals != 1 {
            return Err(BookError::Ineligible(Ineligibility::NotProbe));
        }
        self.check_live(&a, now)?;
        if !a.widen_allowed {
            return Err(BookError::Ineligible(Ineligibility::WidenNotAllowed));
        }
        let facts = self.policy_facts(&a).await?;
        let approval = Arc::clone(&a);
        let build: BuildUnit = Box::new(move |now, cfg| {
            let a = &approval;
            // The run's project row is created per run, so it names the run in `step_up_ref`.
            let run = a.project_id.to_string();
            let rec =
                ApprovalDecisionRecord::probe(a.id, &run, now).map_err(|_| BookError::Internal)?;
            let grant = grant_at(a, GrantScope::Run, now, cfg)?;
            let outbox = vec![
                decided_draft(a, facts.engine_id, &rec, None, Some(&grant))?,
                grant_draft(a, &rec, None, &grant)?,
            ];
            Ok(DecisionUnit {
                local_credential_epoch: None,
                approval_id: a.id,
                decided_by: rec.decided_by,
                principal_id: None,
                via: rec.via,
                step_up_ref: rec.step_up_ref,
                decision: rec.decision,
                scope: rec.scope,
                comment: None,
                challenge_id: None,
                binding_digest: None,
                grant: Some(grant),
                expected_policy_apply: facts.policy_apply,
                void: vec![],
                outbox,
                now,
            })
        });
        let p = Prepared {
            approval: a,
            build,
            human: None,
        };
        self.commit_decision(p).await
    }

    /// The book's single [`ProbeDecider`] the first time it is called, `None` afterwards.
    pub fn take_probe_decider(&self) -> Option<ProbeDecider> {
        let first = !self.probe_decider_taken.swap(true, Ordering::SeqCst);
        first.then(|| ProbeDecider::new(self.id))
    }
}

#[cfg(test)]
#[path = "probe_tests.rs"]
mod tests;
