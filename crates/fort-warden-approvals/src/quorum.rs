//! Multi-person approvals (design/03 §3.15; APR-021 to APR-024, R111, R116): check 11, the
//! first approve fixing the scope, and the re-check of earlier approvers when an approve would
//! reach the quorum. Only the store writes `approval_decision_voided`; the book only lists the
//! approvers it found ineligible (`DecisionUnit.void`).

use std::time::Duration;

use fort_core::approval::{Approval, ApprovalDecisionRecord, Decision, GrantScope, VoidReason};
use fort_core::identity::{
    AuthVia, AuthzTarget, Caller, CallerPrincipal, IssuerName, Permission, PrincipalKind,
};
use fort_core::local_auth::{CredentialEpoch, LocalSessionId};
use fort_core::{ActorRef, PrincipalId, TimestampMs};
use fort_store::types::Principal;

use crate::book::{ApprovalBook, BookError, Ineligibility};

/// How far in the future a stored `groups_observed_at` may be and still count (a small clock
/// step, as the Slack step-up allows).
const CLOCK_STEP: Duration = Duration::from_mins(1);

/// The issuer name a re-checked approver's caller carries: `PermissionCheck` decides on the
/// principal and its groups, not on how it signed in.
const STORED_VIA: &str = "stored";

/// Check 11 (R111): on an approval that needs more than one approver, an approve's scope is the
/// scope of every approve already recorded, voided ones included (the first fixed it).
pub(crate) fn check_scope(
    a: &Approval,
    decision: Decision,
    scope: GrantScope,
    decided: &[ApprovalDecisionRecord],
) -> Result<(), BookError> {
    let fixed = decided
        .iter()
        .filter(|d| d.decision == Decision::Approve)
        .any(|d| d.scope != scope);
    if decision == Decision::Approve && a.required_approvals > 1 && fixed {
        Err(BookError::Ineligible(Ineligibility::ScopeMismatch))
    } else {
        Ok(())
    }
}

/// The recorded approves that still count: not voided, by a principal.
fn counting(decided: &[ApprovalDecisionRecord]) -> impl Iterator<Item = PrincipalId> + '_ {
    decided
        .iter()
        .filter(|d| d.decision == Decision::Approve && d.voided.is_none())
        .filter_map(|d| d.principal_id)
}

impl ApprovalBook {
    /// The earlier approvers of `a` that no longer count, with why (APR-022, R116): empty unless
    /// this decision is an approve that would reach the quorum. Each counting approver is
    /// checked again as of now, in the order of checks 7–9: an active user, holding
    /// `approvals:decide` on the project, not an applier under rule (a) or (b). A lookup that
    /// fails refuses the decision (ENF-011).
    pub(crate) async fn stale_approvers(
        &self,
        a: &Approval,
        decision: Decision,
        decided: &[ApprovalDecisionRecord],
    ) -> Result<Vec<(PrincipalId, VoidReason)>, BookError> {
        let earlier: Vec<PrincipalId> = counting(decided).collect();
        let reaches = earlier.len() + 1 >= usize::from(a.required_approvals);
        if decision != Decision::Approve || earlier.is_empty() || !reaches {
            return Ok(Vec::new());
        }
        let facts = self.policy_facts(a).await?;
        let target = AuthzTarget::Project(a.project_id);
        let mut void = Vec::new();
        for p in earlier {
            let row = self.deps.identity_repo.get_principal(&p).await?;
            if let Some(r) = self.void_reason(p, row.as_ref(), &facts.appliers, target) {
                void.push((p, r));
            } else if self.local_bar(a, &facts.appliers, p).await? {
                // APR-003 by person (SPA-636): a vote cast before the bar knew persons.
                void.push((p, VoidReason::AppliedBundle));
            }
        }
        Ok(void)
    }

    /// Why the earlier approver `p` (stored as `row`) no longer counts, if it does not.
    fn void_reason(
        &self,
        p: PrincipalId,
        row: Option<&Principal>,
        appliers: &[ActorRef],
        target: AuthzTarget,
    ) -> Option<VoidReason> {
        let Some(row) = row else {
            return Some(VoidReason::ServiceAccount);
        };
        if let Some(r) = fault_of(row) {
            return Some(r);
        }
        let may = self.stored_caller(row).is_some_and(|c| {
            self.deps
                .permissions
                .check(&c, Permission::ApprovalsDecide, target)
        });
        if !may {
            return Some(VoidReason::NoPermission);
        }
        appliers
            .contains(&ActorRef::principal(p))
            .then_some(VoidReason::AppliedBundle)
    }

    /// The caller `PermissionCheck` sees for a stored principal: its stored groups only while
    /// they are fresh (`group_max_age`, design/05 §3.6), else none, so only direct bindings
    /// count. `None` if no caller can be built (the approver does not count).
    fn stored_caller(&self, row: &Principal) -> Option<Caller> {
        // A local person is never reinterpreted as an OIDC user: no groups, a local caller. The
        // credential-epoch voiding of a reset stays the store's (`void_local`).
        if row.kind == PrincipalKind::LocalUser {
            return Some(Caller {
                principal: CallerPrincipal::Principal {
                    id: row.id,
                    kind: PrincipalKind::LocalUser,
                },
                via: AuthVia::LocalSession {
                    session: LocalSessionId::from_ulid(ulid::Ulid::nil()),
                    credential_epoch: CredentialEpoch::new(1).ok()?,
                },
                groups: Vec::new(),
                credential_expires_at: None,
            });
        }
        let fresh = fresh(
            row.groups_observed_at,
            self.deps.clock.now(),
            self.deps.group_max_age,
        );
        Some(Caller {
            principal: CallerPrincipal::Principal {
                id: row.id,
                kind: PrincipalKind::User,
            },
            via: AuthVia::Oidc {
                issuer: STORED_VIA.parse::<IssuerName>().ok()?,
            },
            groups: if fresh {
                row.groups.clone()
            } else {
                Vec::new()
            },
            credential_expires_at: None,
        })
    }
}

/// Check 7 on a stored principal: `None` for an active, non-placeholder user; `disabled` for a
/// disabled user; `service_account` for anything else (design/03 §3.8 rule c).
pub(crate) fn fault_of(row: &Principal) -> Option<VoidReason> {
    match (row.kind, row.disabled_at, row.placeholder) {
        (PrincipalKind::User | PrincipalKind::LocalUser, None, false) => None,
        (PrincipalKind::User | PrincipalKind::LocalUser, Some(_), _) => Some(VoidReason::Disabled),
        _ => Some(VoidReason::ServiceAccount),
    }
}

/// Groups observed at `seen` are fresh at `now`: at most `max_age` old, or ahead of `now` by at
/// most a small clock step (groups seen while the clock was wrong are stale).
fn fresh(seen: Option<TimestampMs>, now: TimestampMs, max_age: Duration) -> bool {
    seen.is_some_and(|seen| match now.duration_since(seen) {
        Some(age) => age <= max_age,
        None => seen
            .duration_since(now)
            .is_some_and(|ahead| ahead <= CLOCK_STEP),
    })
}

#[cfg(test)]
#[path = "quorum_tests.rs"]
mod tests;
