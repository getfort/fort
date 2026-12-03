//! RBAC and anti-self-approval (design/03 §3.3 checks 7–10, §3.8; APR-002, APR-003, R73, O2),
//! and the read-only precheck `BeginDecision` runs before a step-up starts.
//! Every lookup that fails or finds nothing refuses: a decision the book cannot prove eligible
//! is not taken (ENF-011).

use std::sync::Arc;

use fort_core::approval::{Approval, ApprovalDecisionRecord, Decision, GrantScope};
use fort_core::identity::{
    AuthVia, AuthzTarget, Caller, CallerPrincipal, IssuerName, Permission, PrincipalKind,
};
use fort_core::local_auth::LocalSessionId;
use fort_core::policy_ir::StepUpRequirement;
use fort_core::runtime::ApplyId;
use fort_core::stepup::StepUpProof;
use fort_core::{ActorRef, ApprovalId, EngineId, PrincipalId};

use crate::book::{ApprovalBook, BookError, Ineligibility};

/// What the eligibility checks found that the decision unit needs.
pub(crate) struct Eligible {
    /// The agent's `policy_apply_id` the store re-checks in the transaction (APR-003 rule a).
    pub expected_policy_apply: Option<ApplyId>,
    /// The engine of the approval's bundle, for `approval_decided`.
    pub engine_id: EngineId,
    /// The approval's recorded decisions, voided ones included: check 11 and the quorum
    /// re-check read them (design/03 §3.15).
    pub decided: Vec<ApprovalDecisionRecord>,
}

/// The issuer name a Slack proof's caller carries: core `AuthVia` has no Slack variant, and
/// `PermissionCheck` decides on the principal and its groups, not on how it signed in.
const SLACK_VIA: &str = "slack";

/// What [`ApprovalBook::precheck`] found: the approval the caller may decide, as it is now.
#[derive(Clone, Debug)]
pub struct PrecheckOk {
    /// The pending approval.
    pub approval: Arc<Approval>,
}

impl ApprovalBook {
    /// Whether `caller` may decide approval `id` with `decision` and `scope` now: design/03
    /// §3.3 checks 1–3, 5 and 7–11 in order, the first failure answering, before a step-up
    /// starts. It reads only. `decide` runs every check again at decision time, and those are
    /// the ones that count; this only spares a human a sign-in that could not succeed.
    pub async fn precheck(
        &self,
        id: ApprovalId,
        decision: Decision,
        scope: GrantScope,
        caller: &Caller,
    ) -> Result<PrecheckOk, BookError> {
        if !self.is_ready() {
            return Err(BookError::Internal);
        }
        let now = self.deps.clock.now();
        let a = self.pending_approval(id).await?;
        if self.probe_project() == Some(a.project_id) {
            return Err(BookError::Ineligible(Ineligibility::ProbeOnly));
        }
        self.check_live(&a, now)?;
        // Check 4 compares a challenge with the approval; the challenge is built from it later.
        if scope == GrantScope::Run && (!a.widen_allowed || decision == Decision::Deny) {
            return Err(BookError::Ineligible(Ineligibility::WidenNotAllowed));
        }
        // Check 6 holds by construction: only an OIDC step-up follows, except a signed-in local
        // person, who gets a local password step-up and never reaches an OIDC-only approval.
        let p = match (&caller.principal, &caller.via) {
            (
                CallerPrincipal::Principal {
                    id,
                    kind: PrincipalKind::User,
                },
                _,
            ) => *id,
            (
                CallerPrincipal::Principal {
                    id,
                    kind: PrincipalKind::LocalUser,
                },
                AuthVia::LocalSession { .. },
            ) => {
                if a.step_up == StepUpRequirement::Oidc {
                    return Err(BookError::Ineligible(Ineligibility::NotHuman));
                }
                *id
            }
            _ => return Err(BookError::Ineligible(Ineligibility::ServiceAccount)),
        };
        let eligible = self.check_decider_as(&a, p, caller).await?;
        crate::quorum::check_scope(&a, decision, scope, &eligible.decided)?;
        Ok(PrecheckOk { approval: a })
    }

    /// Checks 7–10 for the principal of `proof` deciding `a`, in that order.
    pub(crate) async fn check_decider(
        &self,
        a: &Approval,
        proof: &StepUpProof,
    ) -> Result<Eligible, BookError> {
        let caller = caller_of(proof)?;
        self.check_decider_as(a, proof.principal, &caller).await
    }

    /// Checks 7–10 for principal `p`, seen by `PermissionCheck` as `caller`, deciding `a`.
    async fn check_decider_as(
        &self,
        a: &Approval,
        p: PrincipalId,
        caller: &Caller,
    ) -> Result<Eligible, BookError> {
        self.check_principal(a, p, caller).await?;
        let facts = self.policy_facts(a).await?;
        let me = ActorRef::principal(p);
        if facts.appliers.contains(&me) || self.local_bar(a, &facts.appliers, p).await? {
            return Err(BookError::Ineligible(Ineligibility::AppliedBundle));
        }
        let decided = self
            .deps
            .approval_repo
            .get(a.id)
            .await?
            .ok_or(BookError::Internal)?
            .1;
        if decided.iter().any(|d| d.decided_by == me) {
            return Err(BookError::Ineligible(Ineligibility::AlreadyDecided));
        }
        Ok(Eligible {
            expected_policy_apply: facts.policy_apply,
            engine_id: facts.engine_id,
            decided,
        })
    }

    /// Checks 7 and 8: an active human holding `approvals:decide` on the project **now**
    /// (APR-002). `decide` runs them again once it holds the agent's barrier, so a principal
    /// disabled or unbound while the decision waited does not get it through.
    async fn check_principal(
        &self,
        a: &Approval,
        p: PrincipalId,
        caller: &Caller,
    ) -> Result<(), BookError> {
        self.check_human(p).await?;
        let target = AuthzTarget::Project(a.project_id);
        if self
            .deps
            .permissions
            .check(caller, Permission::ApprovalsDecide, target)
        {
            Ok(())
        } else {
            Err(BookError::Ineligible(Ineligibility::NoPermission))
        }
    }

    /// Check 7: an active, non-placeholder user (design/03 §3.3, §3.8 rule c). Service accounts,
    /// disabled users, placeholders (never signed in) and unknown principals never decide.
    async fn check_human(&self, p: PrincipalId) -> Result<(), BookError> {
        let found = self.deps.identity_repo.get_principal(&p).await?;
        if found.is_some_and(|row| crate::quorum::fault_of(&row).is_none()) {
            Ok(())
        } else {
            Err(BookError::Ineligible(Ineligibility::ServiceAccount))
        }
    }

    /// The facts rules (a), (a') and (b) need: who made the last change to what the agent may do
    /// (`agents.policy_apply_id`, R73), who made its last widening (`agents.widening_apply_id`,
    /// SPA-636), who made the approval's bundle active when it opened
    /// (`approvals.opening_apply`), each with the human who pre-approved that apply (SPA-626),
    /// and that bundle's engine.
    pub(crate) async fn policy_facts(&self, a: &Approval) -> Result<PolicyFacts, BookError> {
        let bundles = &self.deps.bundle_repo;
        let agent = self
            .deps
            .agent_repo
            .get(a.agent_id)
            .await?
            .ok_or(BookError::Internal)?;
        let mut appliers = Vec::new();
        // Rule (a). `None` only for `fort-probe` agents; anywhere else the rule cannot be
        // checked, so nobody decides.
        match agent.policy_apply_id {
            Some(id) => appliers.extend(barred_by(bundles, id).await?),
            None if self.probe_project() == Some(a.project_id) => {}
            None => return Err(BookError::Internal),
        }
        // Rule (a'): the last apply that widened and changed the agent (SPA-636, owner decision
        // 1A). A later apply that widens nothing moves `policy_apply_id` but not this, so it
        // never lifts the bar on whoever made or pre-approved that widening.
        if let Some(id) = agent.widening_apply_id {
            appliers.extend(barred_by(bundles, id).await?);
        }
        // And every other widening that may have changed it before the upgrade, which the stored
        // diffs could not rule out: the backfill keeps all their bars (SPA-636, fail closed).
        for id in bundles.legacy_wideners(agent.agent.id).await? {
            appliers.extend(barred_by(bundles, id).await?);
        }
        // Rule (b): the applier of the apply that made the approval's bundle active when it
        // opened, recorded on the approval. `None` only for the probe project (no apply).
        let probe = self.probe_project() == Some(a.project_id);
        match a.opening_apply {
            Some(id) => appliers.extend(barred_by(bundles, id).await?),
            None if probe => {}
            None => return Err(BookError::Internal),
        }
        let bundle = bundles
            .get(&a.bundle_hash)
            .await?
            .ok_or(BookError::Internal)?;
        Ok(PolicyFacts {
            appliers,
            policy_apply: agent.policy_apply_id,
            engine_id: bundle.engine_id,
        })
    }
}

impl ApprovalBook {
    /// APR-003 by person for a local decider `p` (SPA-636, Codex P0 on #441, round 2): the bar on
    /// a barred local account holds for its person. A barred local account whose person is not
    /// recorded (an account made before schema 13), or a barred principal the book cannot read,
    /// bars every local decider until root records it; a recorded one bars the local account of
    /// the same person. A book without `local_accounts` bars every local decider. An OIDC
    /// decider is never barred by this; ids alone bar it as before.
    pub(crate) async fn local_bar(
        &self,
        a: &Approval,
        barred: &[ActorRef],
        p: PrincipalId,
    ) -> Result<bool, BookError> {
        let ids = &self.deps.identity_repo;
        let local = |row: Option<fort_store::types::Principal>| {
            row.is_none_or(|r| r.kind == PrincipalKind::LocalUser)
        };
        let decider = ids.get_principal(&p).await?;
        if !decider.is_some_and(|d| d.kind == PrincipalKind::LocalUser) {
            return Ok(false);
        }
        // A book that cannot read local persons cannot show a local decider is not a barred
        // person: every local decider is refused (coordinator decision on #441).
        let Some(accounts) = &self.deps.local_accounts else {
            return Ok(true);
        };
        let mut locals = Vec::new();
        for q in barred.iter().filter_map(ActorRef::principal_id) {
            if local(ids.get_principal(&q).await?) {
                locals.push(q);
            }
        }
        if locals.is_empty() {
            return Ok(false);
        }
        let person = |acc: Option<fort_store::types::LocalAccount>| acc.and_then(|x| x.person);
        let mine = person(accounts.get_local(&a.org_id, &p).await?);
        for q in locals {
            match person(accounts.get_local(&a.org_id, &q).await?) {
                None => return Ok(true),
                Some(theirs) if Some(&theirs) == mine.as_ref() => return Ok(true),
                Some(_) => {}
            }
        }
        Ok(false)
    }
}

/// Whoever apply `id` bars from deciding (APR-003 rules a, a' and b): its applier and, for a
/// widening apply, the human who pre-approved it. An apply committed before the pre-approver
/// was kept has none recorded, and only its applier is barred.
async fn barred_by(
    bundles: &Arc<dyn fort_store::repos::BundleRepo>,
    id: ApplyId,
) -> Result<Vec<ActorRef>, BookError> {
    let apply = bundles.get_apply(id).await?.ok_or(BookError::Internal)?;
    let mut barred = vec![apply.applied_by];
    barred.extend(apply.authorised_by.map(ActorRef::principal));
    Ok(barred)
}

/// See [`ApprovalBook::policy_facts`].
pub(crate) struct PolicyFacts {
    /// Every actor rules (a), (a') and (b) bar: appliers and pre-approvers.
    pub appliers: Vec<ActorRef>,
    pub policy_apply: Option<ApplyId>,
    pub engine_id: EngineId,
}

/// The caller `PermissionCheck` sees for the proof's principal, with the proof's groups (fresh
/// for OIDC, the cached ones for Slack).
fn caller_of(proof: &StepUpProof) -> Result<Caller, BookError> {
    if proof.method == fort_core::approval::StepUpMethod::LocalPassword {
        return local_caller_of(proof);
    }
    let issuer = match proof.method.issuer() {
        Some(i) => i.clone(),
        None => SLACK_VIA
            .parse::<IssuerName>()
            .map_err(|_| BookError::Internal)?,
    };
    Ok(Caller {
        principal: CallerPrincipal::Principal {
            id: proof.principal,
            kind: PrincipalKind::User,
        },
        via: AuthVia::Oidc { issuer },
        groups: proof.groups.clone(),
        credential_expires_at: None,
    })
}

/// The caller `PermissionCheck` sees for a local password proof (design/18 §4): a local user
/// with no groups and no credential expiry, at the proof's credential epoch. A proof carries no
/// session id, so the challenge id stands in for it; it is never logged or recorded. Local
/// identity is never read as an OIDC user (`rbac_010_local_cannot_assert_groups`).
fn local_caller_of(proof: &StepUpProof) -> Result<Caller, BookError> {
    let (Some(challenge), Some(credential_epoch)) =
        (proof.challenge, proof.local_credential_epoch())
    else {
        return Err(BookError::Ineligible(Ineligibility::NoPermission));
    };
    Ok(Caller {
        principal: CallerPrincipal::Principal {
            id: proof.principal,
            kind: PrincipalKind::LocalUser,
        },
        via: AuthVia::LocalSession {
            session: LocalSessionId::from_ulid(challenge.ulid()),
            credential_epoch,
        },
        groups: Vec::new(),
        credential_expires_at: None,
    })
}

#[cfg(test)]
#[path = "eligibility_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "preapprover_tests.rs"]
mod preapprover_tests;
