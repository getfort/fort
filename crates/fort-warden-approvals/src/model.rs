//! The approval and grant state machines (design/03 §3.1) and the values a new approval or
//! grant takes from the `[approvals]` config (§3.2, §3.3, §3.9). Pure; property-tested.

use std::time::Duration;

use fort_config::approvals::ApprovalsConfig;
use fort_core::approval::{Approval, ApprovalState, Grant, GrantScope, GrantState};
use fort_core::{GrantId, TimestampMs};

/// The shortest approval lifetime a rule may ask for (design/03 §3.10).
const MIN_TTL: Duration = Duration::from_mins(1);

/// What can happen to an approval after it opened (design/03 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ApprovalStep {
    /// A human approved; `quorum_met` is false for an approve below the quorum (design/03 §3.15).
    Approve {
        /// The approve reached `required_approvals`.
        quorum_met: bool,
    },
    /// A human denied.
    Deny,
    /// The sweeper saw `now ≥ expires_at`.
    Expire,
    /// A stop, supersede, removal, clock regression or rebase refused it.
    Refuse,
}

/// The approval's state after `step`, or `None` when the step does not apply: every state but
/// `pending` is terminal and nothing leaves it.
pub(crate) const fn approval_next(
    from: ApprovalState,
    step: ApprovalStep,
) -> Option<ApprovalState> {
    use ApprovalState as S;
    match (from, step) {
        (S::Pending, ApprovalStep::Approve { quorum_met: true }) => Some(S::Approved),
        (S::Pending, ApprovalStep::Approve { quorum_met: false }) => Some(S::Pending),
        (S::Pending, ApprovalStep::Deny) => Some(S::Denied),
        (S::Pending, ApprovalStep::Expire) => Some(S::Expired),
        (S::Pending, ApprovalStep::Refuse) => Some(S::Refused),
        _ => None,
    }
}

/// What can happen to a grant after it was created (design/03 §3.1, grant table).
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the sweeper (M05b) and the stop (M05d) expire and revoke"
    )
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GrantStep {
    /// One use by a gate retry.
    Consume,
    /// `now ≥ expires_at`.
    Expire,
    /// A stop, supersede, removal, clock regression or rebase revoked it.
    Revoke,
}

/// The grant's state and remaining uses after `step`, or `None` when the step does not apply:
/// only an `active` grant with uses left changes.
pub(crate) const fn grant_next(
    state: GrantState,
    remaining: u32,
    step: GrantStep,
) -> Option<(GrantState, u32)> {
    use GrantState as S;
    match (state, step) {
        (S::Active, GrantStep::Consume) if remaining > 1 => Some((S::Active, remaining - 1)),
        (S::Active, GrantStep::Consume) if remaining == 1 => Some((S::Exhausted, 0)),
        (S::Active, GrantStep::Expire) => Some((S::Expired, remaining)),
        (S::Active, GrantStep::Revoke) => Some((S::Revoked, remaining)),
        _ => None,
    }
}

/// When an approval opened at `now` expires: the rule's `ask.expiry`, else
/// `approvals.default_ttl`, clamped to `[1 min, approvals.max_ttl]` (APR-005).
pub(crate) fn approval_expires_at(
    now: TimestampMs,
    rule_ttl: Option<Duration>,
    cfg: &ApprovalsConfig,
) -> TimestampMs {
    let max = cfg.max_ttl.get();
    let ttl = rule_ttl.unwrap_or_else(|| cfg.default_ttl.get());
    now.saturating_add(ttl.clamp(MIN_TTL.min(max), max))
}

/// The grant an approve of `a` with `scope` creates at `now` (design/03 §3.3), or `None` when
/// the scope is `Run` and the rule does not allow widening (APR-015). A `once` grant has one use
/// and lives `grant_ttl_once`; a `run` grant has `run_grant_max_uses` and lives `run_grant_ttl`.
pub(crate) fn new_grant(
    a: &Approval,
    scope: GrantScope,
    id: GrantId,
    now: TimestampMs,
    cfg: &ApprovalsConfig,
) -> Option<Grant> {
    let (max_uses, ttl) = match scope {
        GrantScope::Once => (1, cfg.grant_ttl_once.get()),
        GrantScope::Run if a.widen_allowed => (cfg.run_grant_max_uses, cfg.run_grant_ttl.get()),
        GrantScope::Run => return None,
    };
    Some(Grant {
        id,
        approval_id: a.id,
        agent_id: a.agent_id,
        generation: a.generation,
        grant_hash: a.grant_hash,
        scope,
        max_uses,
        remaining_uses: max_uses,
        state: GrantState::Active,
        created_at: now,
        expires_at: now.saturating_add(ttl),
        last_used_at: None,
        revoked_reason: None,
    })
}

#[cfg(test)]
#[path = "model_tests.rs"]
mod tests;
