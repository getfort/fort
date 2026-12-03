use std::time::Duration;

use fort_config::ConfigDuration;
use fort_core::approval::ApprovalOrigin;
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{AgentId, ApprovalId, BundleHash, DecisionId, Generation, OrgId, ProjectId};
use fort_core::{SandboxId, TimestampMs};
use proptest::prelude::*;
use ulid::Ulid;

use super::*;

const T0: i64 = 1_700_000_000_000;

fn steps() -> impl Strategy<Value = ApprovalStep> {
    prop_oneof![
        any::<bool>().prop_map(|quorum_met| ApprovalStep::Approve { quorum_met }),
        Just(ApprovalStep::Deny),
        Just(ApprovalStep::Expire),
        Just(ApprovalStep::Refuse),
    ]
}

fn grant_steps() -> impl Strategy<Value = GrantStep> {
    prop_oneof![
        Just(GrantStep::Consume),
        Just(GrantStep::Expire),
        Just(GrantStep::Revoke)
    ]
}

proptest! {
    /// contract: APR-005, ENF-008 (model side) — a terminal state never changes; only
    /// `pending` moves, and only an approve below quorum keeps it pending.
    #[test]
    fn apr_state_machine_property_table(seq in proptest::collection::vec(steps(), 0..32)) {
        let mut state = ApprovalState::Pending;
        let mut terminal: Option<ApprovalState> = None;
        for step in seq {
            if let Some(next) = approval_next(state, step) {
                prop_assert_eq!(state, ApprovalState::Pending);
                prop_assert!(terminal.is_none());
                if next == ApprovalState::Pending {
                    prop_assert_eq!(step, ApprovalStep::Approve { quorum_met: false });
                }
                state = next;
            } else { prop_assert_ne!(state, ApprovalState::Pending) }
            if state != ApprovalState::Pending {
                prop_assert!(terminal.is_none_or(|t| t == state));
                terminal = Some(state);
            }
        }
    }

    /// contract: APR-004 (model side) — a grant is used at most `max_uses` times and nothing
    /// leaves exhausted, expired or revoked.
    #[test]
    fn grant_machine_bounds_uses(max in 1u32..8, seq in proptest::collection::vec(grant_steps(), 0..32)) {
        let (mut state, mut left, mut used) = (GrantState::Active, max, 0u32);
        for step in seq {
            if let Some((s, l)) = grant_next(state, left, step) {
                prop_assert_eq!(state, GrantState::Active);
                if step == GrantStep::Consume {
                    used += 1;
                    prop_assert_eq!(l, left - 1);
                }
                state = s;
                left = l;
            } else { prop_assert_ne!(state, GrantState::Active) }
        }
        prop_assert!(used <= max);
        prop_assert_eq!(state == GrantState::Exhausted, left == 0);
    }
}

#[test]
fn transition_table() {
    use ApprovalState as S;
    let approve = ApprovalStep::Approve { quorum_met: true };
    assert_eq!(approval_next(S::Pending, approve), Some(S::Approved));
    assert_eq!(
        approval_next(S::Pending, ApprovalStep::Deny),
        Some(S::Denied)
    );
    assert_eq!(
        approval_next(S::Pending, ApprovalStep::Expire),
        Some(S::Expired)
    );
    assert_eq!(
        approval_next(S::Pending, ApprovalStep::Refuse),
        Some(S::Refused)
    );
    for s in [S::Approved, S::Denied, S::Expired, S::Refused] {
        for step in [
            approve,
            ApprovalStep::Deny,
            ApprovalStep::Expire,
            ApprovalStep::Refuse,
        ] {
            assert_eq!(approval_next(s, step), None);
        }
    }
    assert_eq!(
        grant_next(GrantState::Active, 1, GrantStep::Consume),
        Some((GrantState::Exhausted, 0))
    );
    assert_eq!(grant_next(GrantState::Active, 0, GrantStep::Consume), None);
}

#[test]
fn expiry_defaults_and_clamps() {
    let cfg = ApprovalsConfig::default();
    let now = TimestampMs::from_millis(T0);
    let mins = |m: i64| TimestampMs::from_millis(T0 + m * 60_000);
    assert_eq!(approval_expires_at(now, None, &cfg), mins(15));
    assert_eq!(
        approval_expires_at(now, Some(Duration::ZERO), &cfg),
        mins(1)
    );
    assert_eq!(
        approval_expires_at(now, Some(Duration::from_mins(30)), &cfg),
        mins(30)
    );
    assert_eq!(
        approval_expires_at(now, Some(Duration::from_hours(25)), &cfg),
        mins(24 * 60)
    );
    let tight = ApprovalsConfig {
        max_ttl: ConfigDuration::from_mins(5),
        default_ttl: ConfigDuration::from_mins(5),
        ..cfg
    };
    assert_eq!(
        approval_expires_at(now, Some(Duration::from_hours(1)), &tight),
        mins(5)
    );
}

fn approval(widen_allowed: bool) -> Approval {
    Approval {
        id: ApprovalId::from_ulid(Ulid::from_parts(1, 1)),
        org_id: OrgId::default(),
        project_id: ProjectId::from_ulid(Ulid::from_parts(1, 2)),
        agent_id: AgentId::from_ulid(Ulid::from_parts(1, 3)),
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        opening_apply: None,
        grant_hash: GrantHash::from_bytes([2; 32]),
        server: ServerRef {
            scheme: "http".to_owned(),
            host: "host.openshell.internal".to_owned(),
            port: 7450,
            path: "/tools/ops/mcp".to_owned(),
        },
        tool: "restart_deployment".to_owned(),
        canonical_call: CanonicalCall::from_jcs(br#"{"arguments":{}}"#.to_vec()).unwrap(),
        rule_ids: Vec::new(),
        required_approvals: 1,
        widen_allowed,
        step_up: StepUpRequirement::Any,
        state: ApprovalState::Pending,
        refusal_reason: None,
        requested_at: TimestampMs::from_millis(T0),
        expires_at: TimestampMs::from_millis(T0 + 60_000),
        decided_at: None,
        origin: ApprovalOrigin {
            sandbox_id: SandboxId::new("sbx-1").unwrap(),
            decision_id: DecisionId::from_ulid(Ulid::from_parts(1, 4)),
            request_id: "req-1".to_owned(),
        },
        slack: None,
        caller_chain: Vec::new(),
    }
}

#[test]
fn apr_015_widen_only_if_rule_allows() {
    // contract: APR-015 — a run grant only when the rule allows widening; bounded by
    // `run_grant_max_uses` and `run_grant_ttl`, and bound to the approval's exact call.
    let cfg = ApprovalsConfig::default();
    let id = GrantId::from_ulid(Ulid::from_parts(1, 5));
    let now = TimestampMs::from_millis(T0);
    assert_eq!(
        new_grant(&approval(false), GrantScope::Run, id, now, &cfg),
        None
    );
    let a = approval(true);
    let run = new_grant(&a, GrantScope::Run, id, now, &cfg).unwrap();
    assert_eq!((run.max_uses, run.remaining_uses), (100, 100));
    assert_eq!(run.expires_at, TimestampMs::from_millis(T0 + 8 * 3_600_000));
    assert_eq!(
        (
            run.agent_id,
            run.generation,
            run.grant_hash,
            run.approval_id
        ),
        (a.agent_id, a.generation, a.grant_hash, a.id)
    );
    assert_eq!(run.state, GrantState::Active);
    for widen in [false, true] {
        let once = new_grant(&approval(widen), GrantScope::Once, id, now, &cfg).unwrap();
        assert_eq!((once.max_uses, once.remaining_uses), (1, 1));
        assert_eq!(once.expires_at, TimestampMs::from_millis(T0 + 10 * 60_000));
    }
}
