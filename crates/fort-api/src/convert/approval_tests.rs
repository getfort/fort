#![allow(clippy::unwrap_used)]

use fort_core::approval::{
    Approval, ApprovalOrigin, ApprovalState, ChallengeState, Decision, GrantScope, StepUpFailure,
};
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::policy_ir::StepUpRequirement;
use fort_core::{
    AgentId, ApprovalId, BundleHash, DecisionId, Generation, OrgId, ProjectId, SandboxId,
    TimestampMs,
};
use ulid::Ulid;

use super::*;

pub(crate) fn sample(tool: &str, args: &str) -> Approval {
    Approval {
        id: ApprovalId::from_ulid(Ulid::from_parts(1, 1)),
        org_id: OrgId::default(),
        project_id: ProjectId::from_ulid(Ulid::from_parts(1, 2)),
        agent_id: AgentId::from_ulid(Ulid::from_parts(1, 3)),
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        opening_apply: None,
        grant_hash: GrantHash::from_bytes([0x16; 32]),
        server: ServerRef {
            scheme: "http".into(),
            host: "host.openshell.internal".into(),
            port: 7450,
            path: "/tools/ops/mcp".into(),
        },
        tool: tool.into(),
        canonical_call: CanonicalCall::from_jcs(args.as_bytes().to_vec()).unwrap(),
        rule_ids: vec![],
        required_approvals: 1,
        widen_allowed: true,
        step_up: StepUpRequirement::Any,
        state: ApprovalState::Pending,
        refusal_reason: None,
        requested_at: TimestampMs::from_millis(1_000),
        expires_at: TimestampMs::from_millis(60_000),
        decided_at: None,
        origin: ApprovalOrigin {
            sandbox_id: SandboxId::new("sbx-1").unwrap(),
            decision_id: DecisionId::from_ulid(Ulid::from_parts(1, 4)),
            request_id: "r-1".into(),
        },
        slack: None,
        caller_chain: vec![],
    }
}

#[test]
fn binding_summary_escapes_agent_text() {
    let a = sample(
        "restart\u{202E}txt.exe",
        r#"{"arguments":{},"server":"ops","tool":"x"}"#,
    );
    let s = binding_summary(&a, "sre\u{200B}", Decision::Approve, GrantScope::Once);
    assert!(!s.contains('\u{202E}') && !s.contains('\u{200B}'), "{s}");
    assert!(s.starts_with("APPROVE once: sre"), "{s}");
    assert!(s.ends_with("hash 1616161616161616"), "{s}");
    let deny = binding_summary(&a, "sre", Decision::Deny, GrantScope::Once);
    assert!(deny.starts_with("DENY: sre → ops/"), "{deny}");
}

#[test]
fn challenge_view_reports_expiry_and_cancel() {
    let a = sample("t", r#"{"arguments":{},"server":"ops","tool":"t"}"#);
    let c = fort_core::approval::StepUpChallenge {
        local_credential_epoch: None,

        id: fort_core::ChallengeId::from_ulid(Ulid::from_parts(1, 5)),
        approval_id: a.id,
        principal_id: fort_core::PrincipalId::from_ulid(Ulid::from_parts(1, 6)),
        decision: Decision::Approve,
        scope: GrantScope::Once,
        grant_hash: a.grant_hash,
        nonce: "n".repeat(43),
        method: fort_core::approval::StepUpMethod::OidcDevice {
            issuer: "corp".parse().unwrap(),
        },
        binding_digest: fort_core::approval::BindingDigest::from_bytes([2; 32]),
        state: ChallengeState::Waiting,
        failure: None,
        created_at: TimestampMs::from_millis(1_000),
        expires_at: TimestampMs::from_millis(5_000),
        consumed_at: None,
    };
    let at = TimestampMs::from_millis;
    assert_eq!(
        challenge_view(&c, at(4_999)),
        (pb::ChallengeState::Waiting, String::new())
    );
    assert_eq!(
        challenge_view(&c, at(5_000)),
        (pb::ChallengeState::Failed, "expired".to_owned())
    );
    let abandoned = StepUpChallenge {
        local_credential_epoch: None,

        state: ChallengeState::Abandoned,
        ..c.clone()
    };
    assert_eq!(
        challenge_view(&abandoned, at(1)).0,
        pb::ChallengeState::Cancelled
    );
    let failed = StepUpChallenge {
        local_credential_epoch: None,

        state: ChallengeState::Failed,
        failure: Some(StepUpFailure::NonceMismatch),
        ..c
    };
    assert_eq!(challenge_view(&failed, at(1)).1, "nonce_mismatch");
}

#[test]
fn reason_code_is_the_gates_ask_code() {
    // The gate answers `arc_ask_<lowercase approval id>`; clients resolve an ask by it.
    let mut a = sample("t", r#"{"arguments":{},"server":"ops","tool":"t"}"#);
    a.rule_ids = vec!["sre/agents/worker#restart".parse().unwrap()];
    let shown = approval(&a, &[], &Names::default(), false, 16_384);
    let want = fort_core::reason::ReasonCode::ask(a.id);
    assert_eq!(shown.reason_code, want.as_str());
}

/// A decision on `a` by principal `n` at `ms`, via Slack.
pub(crate) fn decided(a: &Approval, n: u64, d: Decision, ms: i64) -> ApprovalDecisionRecord {
    let who = PrincipalId::from_ulid(Ulid::from_parts(2, u128::from(n)));
    ApprovalDecisionRecord {
        local_credential_epoch: None,

        approval_id: a.id,
        decided_by: ActorRef::principal(who),
        principal_id: Some(who),
        via: fort_core::approval::StepUpVia::Slack,
        step_up_ref: format!("slack:env-{n}"),
        decision: d,
        scope: GrantScope::Once,
        comment: None,
        at: TimestampMs::from_millis(ms),
        voided: None,
    }
}

fn ended(shown: &pb::Approval) -> (Option<String>, i32, i32, &str) {
    let by = shown.decided_by.as_ref().map(|p| p.id.clone());
    (by, shown.decision, shown.grant_scope, &shown.decided_via)
}

#[test]
fn api_approval_ending_decision_fields() {
    // contract: APR-025 (coordinator decision C on #179: fields 16–19 describe the ending decision)
    let mut a = sample("t", r#"{"arguments":{},"server":"ops","tool":"t"}"#);
    a.required_approvals = 2;
    let names = Names::default();
    let alice = decided(&a, 1, Decision::Approve, 5_000);
    let pending = approval(&a, std::slice::from_ref(&alice), &names, false, 16_384);
    assert_eq!(ended(&pending), (None, 0, 0, ""), "unset while pending");
    assert_eq!(pending.approvals_counted, 1);

    a.state = ApprovalState::Approved;
    // Bob reached the quorum; his `at` is earlier than (or equal to) Alice's.
    for bob_at in [4_000, 5_000] {
        let bob = decided(&a, 2, Decision::Approve, bob_at);
        let id = bob.principal_id.unwrap().to_string();
        let shown = approval(&a, &[alice.clone(), bob], &names, false, 16_384);
        let want = (
            Some(id),
            pb::Decision::Approve.into(),
            pb::GrantScope::Once.into(),
            "slack",
        );
        assert_eq!(ended(&shown), want, "the approve that reached the quorum");
        assert_eq!(shown.approvals_counted, 2);
    }

    a.state = ApprovalState::Denied;
    let deny = decided(&a, 3, Decision::Deny, 4_000);
    let id = deny.principal_id.unwrap().to_string();
    let shown = approval(&a, &[alice, deny], &names, false, 16_384);
    let want = (
        Some(id),
        pb::Decision::Deny.into(),
        pb::GrantScope::Once.into(),
        "slack",
    );
    assert_eq!(ended(&shown), want, "the deny");
    assert_eq!(shown.approvals_counted, 1);
}

#[test]
fn apr_025_voided_approve_not_counted() {
    // contract: APR-025
    let mut a = sample("t", r#"{"arguments":{},"server":"ops","tool":"t"}"#);
    a.required_approvals = 2;
    let mut alice = decided(&a, 1, Decision::Approve, 5_000);
    alice.voided = Some((
        TimestampMs::from_millis(6_000),
        fort_core::approval::VoidReason::NoPermission,
    ));
    let bob = decided(&a, 2, Decision::Approve, 6_000);
    let shown = approval(&a, &[alice, bob], &Names::default(), false, 16_384);
    assert_eq!(shown.approvals_counted, 1, "Alice no longer counts");
    let views: Vec<_> = shown
        .decisions
        .iter()
        .map(|d| (d.voided, d.void_reason.as_str()))
        .collect();
    assert_eq!(views, [(true, "no_permission"), (false, "")]);
}

#[test]
fn apr_008_decider_display_escaped() {
    // contract: APR-008 (SPA-403 item 3: a decider's display comes from IdP claims, so it is
    // escaped like every other shown text; the system's "fortd" is unchanged)
    let mut a = sample("t", r#"{"arguments":{},"server":"ops","tool":"t"}"#);
    a.state = ApprovalState::Approved;
    let alice = decided(&a, 1, Decision::Approve, 5_000);
    let raw = "Eve\u{202E}gnp.exe\u{85}\u{200B}";
    let mut names = Names::default();
    names
        .principals
        .insert(alice.principal_id.unwrap(), raw.into());
    let shown = approval(&a, std::slice::from_ref(&alice), &names, false, 16_384);
    let by = shown.decided_by.as_ref().unwrap().display.clone();
    let view = shown.decisions[0]
        .principal
        .as_ref()
        .unwrap()
        .display
        .clone();
    for d in [&by, &view] {
        assert_eq!(d, &escape_text(raw));
        assert!(!d.contains(['\u{202E}', '\u{85}', '\u{200B}']), "{d:?}");
    }
    let mut system = decided(&a, 2, Decision::Approve, 5_000);
    (system.decided_by, system.principal_id) = (ActorRef::system(), None);
    let shown = approval(&a, &[system], &names, false, 16_384);
    assert_eq!(shown.decided_by.unwrap().display, "fortd");
}
