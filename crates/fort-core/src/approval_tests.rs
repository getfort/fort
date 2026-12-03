use std::collections::HashMap;

use super::*;
use crate::ids::AgentId;
use crate::policy_ir::StepUpRequirement;
use crate::reason::codes;

fn agent(n: u128) -> AgentId {
    AgentId::from_ulid(ulid::Ulid::from_parts(1_792_656_000_000, n))
}

fn stop(n: u128) -> StopId {
    StopId::from_ulid(ulid::Ulid::from_parts(1_792_656_000_000, n))
}

fn round_trip<T>(all: &[T])
where
    T: Copy
        + PartialEq
        + std::fmt::Debug
        + std::fmt::Display
        + std::str::FromStr
        + serde::Serialize
        + serde::de::DeserializeOwned,
    T::Err: std::fmt::Debug,
{
    for v in all {
        let text = v.to_string();
        assert_eq!(text.parse::<T>().unwrap(), *v);
        assert_eq!(serde_json::to_string(v).unwrap(), format!("\"{text}\""));
        assert_eq!(
            serde_json::from_str::<T>(&format!("\"{text}\"")).unwrap(),
            *v
        );
    }
    assert!("Nope".parse::<T>().is_err());
}

#[test]
fn text_enums_round_trip() {
    round_trip(ApprovalState::ALL);
    round_trip(RefusalReason::ALL);
    round_trip(Decision::ALL);
    round_trip(GrantScope::ALL);
    round_trip(StepUpVia::ALL);
    round_trip(GrantState::ALL);
    round_trip(ChallengeState::ALL);
    round_trip(StepUpFailure::ALL);
    round_trip(StopVia::ALL);
    assert_eq!(RefusalReason::PolicyChanged.as_str(), "policy_changed");
    assert_eq!(StepUpVia::Probe.as_str(), "probe");
    assert_eq!(StopVia::AdminSocket.as_str(), "admin_socket");
}

#[test]
fn stop_set_covering_prefers_global_then_agent() {
    let (a, b, parent) = (agent(1), agent(2), agent(3));
    let mut set = StopSet::default();
    assert_eq!(set.covering(&a, &[]), None);

    set.agents = HashMap::from([(parent, stop(1))]);
    assert_eq!(set.covering(&a, &[parent]), Some(StopCode::TreeStopped));
    assert_eq!(set.covering(&a, &[]), None);

    set.agents.insert(a, stop(2));
    assert_eq!(set.covering(&a, &[parent]), Some(StopCode::AgentStopped));
    assert_eq!(set.covering(&b, &[]), None);

    set.global = Some(stop(3));
    assert_eq!(set.covering(&b, &[]), Some(StopCode::AllStopped));
    assert_eq!(set.covering(&a, &[parent]), Some(StopCode::AllStopped));
}

#[test]
fn stop_codes_map_to_reason_codes() {
    assert_eq!(StopCode::AllStopped.reason_code(), codes::STOP_ALL);
    assert_eq!(StopCode::AgentStopped.reason_code(), codes::STOP_AGENT);
    assert_eq!(StopCode::TreeStopped.reason_code(), codes::STOP_TREE);
}

#[test]
fn global_stop_target_is_star() {
    // R57
    assert_eq!(StopTarget::All.as_target(), "*");
    let a = agent(9);
    assert_eq!(StopTarget::Agent(a).as_target(), a.to_string());
    assert_eq!(StopScope::from(StopTarget::All), StopScope::All);
}

#[test]
fn slack_ref_debug_hides_nonce() {
    let r = SlackRef {
        channel_id: "C1".into(),
        message_ts: "1.2".into(),
        card_nonce: *b"ABCDEFGHIJKLMNOP",
    };
    assert_eq!(
        format!("{r:?}"),
        r#"SlackRef { channel_id: "C1", message_ts: "1.2", card_nonce: "[redacted]" }"#
    );
}

fn oidc_proof() -> crate::stepup::StepUpProof {
    use crate::stepup::{StepUpEvidence, StepUpProof};
    StepUpProof {
        challenge: Some("01JBC0000000000000000000CH".parse().unwrap()),
        method: StepUpMethod::OidcDevice {
            issuer: "corp".parse().unwrap(),
        },
        principal: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap(),
        binding_digest: BindingDigest::from_bytes([1; 32]),
        verified_at: TimestampMs::from_millis(5),
        auth_time: None,
        groups: vec![],
        evidence: StepUpEvidence::Oidc {
            issuer: "https://idp.example.com".parse().unwrap(),
            subject: "u1".into(),
            id_token_sha256: [0xab; 32],
            nonce_echoed: true,
            acr: None,
        },
    }
}

fn approval() -> Approval {
    Approval {
        id: "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap(),
        org_id: "default".parse().unwrap(),
        project_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGJ".parse().unwrap(),
        agent_id: agent(1),
        generation: Generation::FIRST,
        bundle_hash: crate::ids::BundleHash::NONE,
        opening_apply: None,
        grant_hash: GrantHash::from_bytes([4; 32]),
        server: crate::mcp::ServerRef {
            scheme: "http".into(),
            host: "host.openshell.internal".into(),
            port: 7450,
            path: "/tools/ops/mcp".into(),
        },
        tool: "restart_deployment".into(),
        canonical_call: CanonicalCall::from_jcs(br#"{"arguments":{}}"#.to_vec()).unwrap(),
        rule_ids: vec![],
        required_approvals: 1,
        widen_allowed: true,
        step_up: StepUpRequirement::Any,
        state: ApprovalState::Pending,
        refusal_reason: None,
        requested_at: TimestampMs::from_millis(1),
        expires_at: TimestampMs::from_millis(100),
        decided_at: None,
        origin: ApprovalOrigin {
            sandbox_id: "5f0c2a9e-6b1d-4c3e-9a7f-2d8e1b4c6a90".parse().unwrap(),
            decision_id: "01JBA0000000000000000000AT".parse().unwrap(),
            request_id: "r-1".into(),
        },
        slack: None,
        caller_chain: vec![],
    }
}

/// `oidc_proof()` bound to `decision` and `scope` on `a`, as `OidcStepUp::await_proof` returns it.
fn bound_proof(a: &Approval, decision: Decision, scope: GrantScope) -> crate::stepup::StepUpProof {
    let mut proof = oidc_proof();
    proof.binding_digest = crate::stepup::StepUpBinding {
        approval_id: a.id,
        grant_hash: a.grant_hash,
        decision,
        grant_scope: scope,
        principal: proof.principal,
    }
    .digest();
    proof
}

const AT: TimestampMs = TimestampMs::from_millis(9);

fn human(
    a: &Approval,
    proof: &crate::stepup::StepUpProof,
    decision: Decision,
    scope: GrantScope,
    comment: Option<String>,
) -> Result<ApprovalDecisionRecord, crate::error::InvalidValue> {
    ApprovalDecisionRecord::human(a, proof, decision, scope, comment, AT)
}

// R71: a human decision is always by a principal; only the probe decision is by `system`.
#[test]
fn decision_records_follow_r71() {
    let a = approval();
    let at = AT;
    let proof = bound_proof(&a, Decision::Approve, GrantScope::Run);
    let r = human(
        &a,
        &proof,
        Decision::Approve,
        GrantScope::Run,
        Some("ok".into()),
    )
    .unwrap();
    assert_eq!(r.approval_id, a.id);
    assert_eq!(r.decided_by, ActorRef::principal(proof.principal));
    assert_eq!(r.principal_id, Some(proof.principal));
    assert_eq!(r.via, StepUpVia::Oidc);
    assert_eq!(r.step_up_ref, proof.step_up_ref());
    assert_eq!(
        (r.decision, r.scope, r.at),
        (Decision::Approve, GrantScope::Run, at)
    );

    let deny_run = bound_proof(&a, Decision::Deny, GrantScope::Run);
    assert!(human(&a, &deny_run, Decision::Deny, GrantScope::Run, None).is_err());
    let once = bound_proof(&a, Decision::Approve, GrantScope::Once);
    let long = "é".repeat(MAX_COMMENT_CHARS + 1);
    assert!(human(&a, &once, Decision::Approve, GrantScope::Once, Some(long)).is_err());
    let max = "é".repeat(MAX_COMMENT_CHARS);
    assert!(human(&a, &once, Decision::Approve, GrantScope::Once, Some(max)).is_ok());
}

// R71, O10: the probe's own decision is by `system`, approve, scope run.
#[test]
fn probe_decision_records_follow_r71() {
    let at = AT;
    let id = approval().id;
    let p = ApprovalDecisionRecord::probe(id, "01JBP0000000000000000000PR", at).unwrap();
    assert!(p.decided_by.is_system());
    assert_eq!(p.principal_id, None);
    assert_eq!(
        (p.via, p.decision, p.scope),
        (StepUpVia::Probe, Decision::Approve, GrantScope::Run)
    );
    assert_eq!(
        p.step_up_ref,
        format!("probe:01JBP0000000000000000000PR:{id}")
    );
    assert!(ApprovalDecisionRecord::probe(id, "a:b", at).is_err());
    assert!(ApprovalDecisionRecord::probe(id, "", at).is_err());
}

// contract: APR-011 (a proof completes only the decision it is bound to)
#[test]
fn decision_records_need_the_proof_bound_to_them() {
    let a = approval();
    let proof = bound_proof(&a, Decision::Approve, GrantScope::Once);
    assert!(human(&a, &proof, Decision::Approve, GrantScope::Once, None).is_ok());
    let mut other_call = a.clone();
    other_call.grant_hash = GrantHash::from_bytes([5; 32]);
    let mut other_approval = a.clone();
    other_approval.id = "01JBB3X7K2M9Q4R8S6T0V1W2Y4".parse().unwrap();
    let mut other_principal = proof.clone();
    other_principal.principal = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGK".parse().unwrap();
    let (approve, once) = (Decision::Approve, GrantScope::Once);
    for (what, a, p, decision, scope) in [
        ("scope", &a, &proof, approve, GrantScope::Run),
        ("decision", &a, &proof, Decision::Deny, once),
        ("call", &other_call, &proof, approve, once),
        ("approval", &other_approval, &proof, approve, once),
        ("principal", &a, &other_principal, approve, once),
    ] {
        assert!(human(a, p, decision, scope, None).is_err(), "{what}");
    }
}

#[test]
fn step_up_method_text_form() {
    let oidc = StepUpMethod::OidcDevice {
        issuer: "corp".parse().unwrap(),
    };
    assert_eq!(oidc.as_str(), "oidc_device");
    assert_eq!(
        StepUpMethod::from_parts("oidc_device", oidc.issuer().cloned()).unwrap(),
        oidc
    );
    assert_eq!(
        StepUpMethod::from_parts("slack", None).unwrap(),
        StepUpMethod::Slack
    );
    assert!(StepUpMethod::from_parts("oidc_device", None).is_err());
    assert!(StepUpMethod::from_parts("slack", Some("corp".parse().unwrap())).is_err());
    assert!(StepUpMethod::from_parts("device", None).is_err());
}

#[test]
fn challenge_debug_hides_nonce() {
    let c = StepUpChallenge {
        local_credential_epoch: None,

        id: "01JBC0000000000000000000CH".parse().unwrap(),
        approval_id: "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap(),
        principal_id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap(),
        decision: Decision::Approve,
        scope: GrantScope::Once,
        grant_hash: crate::mcp::GrantHash::from_bytes([2; 32]),
        nonce: "n0nce-s3cret".into(),
        method: StepUpMethod::Slack,
        binding_digest: BindingDigest::from_bytes([3; 32]),
        state: ChallengeState::Waiting,
        failure: None,
        created_at: TimestampMs::from_millis(1),
        expires_at: TimestampMs::from_millis(2),
        consumed_at: None,
    };
    let shown = format!("{c:?}");
    assert!(!shown.contains("s3cret"), "{shown}");
    assert!(shown.starts_with("StepUpChallenge { id: "), "{shown}");
    assert!(shown.contains(r#", nonce: "[redacted]", "#), "{shown}");
}

// R52: a stop reason is 1–256 characters (not bytes); an absent reason is `None`.
#[test]
fn stop_reasons_are_bounded() {
    let longest = "é".repeat(MAX_STOP_REASON_CHARS);
    assert_eq!(StopReason::sanitized(&longest).unwrap().as_str(), longest);
    let over = "x".repeat(MAX_STOP_REASON_CHARS + 1);
    assert_eq!(
        StopReason::sanitized(&over).unwrap().as_str(),
        &over[..MAX_STOP_REASON_CHARS]
    );
    let r = StopReason::sanitized("disk full").unwrap();
    assert_eq!(serde_json::to_string(&r).unwrap(), r#""disk full""#);
    assert_eq!(r.to_string(), "disk full");
    assert_eq!(String::from(r), "disk full");
}

// A stop is never refused because of its reason (fail closed): `sanitized` is the only
// constructor, and it drops what could mislead a terminal or Slack and truncates. There is no
// `Deserialize` or `FromStr`, so a DTO or CLI parser cannot refuse a stop over its reason.
#[test]
fn stop_reasons_sanitise_instead_of_refusing() {
    let long = format!("signal canary_hit: {}", "é".repeat(300));
    let reason = StopReason::sanitized(&long).unwrap();
    assert_eq!(reason.as_str().chars().count(), MAX_STOP_REASON_CHARS);
    assert!(long.starts_with(reason.as_str()));
    let shown = StopReason::sanitized("rm\u{202e}txt.exe\n\x1b[31mred\u{7f}").unwrap();
    assert_eq!(shown.as_str(), "rmtxt.exe[31mred");
    let invisible = "a\u{2028}b\u{2029}c\u{200b}d\u{feff}e\u{2060}f\u{e0041}g\u{e007f}h\u{85}i";
    assert_eq!(
        StopReason::sanitized(invisible).unwrap().as_str(),
        "abcdefghi"
    );
    let format = "a\u{ad}b\u{34f}c\u{180e}d\u{2061}e\u{206a}f\u{fff9}g\u{1d173}h\u{e0100}i\u{3164}j\u{115f}k\u{ffa0}l\u{2800}m";
    assert_eq!(
        StopReason::sanitized(format).unwrap().as_str(),
        "abcdefghijklm"
    );
    for blank in ["\u{3164}\u{3164}", "\u{2800}", "\u{ad}", "\u{1160}"] {
        assert_eq!(StopReason::sanitized(blank), None, "{blank:?}");
    }
    // Joiners and emoji variation selectors are part of real text.
    for kept in ["می\u{200c}خواهم", "👩\u{200d}💻", "⛔\u{fe0f}"] {
        assert_eq!(StopReason::sanitized(kept).unwrap().as_str(), kept);
    }
    for empty in ["", "\n\t", "\u{2066}", "\u{feff}\u{200b}"] {
        assert_eq!(StopReason::sanitized(empty), None, "{empty:?}");
    }
    // Visible text outside ASCII is kept.
    assert_eq!(
        StopReason::sanitized("arrêt ⛔").unwrap().as_str(),
        "arrêt ⛔"
    );
}

#[test]
fn stop_scope_text_form() {
    let a = agent(4);
    assert_eq!(
        (StopScope::All.as_str(), StopScope::All.target()),
        ("all", "*".to_owned())
    );
    assert_eq!(StopScope::from_parts("all", "*").unwrap(), StopScope::All);
    let s = StopScope::Agent(a);
    assert_eq!(StopScope::from_parts(s.as_str(), &s.target()).unwrap(), s);
    for (scope, target) in [("all", "x"), ("agent", "*"), ("agents", "*")] {
        assert!(
            StopScope::from_parts(scope, target).is_err(),
            "{scope} {target}"
        );
    }
}

#[test]
fn inconsistent_proofs_make_no_record() {
    let a = approval();
    let mut no_challenge = bound_proof(&a, Decision::Approve, GrantScope::Once);
    no_challenge.challenge = None;
    let mut slack_method = bound_proof(&a, Decision::Approve, GrantScope::Once);
    slack_method.method = StepUpMethod::Slack;
    slack_method.challenge = None;
    for p in [no_challenge, slack_method] {
        assert!(!p.is_consistent());
        assert!(human(&a, &p, Decision::Approve, GrantScope::Once, None).is_err());
    }
}
