use sha2::{Digest, Sha256};

use super::{StepUpBinding, StepUpEvidence, StepUpProof};
use crate::approval::{BindingDigest, ChallengeId, Decision, GrantScope, StepUpMethod, StepUpVia};
use crate::ids::{IssuerName, IssuerUrl, PrincipalId, SlackTeamId, SlackUserId};
use crate::mcp::GrantHash;
use crate::time::TimestampMs;

fn binding() -> StepUpBinding {
    StepUpBinding {
        approval_id: "01JBB3X7K2M9Q4R8S6T0V1W2Y3".parse().unwrap(),
        grant_hash: GrantHash::from_bytes([0xab; 32]),
        decision: Decision::Approve,
        grant_scope: GrantScope::Run,
        principal: "01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".parse().unwrap(),
    }
}

#[test]
fn binding_jcs_matches_serde_jcs() {
    let b = binding();
    assert_eq!(b.jcs().into_bytes(), serde_jcs::to_vec(&b).unwrap());
}

#[test]
fn binding_digest_is_domain_separated_sha256() {
    let b = binding();
    let mut h = Sha256::new();
    h.update(b"fort/step-up/v1");
    h.update([0u8]);
    h.update(serde_jcs::to_vec(&b).unwrap());
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(b.digest(), BindingDigest::from_bytes(expected));
    // Golden vector (design/03 §2.4), computed outside Rust.
    assert_eq!(
        b.digest().to_string(),
        "86f5f611379200a55b2d59f41b66432d671a7f1af8755f68c909874f5e298e92"
    );
}

#[test]
fn binding_digest_changes_with_every_field() {
    let base = binding().digest();
    let mut b = binding();
    b.decision = Decision::Deny;
    assert_ne!(b.digest(), base);
    let mut b = binding();
    b.grant_scope = GrantScope::Once;
    assert_ne!(b.digest(), base);
    let mut b = binding();
    b.grant_hash = GrantHash::from_bytes([0xac; 32]);
    assert_ne!(b.digest(), base);
    let mut b = binding();
    b.principal = "01JB8Z5Q3W4X6Y7Z8A9BCDEFGJ".parse::<PrincipalId>().unwrap();
    assert_ne!(b.digest(), base);
    let mut b = binding();
    b.approval_id = "01JBB3X7K2M9Q4R8S6T0V1W2Y4".parse().unwrap();
    assert_ne!(b.digest(), base);
}

fn proof(
    evidence: StepUpEvidence,
    method: StepUpMethod,
    challenge: Option<ChallengeId>,
) -> StepUpProof {
    StepUpProof {
        challenge,
        method,
        principal: binding().principal,
        binding_digest: binding().digest(),
        verified_at: TimestampMs::from_millis(1),
        auth_time: None,
        groups: vec![],
        evidence,
    }
}

#[test]
fn proof_via_and_step_up_ref() {
    let challenge: ChallengeId = "01JBC0000000000000000000CH".parse().unwrap();
    let mut token_hash = [0u8; 32];
    token_hash[0] = 0xde;
    token_hash[1] = 0xad;
    let oidc = proof(
        StepUpEvidence::Oidc {
            issuer: IssuerUrl::new("https://idp.example.com").unwrap(),
            subject: "u1".into(),
            id_token_sha256: token_hash,
            nonce_echoed: true,
            acr: None,
        },
        StepUpMethod::OidcDevice {
            issuer: IssuerName::new("corp").unwrap(),
        },
        Some(challenge),
    );
    assert_eq!(oidc.via(), StepUpVia::Oidc);
    assert_eq!(
        oidc.step_up_ref(),
        format!("oidc:{challenge}:dead000000000000")
    );

    let slack = proof(
        StepUpEvidence::Slack {
            team: SlackTeamId::new("T0123").unwrap(),
            user: SlackUserId::new("U0456").unwrap(),
            action_ts: "1.0".into(),
            message_ts: "2.0".into(),
        },
        StepUpMethod::Slack,
        None,
    );
    assert_eq!(slack.via(), StepUpVia::Slack);
    assert_eq!(slack.step_up_ref(), "slack:1.0:U0456:2.0");
}

/// The stored Slack reference keeps the designed format byte for byte (design/03 §2.1, owner
/// decision 2a): a format regression guard, since decision records already hold this string.
#[test]
fn slack_step_up_ref_is_the_designed_reference() {
    let slack = proof(
        StepUpEvidence::Slack {
            team: SlackTeamId::new("T0123").unwrap(),
            user: SlackUserId::new("U0456").unwrap(),
            action_ts: "1792656000.000100".into(),
            message_ts: "1792655000.000200".into(),
        },
        StepUpMethod::Slack,
        None,
    );
    assert_eq!(
        slack.step_up_ref(),
        "slack:1792656000.000100:U0456:1792655000.000200"
    );
}

#[test]
fn identity_ids_validate() {
    assert!(SlackTeamId::new("E12").is_ok());
    assert!(SlackTeamId::new("U12").is_err());
    assert!(SlackUserId::new("W12AB").is_ok());
    assert!(SlackUserId::new("W1").is_err());
    assert!(SlackUserId::new("w12").is_err());
    assert!(SlackTeamId::new("Tab").is_err());
    assert!(SlackUserId::new("U1-2").is_err());
    assert!(IssuerName::new("corp-sso").is_ok());
    assert!(IssuerName::new("Corp").is_err());
    assert!(IssuerUrl::new("https://idp example").is_err());
}

#[test]
fn device_start_debug_hides_user_code() {
    let d = super::DeviceStart {
        user_code: "WDJB-MJHT".into(),
        verification_uri: "https://idp.example.com/device".into(),
        verification_uri_complete: Some("https://idp.example.com/device?code=WDJB-MJHT".into()),
        expires_in: std::time::Duration::from_mins(10),
        interval: std::time::Duration::from_secs(5),
    };
    assert_eq!(
        format!("{d:?}"),
        "DeviceStart { user_code: \"[redacted]\", verification_uri: \"https://idp.example.com/device\", \
         verification_uri_complete: Some(\"[redacted]\"), expires_in: 600s, interval: 5s }"
    );
}

#[test]
fn group_keys_validate_on_deserialise() {
    use crate::ids::GroupKey;
    let ok: GroupKey = serde_json::from_str(r#"{"issuer":"https://x","name":"sre"}"#).unwrap();
    assert_eq!(ok.name, "sre");
    for bad in [
        r#"{"issuer":"https://x","name":""}"#,
        r#"{"issuer":"https://x","name":"a","extra":1}"#,
        r#"{"issuer":"bad issuer","name":"a"}"#,
    ] {
        assert!(serde_json::from_str::<GroupKey>(bad).is_err(), "{bad}");
    }
    let long = format!(r#"{{"issuer":"https://x","name":"{}"}}"#, "a".repeat(257));
    assert!(serde_json::from_str::<GroupKey>(&long).is_err());
}

// R108: one mapping from step-up errors to the challenge's stored failure.
#[test]
fn step_up_errors_map_to_challenge_failures() {
    use super::StepUpError as E;
    use crate::approval::StepUpFailure as F;
    let cases = [
        (E::InvalidToken, Some(F::InvalidToken)),
        (E::NonceMissing, Some(F::NonceMissing)),
        (E::NonceMismatch, Some(F::NonceMismatch)),
        (E::SubjectMismatch, Some(F::SubjectMismatch)),
        (
            E::StaleAuthentication(std::time::Duration::from_secs(121)),
            Some(F::StaleAuth),
        ),
        (E::AuthTimeMissing, Some(F::StaleAuth)),
        (E::IdpDenied, Some(F::AccessDenied)),
        (E::IdpUnavailable, Some(F::IdpUnavailable)),
        (E::Expired, Some(F::Expired)),
        (E::MethodUnavailable, Some(F::Ineligible)),
        (E::PrincipalDisabled, Some(F::Ineligible)),
        (E::NotChallenger, None),
        (E::AlreadyConsumed, None),
        (E::BindingMismatch, None),
        (E::SlackUserNotLinked, None),
        (E::SlackGroupsStale, None),
        (E::Internal, None),
    ];
    for (err, failure) in cases {
        assert_eq!(err.failure(), failure, "{err:?}");
    }
}

#[test]
fn auth_017_binding_digest_unchanged() {
    // contract: AUTH-017
    assert_eq!(
        binding().digest().to_string(),
        "86f5f611379200a55b2d59f41b66432d671a7f1af8755f68c909874f5e298e92"
    );
    let epoch = crate::local_auth::CredentialEpoch::new(3).unwrap();
    let challenge = "01JBC0000000000000000000CH".parse().unwrap();
    let mut p = proof(
        StepUpEvidence::LocalPassword {
            credential_epoch: epoch,
        },
        StepUpMethod::LocalPassword,
        Some(challenge),
    );
    assert!(p.is_consistent());
    assert_eq!(p.step_up_ref(), format!("local_password:{challenge}:3"));
    assert_eq!(p.via(), StepUpVia::LocalPassword);
    p.auth_time = Some(TimestampMs::from_millis(0));
    assert!(!p.is_consistent());
    p.auth_time = None;
    p.challenge = None;
    assert!(!p.is_consistent());
}

#[test]
fn local_method_rejects_issuer_and_group_evidence() {
    // contract: AUTH-014, AUTH-017
    let epoch = crate::local_auth::CredentialEpoch::new(1).unwrap();
    let challenge = "01JBC0000000000000000000CH".parse().unwrap();
    assert_eq!(
        StepUpMethod::from_parts("local_password", None).unwrap(),
        StepUpMethod::LocalPassword
    );
    assert!(StepUpMethod::from_parts("local_password", Some("corp".parse().unwrap())).is_err());
    let mut p = proof(
        StepUpEvidence::LocalPassword {
            credential_epoch: epoch,
        },
        StepUpMethod::LocalPassword,
        Some(challenge),
    );
    p.groups
        .push(crate::ids::GroupKey::new("https://idp.example".parse().unwrap(), "admins").unwrap());
    assert!(!p.is_consistent());
}
