use sha2::{Digest, Sha256};

use super::{ApplyBinding, ApplyPurpose, StepUpBinding};
use crate::approval::{ChallengeId, Decision, GrantScope};
use crate::ids::{BundleHash, PrincipalId};
use crate::mcp::GrantHash;

fn principal(c: char) -> PrincipalId {
    format!("01JB8Z5Q3W4X6Y7Z8A9BCDEFG{}", c.to_ascii_uppercase())
        .parse()
        .unwrap()
}

fn binding() -> ApplyBinding {
    ApplyBinding {
        purpose: ApplyPurpose::Apply,
        bundle_hash: BundleHash::from_bytes([0xaa; 32]),
        base_hash: Some(BundleHash::from_bytes([0xbb; 32])),
        widening_digest: [0xcc; 32],
        principal: principal('H'),
    }
}

// contract: AUTH-019
#[test]
fn auth_019_apply_binding_digest_changes_per_field() {
    let base = binding();
    let swaps: Vec<(&str, ApplyBinding)> = vec![
        (
            "purpose",
            ApplyBinding {
                purpose: ApplyPurpose::Preapprove,
                ..binding()
            },
        ),
        (
            "bundle",
            ApplyBinding {
                bundle_hash: BundleHash::from_bytes([0x01; 32]),
                ..binding()
            },
        ),
        (
            "base",
            ApplyBinding {
                base_hash: Some(BundleHash::from_bytes([0x02; 32])),
                ..binding()
            },
        ),
        (
            "no base",
            ApplyBinding {
                base_hash: None,
                ..binding()
            },
        ),
        (
            "widening digest",
            ApplyBinding {
                widening_digest: [0x03; 32],
                ..binding()
            },
        ),
        (
            "principal",
            ApplyBinding {
                principal: principal('J'),
                ..binding()
            },
        ),
    ];
    let id = ChallengeId::from_ulid(ulid::Ulid::from_parts(1, 2));
    for (field, other) in swaps {
        assert_ne!(base.digest(), other.digest(), "{field}");
        assert_ne!(base.hash(), other.hash(), "{field}");
        assert_ne!(
            base.challenge_binding(id),
            other.challenge_binding(id),
            "{field}"
        );
    }
    // The challenge id is part of what the IdP-bound digest covers.
    let other_id = ChallengeId::from_ulid(ulid::Ulid::from_parts(1, 3));
    assert_ne!(base.challenge_binding(id), base.challenge_binding(other_id));
}

// contract: AUTH-019
#[test]
fn auth_019_apply_binding_is_domain_separated_sha256_of_its_jcs() {
    let b = binding();
    let jcs = format!(
        r#"{{"base_hash":"{}","bundle_hash":"{}","principal":"{}","purpose":"apply","widening_digest":"{}"}}"#,
        "bb".repeat(32),
        "aa".repeat(32),
        b.principal,
        "cc".repeat(32),
    );
    let mut h = Sha256::new();
    h.update(b"fort/step-up/apply/v1");
    h.update([0u8]);
    h.update(jcs.as_bytes());
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(b.digest().as_bytes(), &expected);
    assert_eq!(b.hash(), GrantHash::from_bytes(expected));
    // No base bundle is the empty string.
    let none = ApplyBinding {
        base_hash: None,
        ..binding()
    };
    let jcs = jcs.replace(&"bb".repeat(32), "");
    let mut h = Sha256::new();
    h.update(b"fort/step-up/apply/v1");
    h.update([0u8]);
    h.update(jcs.as_bytes());
    let expected: [u8; 32] = h.finalize().into();
    assert_eq!(none.digest().as_bytes(), &expected);
}

// contract: AUTH-019
#[test]
fn auth_019_apply_and_approval_bindings_do_not_collide() {
    // The IdP-bound digest is an approval-shaped `StepUpBinding` over the apply hash, in the
    // approval domain; the apply digest itself is in the apply domain, so no approval binding
    // can equal an apply binding.
    let b = binding();
    let id = ChallengeId::from_ulid(ulid::Ulid::from_parts(7, 9));
    let as_approval = StepUpBinding {
        approval_id: crate::approval::ApprovalId::from_ulid(id.ulid()),
        grant_hash: b.hash(),
        decision: Decision::Approve,
        grant_scope: GrantScope::Once,
        principal: b.principal,
    };
    assert_eq!(b.challenge_binding(id), as_approval.digest());
    assert_ne!(b.digest(), as_approval.digest());
}

// contract: AUTH-019
#[test]
fn apply_purpose_text_forms() {
    assert_eq!(ApplyPurpose::Apply.as_str(), "apply");
    assert_eq!(ApplyPurpose::Preapprove.as_str(), "preapprove");
    assert_eq!("apply".parse::<ApplyPurpose>(), Ok(ApplyPurpose::Apply));
    assert_eq!(
        "preapprove".parse::<ApplyPurpose>(),
        Ok(ApplyPurpose::Preapprove)
    );
    assert!("approve".parse::<ApplyPurpose>().is_err());
}
