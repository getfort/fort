use fort_core::BundleHash;
use fort_core::identity::{AuthzTarget, Permission};
use fort_core::policy_ir::{AgentName, IrHash, ProjectName, RuleId};
use fort_warden_policy::diff::{ChangeClass, DiffChange, DiffCode, DiffReport, DiffSide};
use sha2::{Digest, Sha256};

use super::apply_stepup_snapshot::{MAX_SNAPSHOT, TooLarge, build};

fn side(n: u8) -> DiffSide {
    DiffSide {
        bundle_hash: BundleHash::from_bytes([n; 32]),
        ir_hash: IrHash::from_bytes([n; 32]),
    }
}

fn change(
    code: u16,
    class: ChangeClass,
    project: Option<&str>,
    agent: Option<&str>,
    rule: Option<&str>,
    msg: &str,
) -> DiffChange {
    DiffChange {
        code: DiffCode(code),
        class,
        project: project.map(|p| ProjectName::new(p).unwrap()),
        agent: agent.map(|a| AgentName::new(a).unwrap()),
        rule: rule.map(|r| RuleId::new(r).unwrap()),
        file: None,
        line: 0,
        column: 0,
        message: msg.to_owned(),
        before: None,
        after: None,
    }
}

fn report(changes: Vec<DiffChange>) -> DiffReport {
    DiffReport {
        from: side(1),
        to: side(2),
        semantic_change: true,
        widenings: u32::try_from(
            changes
                .iter()
                .filter(|c| c.class == ChangeClass::Widening)
                .count(),
        )
        .unwrap(),
        changes,
    }
}

fn reqs() -> Vec<(Permission, AuthzTarget, String)> {
    vec![
        (
            Permission::PolicyApply,
            AuthzTarget::System,
            "bundle".to_owned(),
        ),
        (
            Permission::PolicyApply,
            AuthzTarget::System,
            "bundle".to_owned(),
        ),
    ]
}

// contract: AUTH-019
#[test]
#[allow(clippy::too_many_lines, reason = "one report, each class of change")]
fn auth_019_snapshot_lists_only_widenings_in_the_reports_order() {
    let r = report(vec![
        change(
            101,
            ChangeClass::Widening,
            Some("proj"),
            Some("worker"),
            Some("proj/agents/worker#restart"),
            "adds an allow",
        ),
        change(
            190,
            ChangeClass::Widening,
            Some("proj"),
            Some("worker"),
            None,
            "not proven harmless",
        ),
        change(
            102,
            ChangeClass::Narrowing,
            Some("proj"),
            None,
            None,
            "removes an allow",
        ),
        change(103, ChangeClass::Other, None, None, None, "renames"),
        change(104, ChangeClass::Widening, None, None, None, "bundle level"),
    ]);
    let s = build(
        &r,
        &reqs(),
        Some(IrHash::from_bytes([1; 32])),
        IrHash::from_bytes([2; 32]),
    )
    .unwrap();
    let got: Vec<_> = s
        .widenings
        .iter()
        .map(|w| {
            (
                w.d_code.as_str(),
                w.scope.as_str(),
                w.subject.as_str(),
                w.detail.as_str(),
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "D101",
                "proj",
                "worker#proj/agents/worker#restart",
                "adds an allow"
            ),
            ("D190", "proj", "worker", "not proven harmless"),
            ("D104", "", "", "bundle level"),
        ]
    );
    // Requirements are `permission@scope`, sorted and unique.
    assert_eq!(s.requirements, ["policy:apply@global"]);
}

// contract: AUTH-019
#[test]
fn auth_019_snapshot_is_deterministic_jcs_and_its_digest_is_of_its_bytes() {
    let r = report(vec![change(
        101,
        ChangeClass::Widening,
        Some("proj"),
        Some("worker"),
        None,
        "adds an allow",
    )]);
    let a = build(&r, &reqs(), None, IrHash::from_bytes([2; 32])).unwrap();
    let b = build(&r, &reqs(), None, IrHash::from_bytes([2; 32])).unwrap();
    assert_eq!(a.json, b.json);
    assert_eq!(
        a.digest,
        <[u8; 32]>::from(Sha256::digest(a.json.as_bytes()))
    );
    // No base bundle is the empty string; keys are in JCS order.
    let v: serde_json::Value = serde_json::from_str(&a.json).unwrap();
    assert_eq!(v["base_ir_hash"], "");
    assert_eq!(serde_jcs::to_vec(&v).unwrap(), a.json.as_bytes());
    // Another diff or another environment (another ir hash) is another digest.
    let other = build(&r, &reqs(), None, IrHash::from_bytes([3; 32])).unwrap();
    assert_ne!(a.digest, other.digest);
    let other = build(&report(vec![]), &reqs(), None, IrHash::from_bytes([2; 32])).unwrap();
    assert_ne!(a.digest, other.digest);
}

// contract: AUTH-019
#[test]
fn auth_019_oversized_snapshot_is_refused_not_truncated() {
    let many = |n: usize| {
        report(
            (0..n)
                .map(|i| {
                    change(
                        101,
                        ChangeClass::Widening,
                        Some("proj"),
                        Some("worker"),
                        Some(&format!("proj/agents/worker#r{i}")),
                        &"x".repeat(1_000),
                    )
                })
                .collect(),
        )
    };
    let ok = build(&many(40), &reqs(), None, IrHash::from_bytes([2; 32])).unwrap();
    assert!(ok.json.len() <= MAX_SNAPSHOT);
    assert_eq!(ok.widenings.len(), 40);
    assert_eq!(
        build(&many(70), &reqs(), None, IrHash::from_bytes([2; 32])).unwrap_err(),
        TooLarge
    );
}
