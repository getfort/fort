//! The validate-phase decision table (design/07 §3.4, vectors I1–I23).

use fort_core::control_plane::{
    ConfigWriteShape, ControlPlaneOp, ForbiddenMethod, GuardDecision, GuardReason, PolicyShape,
    RuntimePrincipal, SandboxCreateView,
};
use fort_core::write_intent::WriteKind;
use fort_warden_gate::control_plane::{GuardBuildError, GuardLimits};

use crate::support::{
    HASH, NAME, WS, config, create, deny, env, op_id, operator, operator_with, sandbox, shape,
    try_env, user,
};

fn create_op(id: Option<fort_core::runtime::OpId>) -> ControlPlaneOp {
    ControlPlaneOp::CreateSandbox(create(id))
}

#[tokio::test]
async fn icp_001_operator_and_intent() {
    // contract: ICP-001
    let e = env();
    let id = op_id(1);
    // I3, I4, I5: anyone but the pinned operator is refused and leaves the intent.
    e.intent(WriteKind::CreateSandbox, id, WS, NAME, HASH);
    let other = operator_with(&"b".repeat(64));
    let r = GuardReason::OperatorNotPinned;
    assert_eq!(e.check(create_op(Some(id)), other).await, deny(r));
    let r = GuardReason::CallerNotFortd;
    assert_eq!(e.check(create_op(Some(id)), user("oidc")).await, deny(r));
    assert_eq!(
        e.check(create_op(Some(id)), user("local_dev")).await,
        deny(r)
    );
    assert_eq!(e.intents.len(), 1);
    // I1: the pinned operator with the intent is allowed and consumes it.
    let ok = GuardDecision::Allow;
    assert_eq!(e.check(create_op(Some(id)), operator()).await, ok);
    assert!(e.intents.is_empty());
    // I17: a sandbox policy update.
    let id = op_id(2);
    e.intent(WriteKind::UpdatePolicy, id, WS, NAME, HASH);
    let update = config(Some(id), ConfigWriteShape::SandboxPolicy(shape()));
    assert_eq!(e.check(update, operator()).await, ok);
    // I23: `CreateProvider`.
    let id = op_id(3);
    e.intent(WriteKind::CreateProvider, id, WS, "github", "");
    let provider = ControlPlaneOp::ProviderWrite {
        kind: WriteKind::CreateProvider,
        request_id: Some(id),
        workspace: WS.into(),
        target: "github".into(),
    };
    assert_eq!(e.check(provider, operator()).await, ok);
    // `DeleteSandbox`.
    let id = op_id(4);
    e.intent(WriteKind::DeleteSandbox, id, WS, NAME, "");
    let delete = crate::support::delete(id, NAME);
    assert_eq!(e.check(delete, operator()).await, ok);
    assert!(e.intents.is_empty());
}

#[tokio::test]
async fn icp_002_always_denied() {
    // contract: ICP-002
    let e = env();
    e.intent(WriteKind::CreateSandbox, op_id(1), WS, NAME, HASH);
    // I21, I22: every forbidden method, even from the pinned operator holding an intent.
    for m in ForbiddenMethod::ALL {
        let op = ControlPlaneOp::Forbidden { method: *m };
        let got = e.check(op, operator()).await;
        assert_eq!(got, deny(GuardReason::Forbidden(*m)), "{m:?}");
        assert_eq!(
            GuardReason::Forbidden(*m).code(),
            format!("forbidden_{}", m.as_str())
        );
    }
    assert_eq!(e.intents.len(), 1);
}

#[tokio::test]
async fn icp_002_update_config() {
    // contract: ICP-002
    let e = env();
    let id = op_id(1);
    e.intent(WriteKind::UpdatePolicy, id, WS, NAME, HASH);
    let setting = |key: &str, auto_approval| ConfigWriteShape::Setting {
        key: key.into(),
        auto_approval,
    };
    let cases = [
        // I12, and I14 (a global write that also sets auto-approval arrives as `Global`).
        (ConfigWriteShape::Global, GuardReason::GlobalPolicyForbidden),
        // I13.
        (
            setting("proposal_approval_mode", true),
            GuardReason::AutoApprovalForbidden,
        ),
        (
            setting("proposal_approval_mode", false),
            GuardReason::SettingsForbidden,
        ),
        (setting("other", false), GuardReason::SettingsForbidden),
        (
            ConfigWriteShape::DeleteSetting,
            GuardReason::SettingsForbidden,
        ),
        // I15.
        (
            ConfigWriteShape::MergeOperations,
            GuardReason::MergeOperationsForbidden,
        ),
        (ConfigWriteShape::Empty, GuardReason::MalformedOperation),
    ];
    for (shape, reason) in cases {
        let got = e.check(config(Some(id), shape.clone()), operator()).await;
        assert_eq!(got, deny(reason), "{shape:?}");
    }
    // I16: a supervisor syncing a policy.
    let policy = config(Some(id), ConfigWriteShape::SandboxPolicy(shape()));
    let r = GuardReason::SandboxPolicySyncForbidden;
    assert_eq!(e.check(policy, sandbox()).await, deny(r));
    assert_eq!(e.intents.len(), 1);
}

#[tokio::test]
async fn icp_002_policy_analysis() {
    // contract: ICP-002
    let e = env();
    let analysis = |has_proposals| ControlPlaneOp::PolicyAnalysis { has_proposals };
    // I18.
    let got = e.check(analysis(false), sandbox()).await;
    assert_eq!(got, GuardDecision::Allow);
    // I19.
    let r = GuardReason::PolicyProposalsForbidden;
    assert_eq!(e.check(analysis(true), sandbox()).await, deny(r));
    assert_eq!(e.check(analysis(true), operator()).await, deny(r));
    // I20.
    let r = GuardReason::AnalysisRequiresSandbox;
    assert_eq!(e.check(analysis(false), operator()).await, deny(r));
    assert_eq!(e.check(analysis(false), user("oidc")).await, deny(r));
}

#[tokio::test]
async fn icp_002_service_exposure() {
    // contract: ICP-002
    let e = env();
    let id = op_id(1);
    e.intent(WriteKind::CreateSandbox, id, WS, NAME, HASH);
    // I9: a create that exposes a service.
    let mut v = create(Some(id));
    v.service_exposures = 1;
    let r = GuardReason::ServiceExposureForbidden;
    let got = e.check(ControlPlaneOp::CreateSandbox(v), operator()).await;
    assert_eq!(got, deny(r));
    let expose = ControlPlaneOp::Forbidden {
        method: ForbiddenMethod::ExposeService,
    };
    let r = GuardReason::Forbidden(ForbiddenMethod::ExposeService);
    assert_eq!(e.check(expose, operator()).await, deny(r));
    assert_eq!(r.code(), "forbidden_expose_service");
    assert_eq!(e.intents.len(), 1);
}

#[tokio::test]
async fn icp_004_intent_single_use() {
    // contract: ICP-004
    let e = env();
    let id = op_id(1);
    e.intent(WriteKind::CreateSandbox, id, WS, NAME, HASH);
    // I6: no `request_id`.
    let r = GuardReason::RequestIdRequired;
    assert_eq!(e.check(create_op(None), operator()).await, deny(r));
    // A shape denial leaves the intent for the corrected write.
    let mut bad = create(Some(id));
    bad.uses_workload_template = true;
    let got = e
        .check(ControlPlaneOp::CreateSandbox(bad), operator())
        .await;
    assert_eq!(got, deny(GuardReason::WorkloadTemplateForbidden));
    // I1, then I2: the replay finds no intent.
    let got = e.check(create_op(Some(id)), operator()).await;
    assert_eq!(got, GuardDecision::Allow);
    let got = e.check(create_op(Some(id)), operator()).await;
    assert_eq!(got, deny(GuardReason::NoWriteIntent));
    // I7: the annotation is not the registered fingerprint; the intent stays for the real one.
    let id = op_id(2);
    e.intent(WriteKind::CreateSandbox, id, WS, NAME, "sha256:ff");
    let got = e.check(create_op(Some(id)), operator()).await;
    assert_eq!(got, deny(GuardReason::NoWriteIntent));
    let mut real = create(Some(id));
    real.annotations
        .insert("fort.io/intent-hash".into(), "sha256:ff".into());
    let got = e
        .check(ControlPlaneOp::CreateSandbox(real), operator())
        .await;
    assert_eq!(got, GuardDecision::Allow);
    // An intent older than `intent_ttl` admits nothing.
    let id = op_id(3);
    e.intent(WriteKind::CreateSandbox, id, WS, NAME, HASH);
    e.clock.advance(GuardLimits::default().intent_ttl * 2);
    let got = e.check(create_op(Some(id)), operator()).await;
    assert_eq!(got, deny(GuardReason::NoWriteIntent));
}

/// Every op the guard can be asked about, each with a matching intent registered.
fn every_op(e: &crate::support::Env) -> Vec<ControlPlaneOp> {
    let mut ops = vec![
        create_op(Some(op_id(1))),
        crate::support::delete(op_id(2), NAME),
        config(Some(op_id(3)), ConfigWriteShape::SandboxPolicy(shape())),
        ControlPlaneOp::PolicyAnalysis {
            has_proposals: true,
        },
        ControlPlaneOp::PolicyAnalysis {
            has_proposals: false,
        },
        ControlPlaneOp::Malformed {
            method: "CreateSandbox".into(),
            detail: "bad json",
        },
    ];
    e.intent(WriteKind::CreateSandbox, op_id(1), WS, NAME, HASH);
    e.intent(WriteKind::DeleteSandbox, op_id(2), WS, NAME, "");
    e.intent(WriteKind::UpdatePolicy, op_id(3), WS, NAME, HASH);
    for (n, kind) in [
        WriteKind::CreateProvider,
        WriteKind::UpdateProvider,
        WriteKind::DeleteProvider,
        WriteKind::ImportProviderProfiles,
        WriteKind::UpdateProviderProfiles,
        WriteKind::DeleteProviderProfile,
        WriteKind::ConfigureProviderRefresh,
        WriteKind::RotateProviderCredential,
        WriteKind::DeleteProviderRefresh,
    ]
    .into_iter()
    .enumerate()
    {
        let id = op_id(10 + u8::try_from(n).unwrap());
        e.intent(kind, id, WS, "github", "");
        ops.push(ControlPlaneOp::ProviderWrite {
            kind,
            request_id: Some(id),
            workspace: WS.into(),
            target: "github".into(),
        });
    }
    ops.extend(
        ForbiddenMethod::ALL
            .iter()
            .map(|m| ControlPlaneOp::Forbidden { method: *m }),
    );
    for s in [
        ConfigWriteShape::Global,
        ConfigWriteShape::MergeOperations,
        ConfigWriteShape::DeleteSetting,
        ConfigWriteShape::Empty,
    ] {
        ops.push(config(Some(op_id(3)), s));
    }
    ops
}

#[tokio::test]
async fn icp_006_guard_fails_closed() {
    // contract: ICP-006
    let e = env();
    let r = GuardReason::MalformedOperation;
    let malformed = ControlPlaneOp::Malformed {
        method: "CreateSandbox".into(),
        detail: "bad json",
    };
    assert_eq!(e.check(malformed, operator()).await, deny(r));
    // A provider write naming a sandbox kind could spend a create's intent without the shape
    // checks: it is malformed, and the intent stays.
    e.intent(WriteKind::CreateSandbox, op_id(9), WS, NAME, HASH);
    let sneaky = ControlPlaneOp::ProviderWrite {
        kind: WriteKind::CreateSandbox,
        request_id: Some(op_id(9)),
        workspace: WS.into(),
        target: NAME.into(),
    };
    assert_eq!(e.check(sneaky, operator()).await, deny(r));
    assert_eq!(e.intents.len(), 1);
    // Every op × every caller but the pinned operator: only a sandbox's analysis without
    // proposals is allowed, though each write has its intent.
    let callers = [
        RuntimePrincipal::Anonymous,
        RuntimePrincipal::Unknown,
        RuntimePrincipal::Peer {
            replica_id: "r1".into(),
        },
        operator_with(""),
        operator_with(&"0".repeat(64)),
        user("oidc"),
        user("local_dev"),
        user("mtls"),
        sandbox(),
    ];
    for caller in callers {
        for op in every_op(&e) {
            let allowed = e.check(op.clone(), caller.clone()).await == GuardDecision::Allow;
            let expected = caller == sandbox()
                && op
                    == ControlPlaneOp::PolicyAnalysis {
                        has_proposals: false,
                    };
            assert_eq!(allowed, expected, "{op:?} from {caller:?}");
        }
    }
    // An empty fingerprint is never pinned, even if configured.
    let e = try_env(GuardLimits::default(), &[""]).unwrap();
    e.intent(WriteKind::CreateSandbox, op_id(1), WS, NAME, HASH);
    let got = e.check(create_op(Some(op_id(1))), operator_with("")).await;
    assert_eq!(got, deny(GuardReason::OperatorNotPinned));
}

/// `shape()` with `edit` applied.
fn policy(edit: impl FnOnce(&mut PolicyShape)) -> PolicyShape {
    let mut p = shape();
    edit(&mut p);
    p
}

#[tokio::test]
async fn icp_009_create_shape() {
    // contract: ICP-009
    let e = env();
    let id = op_id(1);
    e.intent(WriteKind::CreateSandbox, id, WS, NAME, HASH);
    let mut cases: Vec<(SandboxCreateView, GuardReason)> = Vec::new();
    let mut case = |edit: &dyn Fn(&mut SandboxCreateView), reason| {
        let mut v = create(Some(id));
        edit(&mut v);
        cases.push((v, reason));
    };
    // I8.
    let r = GuardReason::WorkloadTemplateForbidden;
    case(&|v| v.uses_workload_template = true, r);
    // I10: a second middleware, or the Fort entry fail-open; also none, or two.
    let r = GuardReason::MiddlewareBindingInvalid;
    case(
        &|v| v.policy = Some(policy(|p| p.other_middleware_entries = 1)),
        r,
    );
    case(
        &|v| v.policy = Some(policy(|p| p.fort_entry_fail_open = true)),
        r,
    );
    case(
        &|v| v.policy = Some(policy(|p| p.fort_middleware_entries = 0)),
        r,
    );
    case(
        &|v| v.policy = Some(policy(|p| p.fort_middleware_entries = 2)),
        r,
    );
    // I11.
    case(&|v| v.policy = None, GuardReason::PolicyMissing);
    let r = GuardReason::ManagedLabelMissing;
    case(&|v| v.labels.clear(), r);
    case(
        &|v| {
            v.labels
                .insert("fort.io/managed-by".into(), "someone".into());
        },
        r,
    );
    let r = GuardReason::AttachmentForbidden;
    case(&|v| v.await_main_process_attachment = true, r);
    for (v, reason) in cases {
        let got = e.check(ControlPlaneOp::CreateSandbox(v), operator()).await;
        assert_eq!(got, deny(reason));
    }
    // The same shape rule holds for a sandbox policy update.
    e.intent(WriteKind::UpdatePolicy, op_id(2), WS, NAME, HASH);
    let two = policy(|p| p.other_middleware_entries = 1);
    let update = config(Some(op_id(2)), ConfigWriteShape::SandboxPolicy(two));
    let got = e.check(update, operator()).await;
    assert_eq!(got, deny(GuardReason::MiddlewareBindingInvalid));
    assert_eq!(e.intents.len(), 2);
}

#[test]
fn icp_010_bundle_signature_refused() {
    // contract: ICP-010
    let signed = GuardLimits {
        require_bundle_signature: true,
        ..GuardLimits::default()
    };
    let refused = try_env(signed, &[crate::support::PINNED]).err();
    assert_eq!(refused, Some(GuardBuildError::SignatureNotSupported));
    assert!(try_env(GuardLimits::default(), &[crate::support::PINNED]).is_ok());
}
