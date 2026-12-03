use std::collections::BTreeSet;

use super::{ForbiddenMethod, GuardReason};

const FIXED: &[GuardReason] = &[
    GuardReason::CallerNotFortd,
    GuardReason::OperatorNotPinned,
    GuardReason::RequestIdRequired,
    GuardReason::NoWriteIntent,
    GuardReason::GlobalPolicyForbidden,
    GuardReason::AutoApprovalForbidden,
    GuardReason::SettingsForbidden,
    GuardReason::MergeOperationsForbidden,
    GuardReason::SandboxPolicySyncForbidden,
    GuardReason::PolicyProposalsForbidden,
    GuardReason::AnalysisRequiresSandbox,
    GuardReason::MiddlewareBindingInvalid,
    GuardReason::WorkloadTemplateForbidden,
    GuardReason::ServiceExposureForbidden,
    GuardReason::AttachmentForbidden,
    GuardReason::ManagedLabelMissing,
    GuardReason::PolicyMissing,
    GuardReason::MalformedOperation,
    GuardReason::GuardTimeout,
    GuardReason::Internal,
];

#[test]
fn guard_codes_are_stable_and_distinct() {
    assert_eq!(
        GuardReason::Forbidden(ForbiddenMethod::CreateSshSession).code(),
        "forbidden_create_ssh_session"
    );
    assert_eq!(
        GuardReason::AttachmentForbidden.code(),
        "await_attachment_forbidden"
    );
    assert_eq!(GuardReason::Internal.to_string(), "internal_error");
    let all: Vec<GuardReason> = ForbiddenMethod::ALL
        .iter()
        .map(|m| GuardReason::Forbidden(*m))
        .chain(FIXED.iter().copied())
        .collect();
    let codes: BTreeSet<String> = all.iter().map(|r| r.code()).collect();
    assert_eq!(codes.len(), ForbiddenMethod::ALL.len() + 20);
    for code in &codes {
        assert!(
            code.bytes().all(|c| c.is_ascii_lowercase() || c == b'_'),
            "{code}"
        );
    }
}
