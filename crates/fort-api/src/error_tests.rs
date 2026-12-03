#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::fmt::Write as _;

use fort_authn::AuthnError;
use fort_proto::v1::{Diagnostic, MissingPermission};
use prost::Message as _;

use super::*;

/// The variants M08h's apply answers add.
fn apply_variants() -> [ApiError; 3] {
    [
        ApiError::ApplyInProgress,
        ApiError::PolicyNotLoaded,
        ApiError::BundleHidden {
            diagnostics: vec![Diagnostic {
                code: "POL-E0601".into(),
                ..Diagnostic::default()
            }],
            hidden: 2,
        },
    ]
}

/// The variants M08h2's stop, release and restart answers add.
fn control_variants() -> [ApiError; 3] {
    [
        ApiError::RequestInProgress,
        ApiError::StopNotPersisted,
        ApiError::AgentStopped,
    ]
}

/// The variants M10c's provider answers add.
fn provider_variants() -> [ApiError; 5] {
    [
        ApiError::ProviderBusy,
        ApiError::ProviderReferenced(vec!["sre/sre-agent".into()]),
        ApiError::Refused {
            field: "header.params",
            reason: "provider_endpoint_forbidden",
            message: "an endpoint of the provider is a forbidden destination",
        },
        ApiError::Unavailable {
            reason: "dns_unavailable",
            message: "the base_url host could not be resolved; try again",
        },
        ApiError::AlreadyExists {
            reason: "provider_exists",
        },
    ]
}

#[allow(clippy::too_many_lines, reason = "one entry per variant")]
fn every_variant() -> Vec<ApiError> {
    let mut all = vec![
        ApiError::invalid("page_size", "must not be negative"),
        ApiError::Unauthenticated,
        ApiError::TokenExpired,
        ApiError::Forbidden(vec![MissingPermission {
            permission: "agents:read".into(),
            scope: "project:01JA2M3N4P5Q6R7S8T9V0W1X2Y".into(),
            object: "agent 01JB8Z5Q3W4X6Y7Z8A9BCDEFGH".into(),
        }]),
        ApiError::NotFound,
        ApiError::Bundle(vec![Diagnostic {
            code: "POL-E0601".into(),
            ..Diagnostic::default()
        }]),
        ApiError::BundleConflict {
            active: format!("sha256:{}", "ab".repeat(32)),
        },
        ApiError::TooLarge,
        ApiError::PageTokenInvalid,
        ApiError::StoreBusy,
        ApiError::LedgerUnavailable,
        ApiError::RuntimeUnavailable,
        ApiError::RuntimeNotGoverned,
        ApiError::IdpUnavailable,
        ApiError::ShuttingDown,
        ApiError::UnknownMethod,
        ApiError::DeadlineExceeded,
        ApiError::SlowConsumer,
        ApiError::Precondition {
            reason: "credentials_changed",
            message: "credentials changed since this container started",
        },
        ApiError::IdempotencyMismatch,
        ApiError::NotImplemented {
            rpc: "AgentService.GetAgent",
        },
        ApiError::Exhausted {
            reason: "open_challenges",
            retry_after: None,
        },
        ApiError::Exhausted {
            reason: "begin_rate",
            retry_after: Some(60),
        },
        ApiError::Internal,
    ];
    all.extend(apply_variants());
    all.extend(control_variants());
    all.extend(provider_variants());
    all.extend(
        [
            Refusal::NotPending,
            Refusal::Expired,
            Refusal::AlreadyDecided,
            Refusal::AgentStopped,
            Refusal::StepUpUnavailable,
            Refusal::OidcRequired,
            Refusal::WidenNotAllowed,
            Refusal::ScopeMismatch,
            Refusal::ServiceAccount,
            Refusal::ProbeOnly,
            Refusal::SelfApproval,
            Refusal::NoPermission,
        ]
        .map(ApiError::Approval),
    );
    all.extend(
        [
            AuthnError::Missing,
            AuthnError::Malformed,
            AuthnError::Invalid,
            AuthnError::Expired,
            AuthnError::UnknownIssuer,
            AuthnError::Disabled,
            AuthnError::GroupRequired,
            AuthnError::RateLimited,
            AuthnError::Unavailable,
            AuthnError::Busy,
        ]
        .map(ApiError::Authn),
    );
    all
}

/// The `ErrorDetail` packed in `status`'s details.
pub(crate) fn detail_of(status: &Status) -> ErrorDetail {
    let rpc = tonic_types::pb::Status::decode(status.details()).unwrap();
    assert_eq!(rpc.code, status.code() as i32);
    assert_eq!(rpc.details.len(), 1);
    assert_eq!(rpc.details[0].type_url, ERROR_DETAIL_TYPE_URL);
    ErrorDetail::decode(rpc.details[0].value.as_slice()).unwrap()
}

#[test]
fn api_005_error_detail_snapshot() {
    // contract: API-005 (every non-OK status carries an ErrorDetail; fixed, safe messages)
    let mut table = String::new();
    for e in every_variant() {
        let status = Status::from(e.clone());
        let d = detail_of(&status);
        assert_eq!(status.message(), d.message, "{e:?}");
        assert_eq!(d.retryable, d.retry_after.is_some(), "{e:?}");
        assert_ne!(status.code(), Code::Ok);
        assert!(d.code != 0, "{e:?} has no ErrorCode");
        assert!(
            d.reason.is_empty()
                || d.reason.len() <= 64
                    && d.reason.starts_with(|c: char| c.is_ascii_lowercase())
                    && d.reason
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
            "{e:?}: {}",
            d.reason
        );
        let _ = writeln!(
            table,
            "{:?} | {:?} | {:?} | {} | {:?} | {:?}",
            status.code(),
            ErrorCode::try_from(d.code).unwrap(),
            d.message,
            d.retry_after.map_or(0, |r| r.seconds),
            d.reason,
            (
                d.field_violations.len(),
                d.missing_permissions.len(),
                d.diagnostics.len(),
                &d.active_bundle_hash
            ),
        );
    }
    insta::assert_snapshot!("api_005_error_table", table);
}

#[test]
fn framework_codes_and_store_errors_map_closed() {
    assert_eq!(
        ApiError::from_framework(Code::OutOfRange),
        ApiError::TooLarge
    );
    assert_eq!(
        ApiError::from_framework(Code::ResourceExhausted),
        ApiError::TooLarge
    );
    assert_eq!(
        ApiError::from_framework(Code::Unimplemented),
        ApiError::UnknownMethod
    );
    assert_eq!(
        ApiError::from_framework(Code::Cancelled),
        ApiError::DeadlineExceeded
    );
    assert_eq!(ApiError::from_framework(Code::Unknown), ApiError::Internal);
    assert_eq!(ApiError::from(StoreError::Busy), ApiError::StoreBusy);
    assert_eq!(ApiError::from(StoreError::NotFound), ApiError::NotFound);
    assert_eq!(ApiError::from(StoreError::Corrupt), ApiError::Internal);
}

#[test]
fn replay_errors_map_to_spec() {
    // The M08h apply answers (design/06 §2.5): (gRPC, ErrorCode, retry seconds, reason).
    use {Code as C, ErrorCode as E};
    let precondition = |reason| ApiError::Precondition {
        reason,
        message: "fixed text",
    };
    let [in_progress, not_loaded, hidden] = apply_variants();
    let cases = [
        (
            in_progress,
            C::Unavailable,
            E::StoreBusy,
            Some(1),
            "apply_in_progress",
        ),
        (
            not_loaded,
            C::FailedPrecondition,
            E::AgentStopped,
            None,
            "policy_not_loaded",
        ),
        (hidden, C::InvalidArgument, E::BundleInvalid, None, ""),
        (
            precondition("apply_aborted"),
            C::FailedPrecondition,
            E::Internal,
            None,
            "apply_aborted",
        ),
        (
            precondition("removal_pending"),
            C::FailedPrecondition,
            E::Internal,
            None,
            "removal_pending",
        ),
    ];
    for (e, code, error_code, retry, reason) in cases {
        let d = detail_of(&Status::from(e.clone()));
        assert_eq!(e.code(), code, "{e:?}");
        assert_eq!(E::try_from(d.code).unwrap(), error_code, "{e:?}");
        assert_eq!(d.retry_after.map(|r| r.seconds), retry, "{e:?}");
        assert_eq!(d.retryable, retry.is_some(), "{e:?}");
        assert_eq!(d.reason, reason, "{e:?}");
    }
}

#[test]
fn bundle_hidden_keeps_only_visible_diagnostics() {
    let [_, _, hidden] = apply_variants();
    let d = hidden.detail();
    assert_eq!(d.diagnostics.len(), 1, "only the visible diagnostics");
    assert_eq!(
        d.message,
        "bundle invalid; 2 diagnostics in projects you cannot apply are hidden"
    );
}
