//! `ApiError` → gRPC `Status` with `grpc-status-details-bin` = `google.rpc.Status{code,
//! message, details: [Any(fort.v1.ErrorDetail)]}` (design/06 §2.5, D9). Messages are fixed
//! templates plus ids and names: never secrets, tokens, tool arguments, bundle contents or raw
//! runtime errors (SEC-002).

use fort_authn::{AuthnError, principal::AuthnStatus};
use fort_proto::v1::{Diagnostic, ErrorCode, ErrorDetail, FieldViolation, MissingPermission};
use fort_store::StoreError;
use prost::Message;
use tonic::{Code, Status};

use crate::convert::identity::IdentityRefusal;
use crate::services::apply_proof::StepUpRefusal;
use crate::services::apply_removal::{self, RemovalRefused};

/// The `type_url` of a packed `fort.v1.ErrorDetail`.
pub const ERROR_DETAIL_TYPE_URL: &str = "type.googleapis.com/fort.v1.ErrorDetail";

/// A handler or the authz layer refused a call.
#[derive(thiserror::Error, Debug, Clone, PartialEq)]
pub enum ApiError {
    /// The request is malformed.
    #[error("invalid request")]
    Validation(Vec<FieldViolation>),
    /// No valid credential.
    #[error("unauthenticated")]
    Unauthenticated,
    /// The credential has expired.
    #[error("token expired")]
    TokenExpired,
    /// The authenticator refused the credential (design/05 §2.8).
    #[error("{}", authn_message(*.0))]
    Authn(AuthnError),
    /// The caller lacks these permissions.
    #[error("permission denied")]
    Forbidden(Vec<MissingPermission>),
    /// No such object (only when the caller holds the permission globally, API-010).
    #[error("not found")]
    NotFound,
    /// The bundle does not compile.
    #[error("bundle invalid")]
    Bundle(Vec<Diagnostic>),
    /// The bundle does not compile, and `hidden` of its diagnostics are in projects where the
    /// caller does not hold `policy:apply`; only the others are returned (decision C).
    #[error("bundle invalid; {hidden} diagnostics in projects you cannot apply are hidden")]
    BundleHidden {
        /// The diagnostics the caller may see.
        diagnostics: Vec<Diagnostic>,
        /// How many were withheld.
        hidden: u32,
    },
    /// The active bundle is not the one the caller expected (API-006).
    #[error("active bundle changed")]
    BundleConflict {
        /// The active bundle's hash.
        active: String,
    },
    /// The request is above a size limit.
    #[error("payload too large")]
    TooLarge,
    /// The page token is not one this RPC and filter issued.
    #[error("page token invalid")]
    PageTokenInvalid,
    /// The store is busy.
    #[error("store busy")]
    StoreBusy,
    /// The ledger cannot take the entry now.
    #[error("ledger unavailable")]
    LedgerUnavailable,
    /// OpenShell is unreachable.
    #[error("runtime unavailable")]
    RuntimeUnavailable,
    /// OpenShell does not run Fort's extensions (RTM-007).
    #[error("runtime not governed")]
    RuntimeNotGoverned,
    /// The identity provider is unreachable.
    #[error("identity provider unavailable")]
    IdpUnavailable,
    /// The daemon is shutting down.
    #[error("shutting down")]
    ShuttingDown,
    /// No RPC has this path.
    #[error("unknown method")]
    UnknownMethod,
    /// The server's deadline for the RPC passed (R76).
    #[error("deadline exceeded")]
    DeadlineExceeded,
    /// A watch subscriber fell behind the buffer (API-008).
    #[error("watch stream fell behind")]
    SlowConsumer,
    /// The object is not in a state the RPC needs (`reason` and `message` are fixed texts).
    #[error("{message}")]
    Precondition {
        /// A sub-reason, e.g. `credentials_changed`.
        reason: &'static str,
        /// The client's message.
        message: &'static str,
    },
    /// A `request_id` already used for another request (design/06 §2.2).
    #[error("request_id was used for another request")]
    IdempotencyMismatch,
    /// The apply with this `request_id` is still running; retry it.
    #[error("apply in progress")]
    ApplyInProgress,
    /// The committed bundle is not loaded into the gate, so nothing may report success.
    #[error("policy not loaded")]
    PolicyNotLoaded,
    /// A stop, release or restart with this `request_id` is still running; retry it.
    #[error("request in progress")]
    RequestInProgress,
    /// The stop took effect in the gate but is not yet persisted (STP-007, design/03 §3.13).
    #[error("stop is in effect but not yet persisted (retrying)")]
    StopNotPersisted,
    /// The agent is stopped, so it cannot be restarted (design/06 §3.14).
    #[error("agent is stopped")]
    AgentStopped,
    /// Another write to the same provider is running; retry with the same `request_id` once it
    /// ends (M10c C7).
    #[error("another write to this provider is running")]
    ProviderBusy,
    /// A field breaks a named rule (`reason`, e.g. `provider_endpoint_forbidden`); `message` is
    /// a fixed text that never echoes the value.
    #[error("{message}")]
    Refused {
        /// The field.
        field: &'static str,
        /// The sub-reason.
        reason: &'static str,
        /// The client's message.
        message: &'static str,
    },
    /// A dependency other than the store, the ledger or the runtime cannot answer now (`reason`,
    /// e.g. `dns_unavailable`); retryable.
    #[error("{message}")]
    Unavailable {
        /// The sub-reason.
        reason: &'static str,
        /// The client's message.
        message: &'static str,
    },
    /// Agents of the active (or a staged) bundle use the provider (PRV-009): their
    /// `<project>/<agent>` names.
    #[error("the provider is used by {}", .0.join(", "))]
    ProviderReferenced(Vec<String>),
    /// The object already exists (`reason`, e.g. `provider_exists`).
    #[error("already exists")]
    AlreadyExists {
        /// The sub-reason.
        reason: &'static str,
    },
    /// The call is for the admin socket only (`fort ledger accept-heads`, SPA-474): it came in
    /// another way.
    #[error("this call is for the admin socket only")]
    AdminSocketOnly,
    /// The RPC has no implementation yet (build-plan §1.5 rule 4).
    #[error("{rpc} is not implemented")]
    NotImplemented {
        /// `Service.Method`, e.g. `AgentService.GetAgent`.
        rpc: &'static str,
    },
    /// The caller may not decide this approval, or not this way (design/03 §2.6).
    #[error("{}", .0.message())]
    Approval(Refusal),
    /// The identity service refused the call (design/05 §2.14).
    #[error("{}", .0.message())]
    Identity(IdentityRefusal),
    /// An apply would remove projects and `allow_removals` is not set (API-012).
    #[error("{}", .0.message())]
    Removal(RemovalRefused),
    /// A widening apply has no proof, or one that does not fit it (O1, API-013).
    #[error("{}", .0.message())]
    StepUp(StepUpRefusal),
    /// A per-caller or server bound is reached.
    #[error("too many requests")]
    Exhausted {
        /// The sub-reason: `open_challenges`, `begin_rate` or `max_watchers`.
        reason: &'static str,
        /// When a retry may succeed, in seconds.
        retry_after: Option<i64>,
    },
    /// Anything else; the cause goes to the `debug` log, never to the client.
    #[error("internal error")]
    Internal,
}

/// Why `BeginDecision` refuses before a step-up starts. Where design/03 disagrees with the
/// frozen proto, the proto's codes win (self-approval is `PERMISSION_DENIED`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The approval is no longer pending.
    NotPending,
    /// The approval expired.
    Expired,
    /// This principal already decided it.
    AlreadyDecided,
    /// The agent is stopped.
    AgentStopped,
    /// The caller has no OIDC identity to step up with.
    StepUpUnavailable,
    /// The approval needs an OIDC step-up the caller cannot give.
    OidcRequired,
    /// `RUN` on an approval whose rule does not allow it, or with `DENY`.
    WidenNotAllowed,
    /// An approve whose scope differs from the approval's first approve (R111).
    ScopeMismatch,
    /// Service accounts and break-glass never decide.
    ServiceAccount,
    /// Only the probe decides a `fort-probe` approval.
    ProbeOnly,
    /// The caller applied the bundle that asks (APR-003).
    SelfApproval,
    /// No `approvals:decide` on the project now.
    NoPermission,
}

impl Refusal {
    const fn message(self) -> &'static str {
        match self {
            Self::NotPending => "approval is not pending",
            Self::Expired => "approval expired",
            Self::AlreadyDecided => "you already decided this approval",
            Self::AgentStopped => "agent is stopped",
            Self::StepUpUnavailable => "no OIDC identity to step up with",
            Self::OidcRequired => "this approval needs an OIDC step-up",
            Self::WidenNotAllowed => "this approval does not allow a run grant",
            Self::ScopeMismatch => {
                "the first approver chose another scope; approve with that scope or deny"
            }
            Self::ServiceAccount => "only a signed-in human may decide",
            Self::ProbeOnly => "only the probe decides this approval",
            Self::SelfApproval => "you applied the policy that asks; another person must decide",
            Self::NoPermission => "permission denied",
        }
    }

    const fn reason(self) -> &'static str {
        match self {
            Self::NotPending => "not_pending",
            Self::Expired => "expired",
            Self::AlreadyDecided => "already_decided",
            Self::AgentStopped => "agent_stopped",
            Self::StepUpUnavailable => "step_up_unavailable",
            Self::OidcRequired => "oidc_required",
            Self::WidenNotAllowed => "widen_not_allowed",
            Self::ScopeMismatch => "scope_mismatch",
            Self::ServiceAccount => "service_account",
            Self::ProbeOnly => "probe_only",
            Self::SelfApproval => "self_approval",
            Self::NoPermission => "no_permission",
        }
    }

    fn parts(self) -> Parts {
        use {Code as C, ErrorCode as E};
        let (code, error) = match self {
            Self::NotPending | Self::Expired | Self::AlreadyDecided => {
                (C::FailedPrecondition, E::ApprovalNotPending)
            }
            Self::AgentStopped => (C::FailedPrecondition, E::AgentStopped),
            Self::StepUpUnavailable | Self::OidcRequired => {
                (C::FailedPrecondition, E::StepUpRequired)
            }
            Self::WidenNotAllowed | Self::ScopeMismatch => (C::InvalidArgument, E::InvalidRequest),
            Self::ServiceAccount | Self::ProbeOnly | Self::NoPermission => {
                (C::PermissionDenied, E::PermissionDenied)
            }
            Self::SelfApproval => (C::PermissionDenied, E::SelfApproval),
        };
        (code, error, None, self.reason())
    }
}

/// gRPC code, `ErrorCode`, retry-after seconds (`Some` = retryable) and sub-reason.
type Parts = (Code, ErrorCode, Option<i64>, &'static str);

fn authn_message(e: AuthnError) -> &'static str {
    match e {
        AuthnError::Expired => "token expired",
        AuthnError::GroupRequired => "permission denied",
        AuthnError::RateLimited => "too many authentication failures",
        AuthnError::Unavailable | AuthnError::Busy => "authentication unavailable",
        _ => "unauthenticated",
    }
}

fn authn_parts(e: AuthnError) -> Parts {
    let (status, reason) = e.reason();
    match (e, status) {
        (AuthnError::Expired, _) => (Code::Unauthenticated, ErrorCode::TokenExpired, None, reason),
        (_, AuthnStatus::Unauthenticated) => (
            Code::Unauthenticated,
            ErrorCode::Unauthenticated,
            None,
            reason,
        ),
        (_, AuthnStatus::PermissionDenied) => (
            Code::PermissionDenied,
            ErrorCode::PermissionDenied,
            None,
            reason,
        ),
        (_, AuthnStatus::ResourceExhausted) => (
            Code::ResourceExhausted,
            ErrorCode::RateLimited,
            Some(5),
            reason,
        ),
        (_, AuthnStatus::Unavailable) => (
            Code::Unavailable,
            ErrorCode::IdpUnavailable,
            Some(5),
            reason,
        ),
    }
}

impl ApiError {
    /// The design/06 §2.5 mapping table.
    #[allow(clippy::too_many_lines, reason = "one arm per variant")]
    fn parts(&self) -> Parts {
        use {Code as C, ErrorCode as E};
        match self {
            Self::Validation(_) => (C::InvalidArgument, E::InvalidRequest, None, ""),
            Self::Unauthenticated => (C::Unauthenticated, E::Unauthenticated, None, ""),
            Self::TokenExpired => (C::Unauthenticated, E::TokenExpired, None, ""),
            Self::Authn(e) => authn_parts(*e),
            Self::Forbidden(_) => (C::PermissionDenied, E::PermissionDenied, None, ""),
            Self::AdminSocketOnly => (
                C::PermissionDenied,
                E::PermissionDenied,
                None,
                "admin_socket_required",
            ),
            Self::NotFound => (C::NotFound, E::NotFound, None, ""),
            Self::Bundle(_) | Self::BundleHidden { .. } => {
                (C::InvalidArgument, E::BundleInvalid, None, "")
            }
            Self::BundleConflict { .. } => (C::Aborted, E::BundleConflict, None, ""),
            Self::TooLarge => (C::ResourceExhausted, E::PayloadTooLarge, None, ""),
            Self::PageTokenInvalid => (C::InvalidArgument, E::PageTokenInvalid, None, ""),
            Self::StoreBusy => (C::Unavailable, E::StoreBusy, Some(1), ""),
            Self::LedgerUnavailable => (C::Unavailable, E::LedgerUnavailable, Some(2), ""),
            Self::RuntimeUnavailable => (C::Unavailable, E::RuntimeUnavailable, Some(5), ""),
            Self::RuntimeNotGoverned => (C::FailedPrecondition, E::RuntimeNotGoverned, None, ""),
            Self::IdpUnavailable => (C::Unavailable, E::IdpUnavailable, Some(5), ""),
            Self::ShuttingDown => (C::Unavailable, E::ShuttingDown, Some(5), ""),
            Self::UnknownMethod => (C::Unimplemented, E::Internal, None, "unknown_method"),
            Self::DeadlineExceeded => (
                C::DeadlineExceeded,
                E::Internal,
                Some(1),
                "deadline_exceeded",
            ),
            Self::SlowConsumer => (
                C::ResourceExhausted,
                E::RateLimited,
                Some(1),
                "slow_consumer",
            ),
            // No `ErrorCode` names a tool server's state; the sub-reason does (as `unknown_method`).
            Self::Precondition { reason, .. } => (C::FailedPrecondition, E::Internal, None, reason),
            Self::IdempotencyMismatch => (C::AlreadyExists, E::IdempotencyMismatch, None, ""),
            Self::ApplyInProgress => (C::Unavailable, E::StoreBusy, Some(1), "apply_in_progress"),
            // No `ErrorCode` names an unloaded policy (the proto is frozen); the nearest is the
            // stopped agent it causes, and the sub-reason says which (design/06 §4).
            Self::PolicyNotLoaded => (
                C::FailedPrecondition,
                E::AgentStopped,
                None,
                "policy_not_loaded",
            ),
            Self::RequestInProgress => {
                (C::Unavailable, E::StoreBusy, Some(1), "request_in_progress")
            }
            Self::StopNotPersisted => (C::Unavailable, E::StoreBusy, Some(1), "stop_not_persisted"),
            Self::AgentStopped => (
                C::FailedPrecondition,
                E::AgentStopped,
                None,
                "agent_stopped",
            ),
            Self::ProviderBusy => (C::Aborted, E::StoreBusy, Some(1), "provider_busy"),
            Self::Refused { reason, .. } => (C::InvalidArgument, E::InvalidRequest, None, reason),
            Self::Unavailable { reason, .. } => {
                (C::Unavailable, E::RuntimeUnavailable, Some(5), reason)
            }
            Self::ProviderReferenced(_) => (
                C::FailedPrecondition,
                E::Internal,
                None,
                "provider_referenced",
            ),
            Self::AlreadyExists { reason } => (C::AlreadyExists, E::AlreadyExists, None, reason),
            Self::NotImplemented { .. } => (C::Unimplemented, E::Internal, None, "not_implemented"),
            Self::Approval(r) => r.parts(),
            Self::Identity(r) => r.parts(),
            Self::Removal(_) => (
                C::FailedPrecondition,
                E::Internal,
                None,
                apply_removal::REASON,
            ),
            Self::StepUp(r) => {
                let (code, error) = r.code();
                (code, error, None, r.reason())
            }
            Self::Exhausted {
                reason,
                retry_after,
            } => (C::ResourceExhausted, E::RateLimited, *retry_after, reason),
            Self::Internal => (C::Internal, E::Internal, None, ""),
        }
    }

    /// The gRPC code of this error.
    pub fn code(&self) -> Code {
        self.parts().0
    }

    /// The `ErrorDetail` carried in the status details.
    pub fn detail(&self) -> ErrorDetail {
        let (_, code, retry, reason) = self.parts();
        let mut d = ErrorDetail {
            code: code.into(),
            message: self.to_string(),
            retryable: retry.is_some(),
            retry_after: retry.map(|seconds| prost_types::Duration { seconds, nanos: 0 }),
            reason: reason.to_owned(),
            ..ErrorDetail::default()
        };
        match self {
            Self::Validation(v) => d.field_violations.clone_from(v),
            Self::Forbidden(m) => d.missing_permissions.clone_from(m),
            Self::Bundle(diags)
            | Self::BundleHidden {
                diagnostics: diags, ..
            } => d.diagnostics.clone_from(diags),
            Self::BundleConflict { active } => d.active_bundle_hash.clone_from(active),
            Self::Identity(r) => d.field_violations = r.violations(),
            Self::Removal(r) => d.field_violations = r.violations(),
            Self::Refused { field, message, .. } => d.field_violations.push(FieldViolation {
                field: (*field).to_owned(),
                description: (*message).to_owned(),
            }),
            _ => {}
        }
        d
    }

    /// One violation of `field`, with a fixed description that never echoes the value.
    pub fn invalid(field: &str, description: &str) -> Self {
        Self::Validation(vec![FieldViolation {
            field: field.to_owned(),
            description: description.to_owned(),
        }])
    }

    /// The error a bare framework status (no `ErrorDetail`) stands for (`authz::normalize`).
    pub fn from_framework(code: Code) -> Self {
        match code {
            Code::OutOfRange | Code::ResourceExhausted => Self::TooLarge,
            Code::InvalidArgument => Self::Validation(Vec::new()),
            Code::Unimplemented => Self::UnknownMethod,
            Code::Cancelled | Code::DeadlineExceeded => Self::DeadlineExceeded,
            _ => Self::Internal,
        }
    }

    /// The encoded `google.rpc.Status` for `grpc-status-details-bin`.
    pub fn details_bin(&self) -> Vec<u8> {
        pack(self.code(), &self.detail())
    }
}

fn pack(code: Code, detail: &ErrorDetail) -> Vec<u8> {
    tonic_types::pb::Status {
        code: code as i32,
        message: detail.message.clone(),
        details: vec![prost_types::Any {
            type_url: ERROR_DETAIL_TYPE_URL.to_owned(),
            value: detail.encode_to_vec(),
        }],
    }
    .encode_to_vec()
}

/// `VerifyRange` over a range with more findings than one report carries: [`ApiError::TooLarge`]
/// (`RESOURCE_EXHAUSTED`) with a fixed message that holds only the verdict and the count.
pub fn too_many_findings(valid: bool, count: usize) -> Status {
    let e = ApiError::TooLarge;
    let message = format!(
        "the range has {count} findings (valid: {valid}); verify a narrower range, or export \
         it and verify offline"
    );
    let mut detail = e.detail();
    detail.message.clone_from(&message);
    "too_many_findings".clone_into(&mut detail.reason);
    Status::with_details(e.code(), message, pack(e.code(), &detail).into())
}

impl From<ApiError> for Status {
    fn from(e: ApiError) -> Self {
        Status::with_details(e.code(), e.to_string(), e.details_bin().into())
    }
}

impl From<StoreError> for ApiError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Busy => Self::StoreBusy,
            StoreError::NotFound => Self::NotFound,
            _ => Self::Internal,
        }
    }
}

#[path = "error_from.rs"]
mod from;

#[cfg(test)]
#[path = "error_tests.rs"]
pub(crate) mod tests;
