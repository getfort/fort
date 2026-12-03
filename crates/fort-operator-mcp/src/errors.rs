//! Daemon failures to MCP tool errors (design/09 §3.6). Every message is fixed per code: no
//! daemon text, token or request body ever reaches a result. `required_permission` is only
//! ever a catalogue spelling (RBAC-001), never the daemon's string.

use fort_core::identity::Permission;
use fort_proto::v1::{ErrorCode as Detail, ErrorDetail};
use prost::Message as _;
use rmcp::model::CallToolResult;
use serde::Serialize;
use serde_json::{Map, Value};
use tonic::{Code, Status};

use crate::client::{AuthHint, ClientError, RpcFailure};

/// `Error.code` of design/09 §2.5.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ErrorCode {
    NotAuthenticated,
    TrustMismatch,
    PermissionDenied,
    NotFound,
    InvalidArgument,
    FailedPrecondition,
    ApprovalNotPending,
    SelfApproval,
    Conflict,
    RateLimited,
    DaemonUnavailable,
    PathNotAllowed,
    #[allow(dead_code)] // stop_all's token path (M11b)
    ConfirmationRequired,
    #[allow(dead_code)] // reserved by §2.5; stop_all reports `status: cancelled` (M11b)
    Cancelled,
    Internal,
}

/// The `error` object of a failed tool call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct ToolError {
    pub(crate) code: ErrorCode,
    pub(crate) message: &'static str,
    pub(crate) retryable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) required_permission: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) hint: Option<&'static str>,
}

pub(crate) const LOGIN: &str = "run: fort login";
pub(crate) const IDP: &str =
    "the identity provider could not be reached; try again, or run: fort login";
pub(crate) const TOKEN_FILE: &str = "FORT_TOKEN_FILE must be an absolute path to a mode 0600 file you own holding an arc_pat_ token";
pub(crate) const RESET_TRUST: &str =
    "run: fort login --reset-trust (only if the Fort CA was replaced on purpose)";

fn message(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::NotAuthenticated => "not signed in to Fort",
        ErrorCode::TrustMismatch => "the Fort server's CA does not match the pinned one",
        ErrorCode::PermissionDenied => "your Fort role does not allow this",
        ErrorCode::NotFound => "not found",
        ErrorCode::InvalidArgument => "the input is not valid for this tool",
        ErrorCode::FailedPrecondition => "the request does not fit the current state",
        ErrorCode::ApprovalNotPending => "the approval is no longer pending",
        ErrorCode::SelfApproval => "you cannot decide an approval you are the subject of",
        ErrorCode::Conflict => "the state changed concurrently; try again",
        ErrorCode::RateLimited => "too many requests; try again later",
        ErrorCode::DaemonUnavailable => "the Fort daemon is unavailable",
        ErrorCode::PathNotAllowed => "the path is outside the configured roots",
        ErrorCode::ConfirmationRequired => "a valid confirmation is required",
        ErrorCode::Cancelled => "cancelled",
        ErrorCode::Internal => "internal error",
    }
}

impl ToolError {
    fn of(code: ErrorCode) -> Self {
        Self {
            code,
            message: message(code),
            retryable: matches!(
                code,
                ErrorCode::Conflict | ErrorCode::RateLimited | ErrorCode::DaemonUnavailable
            ),
            required_permission: None,
            hint: None,
        }
    }

    pub(crate) fn invalid_argument() -> Self {
        Self::of(ErrorCode::InvalidArgument)
    }

    #[allow(dead_code)] // policy_diff and verify_ledger (M11b)
    pub(crate) fn path_not_allowed() -> Self {
        Self::of(ErrorCode::PathNotAllowed)
    }

    #[allow(dead_code)] // stop_all (M11b)
    pub(crate) fn confirmation_required() -> Self {
        Self::of(ErrorCode::ConfirmationRequired)
    }

    pub(crate) fn internal(message: &'static str) -> Self {
        Self {
            message,
            ..Self::of(ErrorCode::Internal)
        }
    }

    /// `isError: true`, `structuredContent = {"error": …}` and the same JSON as text.
    pub(crate) fn into_result(self) -> CallToolResult {
        let mut map = Map::new();
        let error =
            serde_json::to_value(&self).unwrap_or_else(|_| Value::String("internal".into()));
        map.insert("error".into(), error);
        CallToolResult::structured_error(Value::Object(map))
    }
}

impl From<ClientError> for ToolError {
    fn from(e: ClientError) -> Self {
        match e {
            ClientError::NotAuthenticated { hint } => Self {
                hint: Some(match hint {
                    AuthHint::Login => LOGIN,
                    AuthHint::IdpUnavailable => IDP,
                    AuthHint::TokenFile => TOKEN_FILE,
                }),
                ..Self::of(ErrorCode::NotAuthenticated)
            },
            ClientError::TrustMismatch => Self {
                hint: Some(RESET_TRUST),
                ..Self::of(ErrorCode::TrustMismatch)
            },
            ClientError::Unavailable => Self::of(ErrorCode::DaemonUnavailable),
            ClientError::Malformed { .. } => Self::internal("the daemon sent an incomplete answer"),
            ClientError::Rpc(f) => from_rpc(&f),
        }
    }
}

fn from_rpc(f: &RpcFailure) -> ToolError {
    if f.detail == Some(Detail::SelfApproval) || f.reason == "self_approval" {
        return ToolError::of(ErrorCode::SelfApproval);
    }
    if f.detail == Some(Detail::ApprovalNotPending) || f.reason == "approval_not_pending" {
        return ToolError::of(ErrorCode::ApprovalNotPending);
    }
    let code = match f.code {
        Code::Unauthenticated => ErrorCode::NotAuthenticated,
        Code::PermissionDenied => ErrorCode::PermissionDenied,
        Code::NotFound => ErrorCode::NotFound,
        Code::InvalidArgument => ErrorCode::InvalidArgument,
        Code::FailedPrecondition => ErrorCode::FailedPrecondition,
        Code::AlreadyExists | Code::Aborted => ErrorCode::Conflict,
        Code::ResourceExhausted => ErrorCode::RateLimited,
        Code::Unavailable | Code::DeadlineExceeded => ErrorCode::DaemonUnavailable,
        _ => ErrorCode::Internal,
    };
    let mut t = ToolError::of(code);
    match code {
        ErrorCode::NotAuthenticated => t.hint = Some(LOGIN),
        ErrorCode::PermissionDenied => {
            t.required_permission = f.required_permission.map(Permission::as_str);
        }
        _ => {}
    }
    t
}

/// The `fort.v1.ErrorDetail` in `s`'s `google.rpc.Status` details, if any.
pub(crate) fn error_detail(s: &Status) -> Option<ErrorDetail> {
    tonic_types::pb::Status::decode(s.details())
        .ok()?
        .details
        .into_iter()
        .find(|a| a.type_url == fort_proto::ERROR_DETAIL_TYPE_URL)
        .and_then(|a| ErrorDetail::decode(a.value.as_slice()).ok())
}

/// `UNAUTHENTICATED` with `ErrorDetail.code = TOKEN_EXPIRED`.
pub(crate) fn is_token_expired(s: &Status) -> bool {
    s.code() == Code::Unauthenticated
        && error_detail(s).is_some_and(|d| d.code == i32::from(Detail::TokenExpired))
}

/// A failure of the connection itself, not an answer of fortd (which always carries a detail).
pub(crate) fn is_transport(s: &Status) -> bool {
    matches!(s.code(), Code::Unavailable | Code::Unknown) && error_detail(s).is_none()
}

/// The channel's own deadline (`Endpoint::timeout` answers `CANCELLED` with no detail).
pub(crate) fn is_timeout(s: &Status) -> bool {
    s.code() == Code::Cancelled && error_detail(s).is_none()
}

/// The daemon's answer as a [`ClientError`]; only codes and catalogue values are kept.
pub(crate) fn decode_status(s: &Status) -> ClientError {
    let d = error_detail(s).unwrap_or_default();
    ClientError::Rpc(RpcFailure {
        code: s.code(),
        detail: Detail::try_from(d.code)
            .ok()
            .filter(|c| *c != Detail::Unspecified),
        reason: d.reason,
        required_permission: d
            .missing_permissions
            .iter()
            .find_map(|m| m.permission.parse::<Permission>().ok()),
        retryable: d.retryable,
    })
}
