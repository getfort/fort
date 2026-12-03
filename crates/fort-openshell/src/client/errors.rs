//! gRPC status → [`RuntimeError`] (design/06 §3.12.6). Every code not listed fails closed as
//! `Protocol`: never success, never retried. Gateway messages are free text, so on a call that
//! sends secrets they are dropped whole when they might hold one (RTM-005, SEC-002).

use std::borrow::Cow;
use std::time::Duration;

use fort_core::runtime::{RejectReason, RuntimeError};
use tonic::{Code, Status};
use tonic_types::StatusExt as _;
use zeroize::Zeroizing;

use crate::render::gateway_messages;

/// What replaces a gateway message that might hold a secret.
pub(super) const REDACTED: &str = "[redacted]";

/// Below this many bytes a secret cannot be told apart from ordinary text, so any message of a
/// call that sends one is dropped.
const SCRUB_MIN_MATCH: usize = 8;

/// The longest `Rejected.message`, condition text or platform message (characters).
pub(super) const TEXT_MAX: usize = 256;

/// The longest gateway message kept in a `debug` log line (characters).
pub(super) const LOG_MAX: usize = 512;

/// The domain of the gateway's own machine-readable reasons (`google.rpc.ErrorInfo`,
/// `openshell_core::rpc_error::ERROR_DOMAIN` at v0.1.5).
const OPENSHELL_DOMAIN: &str = "openshell.nvidia.com";

/// OpenShell's answer to a `request_id` admitted before and never confirmed (its run failed, or
/// is still going): the outcome is unknown, so the effects must be checked and a new request
/// sent (v0.1.5 `grpc/mutation_replay.rs`; SPA-620). That id can never succeed again.
pub(super) const REQUEST_OUTCOME_UNCERTAIN: &str = "REQUEST_OUTCOME_UNCERTAIN";

/// The gateway's machine-readable reason, when the status carries one in OpenShell's domain.
/// Only the published `ErrorInfo` is read, never the message text.
pub(super) fn openshell_reason(status: &Status) -> Option<String> {
    let details = status.get_error_details();
    let info = details.error_info()?;
    (info.domain == OPENSHELL_DOMAIN).then(|| info.reason.clone())
}

/// A gateway reason as it may be logged: an upper-case code of at most 64 characters (`A-Z`,
/// `0-9`, `_`), as OpenShell's are; anything else is free text and logs as `other`.
pub(super) fn loggable_reason(reason: &str) -> &str {
    let code = (1..=64).contains(&reason.len())
        && reason
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if code { reason } else { "other" }
}

/// The retry hint of an `Unavailable` mapped without the retry loop.
const RETRY_HINT: Duration = Duration::from_millis(200);

/// The canonical gRPC name of `code`.
pub(super) fn code_name(code: Code) -> &'static str {
    match code {
        Code::Ok => "OK",
        Code::Cancelled => "CANCELLED",
        Code::Unknown => "UNKNOWN",
        Code::InvalidArgument => "INVALID_ARGUMENT",
        Code::DeadlineExceeded => "DEADLINE_EXCEEDED",
        Code::NotFound => "NOT_FOUND",
        Code::AlreadyExists => "ALREADY_EXISTS",
        Code::PermissionDenied => "PERMISSION_DENIED",
        Code::ResourceExhausted => "RESOURCE_EXHAUSTED",
        Code::FailedPrecondition => "FAILED_PRECONDITION",
        Code::Aborted => "ABORTED",
        Code::OutOfRange => "OUT_OF_RANGE",
        Code::Unimplemented => "UNIMPLEMENTED",
        Code::Internal => "INTERNAL",
        Code::Unavailable => "UNAVAILABLE",
        Code::DataLoss => "DATA_LOSS",
        Code::Unauthenticated => "UNAUTHENTICATED",
    }
}

/// Transient codes, retried with the same `request_id`.
pub(super) fn retryable(code: Code) -> bool {
    matches!(
        code,
        Code::Unavailable | Code::DeadlineExceeded | Code::ResourceExhausted | Code::Unknown
    )
}

/// The `RuntimeError` of a non-OK status; `secrets` are the values the call sent.
pub(super) fn map(status: &Status, secrets: &[Zeroizing<String>]) -> RuntimeError {
    let code = status.code();
    let uncertain = code == Code::FailedPrecondition
        && openshell_reason(status).as_deref() == Some(REQUEST_OUTCOME_UNCERTAIN);
    if uncertain {
        // Never a rejection: the write may have happened (SPA-620's run B).
        return RuntimeError::Timeout;
    }
    match code {
        Code::InvalidArgument | Code::FailedPrecondition | Code::OutOfRange => {
            RuntimeError::Rejected {
                reason: RejectReason {
                    code: code_name(code).to_owned(),
                    message: truncate(&scrub(status.message(), secrets), TEXT_MAX),
                },
            }
        }
        Code::PermissionDenied => RuntimeError::Denied {
            reason: deny_reason(status.message()).to_owned(),
        },
        Code::Unauthenticated => RuntimeError::Denied {
            reason: "unauthenticated".to_owned(),
        },
        Code::NotFound => RuntimeError::NotFound,
        Code::AlreadyExists => RuntimeError::AlreadyExists,
        Code::Aborted => RuntimeError::Conflict,
        c if retryable(c) => RuntimeError::Unavailable {
            retry_after: RETRY_HINT,
        },
        c => RuntimeError::Protocol {
            detail: code_name(c).to_owned(),
        },
    }
}

/// Why a `PERMISSION_DENIED`: the gateway's own extension credential (checked first: its text
/// also says "failed closed"), an interceptor, or a role.
pub(super) fn deny_reason(msg: &str) -> &'static str {
    if gateway_messages::is_extension_auth(msg) {
        "gateway_extension_auth"
    } else if msg.contains(gateway_messages::INTERCEPTOR_FAILED_CLOSED_PREFIX)
        || msg.starts_with(gateway_messages::FORT_DENY_PREFIX)
    {
        "interceptor"
    } else {
        "role"
    }
}

/// `msg` whole, or [`REDACTED`] whole when a non-empty secret is shorter than 8 bytes or appears
/// in it, raw or JSON-escaped. Never a partial mask. Empty secrets are ignored.
pub(super) fn scrub<'a>(msg: &'a str, secrets: &[Zeroizing<String>]) -> Cow<'a, str> {
    let leaks = secrets.iter().filter(|s| !s.is_empty()).any(|s| {
        if s.len() < SCRUB_MIN_MATCH || msg.contains(s.as_str()) {
            return true;
        }
        let escaped = Zeroizing::new(serde_json::to_string(s.as_str()).unwrap_or_default());
        let inner = escaped
            .strip_prefix('"')
            .and_then(|e| e.strip_suffix('"'))
            .unwrap_or_default();
        !inner.is_empty() && msg.contains(inner)
    });
    if leaks {
        Cow::Borrowed(REDACTED)
    } else {
        Cow::Borrowed(msg)
    }
}

/// `s` cut to at most `max` characters, at a character boundary.
pub(super) fn truncate(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((at, _)) => s.get(..at).unwrap_or_default().to_owned(),
        None => s.to_owned(),
    }
}
