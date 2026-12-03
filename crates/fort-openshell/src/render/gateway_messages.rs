//! The gateway's refusal texts Fort recognises (design/06 §3.12.6; M0 finding 12): the adapter
//! maps them to `Denied { reason }`, and `fort doctor` D20 matches the same patterns. Plain
//! text, no OpenShell type (ARC-001).

/// The gateway's own interceptor credential expired (OpenShell `extension-core/src/auth.rs`).
pub const EXTENSION_TOKEN_EXPIRED: &str = "extension bearer token has expired";

/// The gateway's own interceptor credential is missing.
pub const EXTENSION_TOKEN_UNAVAILABLE: &str = "extension bearer token is unavailable";

/// How the gateway reports a fail-closed interceptor: `gateway interceptor '<name>' …`.
pub const INTERCEPTOR_FAILED_CLOSED_PREFIX: &str = "gateway interceptor '";

/// The prefix of a denial reason from Fort's own interceptor (design/07 §3.3).
pub const FORT_DENY_PREFIX: &str = "fort: ";

/// True when `msg` is the gateway's extension-credential refusal (expired or unavailable).
/// Fort's own interceptor never emits either text.
pub fn is_extension_auth(msg: &str) -> bool {
    msg.contains(EXTENSION_TOKEN_EXPIRED) || msg.contains(EXTENSION_TOKEN_UNAVAILABLE)
}
