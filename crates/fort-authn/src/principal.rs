//! Principal resolution for every API call (design/05 §2.8): the trait, the shared bearer-header
//! parser (steps 1–4) and the error set. The OIDC authenticator is in [`crate::oidc`] (M07a1);
//! local tokens and peer credentials are M07b's.

use std::net::SocketAddr;

use async_trait::async_trait;
use fort_core::identity::Caller;

/// Resolves the caller of one request.
#[async_trait]
pub trait Authenticator: Send + Sync {
    /// Resolve the caller of one request. Never returns a partially verified caller.
    async fn authenticate(&self, req: &RequestCredentials<'_>) -> Result<Caller, AuthnError>;
}

/// What a request presented. `Debug` never shows the header (SEC-002).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum RequestCredentials<'a> {
    /// The TLS listener `:7443`: the raw `authorization` header value and the peer.
    Bearer {
        /// The header value; never logged.
        header: &'a str,
        /// The peer address (rate limiting, AUTH-010).
        peer: SocketAddr,
    },
    /// The admin socket: `SO_PEERCRED` / `LOCAL_PEERCRED` (AUTH-004).
    UnixPeer {
        /// Peer uid.
        uid: u32,
        /// Peer primary gid.
        gid: u32,
        /// Peer process id.
        pid: u32,
        /// Supplementary groups from `/proc/<pid>/status`.
        groups: &'a [u32],
    },
}

impl std::fmt::Debug for RequestCredentials<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bearer { peer, .. } => f
                .debug_struct("Bearer")
                .field("header", &"[redacted]")
                .field("peer", peer)
                .finish(),
            Self::UnixPeer {
                uid,
                gid,
                pid,
                groups,
            } => f
                .debug_struct("UnixPeer")
                .field("uid", uid)
                .field("gid", gid)
                .field("pid", pid)
                .field("groups", groups)
                .finish(),
        }
    }
}

/// Why a request is not authenticated. [`AuthnError::reason`] is the wire reason; several
/// variants share `token_invalid` so the response is no oracle (AUTH-007).
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthnError {
    /// No credentials.
    #[error("credentials missing")]
    Missing,
    /// Not exactly one well-formed bearer.
    #[error("credentials malformed")]
    Malformed,
    /// The token does not verify.
    #[error("token invalid")]
    Invalid,
    /// An OIDC token expired (lets the CLI refresh).
    #[error("token expired")]
    Expired,
    /// The token's issuer is not configured.
    #[error("issuer not configured")]
    UnknownIssuer,
    /// The principal is disabled (AUTH-012).
    #[error("principal disabled")]
    Disabled,
    /// The issuer's `required_groups` are not met.
    #[error("group requirement")]
    GroupRequired,
    /// Too many failures from this peer.
    #[error("rate limited")]
    RateLimited,
    /// JWKS never fetched, or the store is down.
    #[error("authentication unavailable")]
    Unavailable,
    /// Too many concurrent token verifications.
    #[error("busy")]
    Busy,
}

/// The gRPC status class of an [`AuthnError`] (design/05 §2.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthnStatus {
    /// `UNAUTHENTICATED`.
    Unauthenticated,
    /// `PERMISSION_DENIED`.
    PermissionDenied,
    /// `RESOURCE_EXHAUSTED`.
    ResourceExhausted,
    /// `UNAVAILABLE`.
    Unavailable,
}

impl AuthnError {
    /// The status and wire reason (design/05 §2.8).
    pub const fn reason(self) -> (AuthnStatus, &'static str) {
        use AuthnStatus as S;
        match self {
            Self::Missing => (S::Unauthenticated, "credentials_missing"),
            Self::Malformed => (S::Unauthenticated, "credentials_malformed"),
            Self::Invalid | Self::UnknownIssuer | Self::Disabled => {
                (S::Unauthenticated, "token_invalid")
            }
            Self::Expired => (S::Unauthenticated, "token_expired"),
            Self::GroupRequired => (S::PermissionDenied, "required_group_missing"),
            Self::RateLimited => (S::ResourceExhausted, "auth_rate_limited"),
            Self::Unavailable => (S::Unavailable, "authn_unavailable"),
            Self::Busy => (S::Unavailable, "authn_busy"),
        }
    }
}

/// Longest accepted bearer token (design/05 §2.8 step 1).
pub const MAX_BEARER_LEN: usize = 8 * 1024;

/// The token of a well-formed `Bearer` header, by its shape (design/05 §2.8 steps 2–3).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum BearerToken<'a> {
    /// An `arc_pat_` service-account token (M07b).
    LocalToken(&'a str),
    /// A JWS compact serialisation: an OIDC token.
    Jws(&'a str),
}

impl std::fmt::Debug for BearerToken<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalToken(_) => f.write_str("LocalToken([redacted])"),
            Self::Jws(_) => f.write_str("Jws([redacted])"),
        }
    }
}

/// Parses one `authorization` value (design/05 §2.8 steps 1–4): scheme `Bearer` in any case, one
/// space, a token of at most [`MAX_BEARER_LEN`] bytes. An empty value is `Missing`; anything
/// else that is not a local token or a JWS is `Malformed`.
pub fn parse_bearer(header: &str) -> Result<BearerToken<'_>, AuthnError> {
    if header.is_empty() {
        return Err(AuthnError::Missing);
    }
    let (scheme, token) = header.split_once(' ').ok_or(AuthnError::Malformed)?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.len() > MAX_BEARER_LEN {
        return Err(AuthnError::Malformed);
    }
    if token.starts_with("arc_pat_")
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Ok(BearerToken::LocalToken(token));
    }
    if is_jws(token) {
        return Ok(BearerToken::Jws(token));
    }
    Err(AuthnError::Malformed)
}

/// Three base64url segments; the signature may be empty so `alg: none` reaches the validator
/// and is refused there as `Invalid` (design/05 A-04).
fn is_jws(token: &str) -> bool {
    let b64 = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let mut parts = token.split('.');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(sig), None) => {
            !h.is_empty() && !p.is_empty() && b64(h) && b64(p) && b64(sig)
        }
        _ => false,
    }
}

#[cfg(test)]
#[path = "principal_tests.rs"]
mod tests;
