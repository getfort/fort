//! The client side of signing in (design/05 §2.3, R40), used by `fort` and the operator MCP
//! server (ARC-004: no logic in bins): the OIDC device flow ([`DeviceLogin`]), the credential
//! cache `credentials/<context>.json` (0600) in the 0700 CLI config directory, refused when
//! group- or world-accessible or not owned by the user ([`CredentialStore`], AUTH-008), refresh
//! under an exclusive lock on the credential file ([`Refresher`]) and CA pinning ([`TrustStore`],
//! AUTH-003). No error carries a token, a device code or an IdP response body.

use std::path::PathBuf;

use fort_core::TimestampMs;
use fort_core::identity::PrincipalId;

/// Credential file format version.
pub const CREDENTIAL_VERSION: u32 = 1;

/// A cached credential. `Debug` never shows a token.
#[derive(Clone, PartialEq, Eq)]
pub enum Credential {
    /// From `fort login` (device flow).
    Oidc {
        /// Exact `iss`.
        issuer: String,
        /// The configured issuer handle.
        issuer_name: String,
        /// `id_token` or `access_token` (`auth.oidc.issuers[].bearer`).
        bearer: String,
        /// The ID token, wiped wherever a copy is dropped (SPA-454).
        id_token: zeroize::Zeroizing<String>,
        /// The access token, wiped likewise.
        access_token: Option<zeroize::Zeroizing<String>>,
        /// The refresh token, wiped likewise.
        refresh_token: Option<zeroize::Zeroizing<String>>,
        /// Bearer expiry.
        expires_at: TimestampMs,
        /// From `WhoAmI`.
        principal_id: PrincipalId,
    },
    /// A service-account token (`fort login --token-stdin`).
    Token {
        /// `arc_pat_…`, wiped wherever a copy is dropped (SPA-344).
        token: zeroize::Zeroizing<String>,
    },
}

impl Credential {
    /// The value for `authorization: Bearer …`: the token the issuer's `bearer` names.
    pub fn bearer_token(&self) -> Option<&str> {
        match self {
            Self::Oidc {
                bearer,
                id_token,
                access_token,
                ..
            } => match BearerKind::parse(bearer)? {
                BearerKind::IdToken => Some(id_token.as_str()),
                BearerKind::AccessToken => access_token.as_deref().map(String::as_str),
            },
            Self::Token { token } => Some(token.as_str()),
        }
    }
}

impl std::fmt::Debug for Credential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Oidc {
                issuer_name,
                expires_at,
                principal_id,
                ..
            } => f
                .debug_struct("Oidc")
                .field("issuer_name", issuer_name)
                .field("expires_at", expires_at)
                .field("principal_id", principal_id)
                .finish_non_exhaustive(),
            Self::Token { .. } => f.write_str("Token([redacted])"),
        }
    }
}

/// Why signing in, or reading or writing a credential, failed.
#[derive(thiserror::Error, Debug)]
pub enum ClientError {
    /// No credential for the context: run `fort login`.
    #[error("not logged in for context `{context}`; run `fort login`")]
    NotLoggedIn {
        /// The context.
        context: String,
    },
    /// The file or directory is accessible to others, not owned by the user, or a symlink
    /// (AUTH-008).
    #[error("{} {fix} (AUTH-008)", path.display())]
    Permissions {
        /// The offending path.
        path: PathBuf,
        /// What is wrong and how to fix it.
        fix: &'static str,
    },
    /// Reading, writing or locking a file failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: std::io::Error,
    },
    /// A credential or config file that does not parse, or has an unknown version.
    #[error("{} is malformed; run `fort login` to rewrite it", path.display())]
    Malformed {
        /// The file.
        path: PathBuf,
    },
    /// Neither `XDG_CONFIG_HOME` (absolute) nor `HOME` is set.
    #[error("cannot find the config directory: set HOME or XDG_CONFIG_HOME")]
    NoConfigDir,
    /// Not a valid context name (`^[a-z0-9][a-z0-9_-]{0,63}$`).
    #[error("invalid context name `{0}`")]
    InvalidContext(String),
    /// The IdP is unreachable, or refused or garbled a request.
    #[error("identity provider request failed: {what}")]
    Idp {
        /// Which step, and the OAuth error code when there is one.
        what: String,
    },
    /// The person denied the sign-in.
    #[error("sign-in was denied")]
    AccessDenied,
    /// The device code expired before the person approved it.
    #[error("sign-in code expired; run `fort login` again")]
    Expired,
    /// The refresh token was refused; the credential file was deleted.
    #[error("session for context `{context}` ended; run `fort login`")]
    ReloginRequired {
        /// The context.
        context: String,
    },
    /// The server's CA differs from the pinned one (AUTH-003).
    #[error(
        "server CA {presented} does not match the pinned {pinned}; run `fort login --reset-trust` only if the CA was replaced on purpose"
    )]
    TrustMismatch {
        /// The pinned (or `--ca-fingerprint`) fingerprint.
        pinned: String,
        /// The server's.
        presented: String,
    },
    /// No CA is pinned for the context yet.
    #[error("no CA pinned for context `{context}`; run `fort login`")]
    NotPinned {
        /// The context.
        context: String,
    },
    /// A `--ca-fingerprint` that is not 64 hex digits.
    #[error("CA fingerprint must be 64 hex digits (colons allowed)")]
    BadFingerprint,
    /// Another process held the credential file's lock too long.
    #[error("timed out waiting for the lock on {}", path.display())]
    LockTimeout {
        /// The credential file.
        path: PathBuf,
    },
}

mod credfile;
mod credstore;
mod device;
mod refresh;
mod secret_text;
mod trust;

pub use credstore::{CredentialStore, config_dir, load_token_file};
pub(crate) use credstore::{current_uid, encode_bound};
pub use device::{BearerKind, DeviceLogin, DeviceTokens, LoginIssuer, PendingLogin};
pub use refresh::{REFRESH_MARGIN_MS, Refresher};
pub use trust::{Fingerprint, TrustDecision, TrustStore};

#[cfg(test)]
#[path = "credstore_tests.rs"]
mod credstore_tests;
#[cfg(test)]
#[path = "device_tests.rs"]
mod device_tests;
#[cfg(test)]
#[path = "refresh_tests.rs"]
mod refresh_tests;
#[cfg(test)]
#[path = "tests.rs"]
mod tests;
#[cfg(test)]
#[path = "trust_tests.rs"]
mod trust_tests;
