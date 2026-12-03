//! The credential file's JSON (design/05 §2.3): `CredFile`, its `Body`, and reading and writing
//! it. Moved unchanged out of `credstore.rs`, which keeps the store, the locking and the checks.

use std::path::{Path, PathBuf};

use fort_core::TimestampMs;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{CREDENTIAL_VERSION, ClientError, Credential, Fingerprint};

/// design/05 §2.3's JSON.
#[derive(Serialize, Deserialize)]
struct CredFile {
    version: u32,
    /// The CA of the server the credential is for (`save_bound`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ca_fingerprint: Option<String>,
    #[serde(flatten)]
    body: Body,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Body {
    Oidc {
        issuer: String,
        issuer_name: String,
        bearer: String,
        #[serde(with = "super::secret_text")]
        id_token: Zeroizing<String>,
        #[serde(default, with = "super::secret_text::option")]
        access_token: Option<Zeroizing<String>>,
        #[serde(default, with = "super::secret_text::option")]
        refresh_token: Option<Zeroizing<String>>,
        expires_at_ms: i64,
        principal_id: String,
    },
    Token {
        #[serde(with = "super::secret_text")]
        token: Zeroizing<String>,
    },
}

pub(crate) fn parse(path: &Path, raw: &[u8]) -> Result<Credential, ClientError> {
    parse_bound(path, raw).map(|(c, _)| c)
}

/// The credential and the CA it was saved for.
pub(crate) fn parse_bound(
    path: &Path,
    raw: &[u8],
) -> Result<(Credential, Option<Fingerprint>), ClientError> {
    let bad = || ClientError::Malformed {
        path: path.to_owned(),
    };
    let f: CredFile = serde_json::from_slice(raw).map_err(|_| bad())?;
    if f.version != CREDENTIAL_VERSION {
        return Err(bad());
    }
    let ca = f
        .ca_fingerprint
        .as_deref()
        .map(Fingerprint::parse)
        .transpose()
        .map_err(|_| bad())?;
    let cred = match f.body {
        Body::Oidc {
            issuer,
            issuer_name,
            bearer,
            id_token,
            access_token,
            refresh_token,
            expires_at_ms,
            principal_id,
        } => Credential::Oidc {
            issuer,
            issuer_name,
            bearer,
            id_token,
            access_token,
            refresh_token,
            expires_at: TimestampMs::from_millis(expires_at_ms),
            principal_id: principal_id.parse().map_err(|_| bad())?,
        },
        Body::Token { token } => Credential::Token { token },
    };
    Ok((cred, ca))
}

/// design/05 §2.3's JSON for `cred`, with the CA it is for.
pub(crate) fn encode_bound(
    cred: &Credential,
    ca: Option<Fingerprint>,
) -> Result<Zeroizing<String>, ClientError> {
    let body = match cred.clone() {
        Credential::Oidc {
            issuer,
            issuer_name,
            bearer,
            id_token,
            access_token,
            refresh_token,
            expires_at,
            principal_id,
        } => Body::Oidc {
            issuer,
            issuer_name,
            bearer,
            id_token,
            access_token,
            refresh_token,
            expires_at_ms: expires_at.as_millis(),
            principal_id: principal_id.to_string(),
        },
        Credential::Token { token } => Body::Token { token },
    };
    let f = CredFile {
        version: CREDENTIAL_VERSION,
        ca_fingerprint: ca.map(|c| c.to_string()),
        body,
    };
    serde_json::to_string(&f)
        .map(Zeroizing::new)
        .map_err(|_| ClientError::Malformed {
            path: PathBuf::from("<credential>"),
        })
}

#[cfg(test)]
#[path = "credfile_tests.rs"]
mod body_tests;
