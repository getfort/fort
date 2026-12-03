//! The operator's own credential (design/09 §2.2; OPM-002, OPM-008): `FORT_TOKEN_FILE` (0600,
//! owned by the user, absolute, an `arc_pat_` token), else the CLI cache of `fort login`,
//! refreshed single-flight. A set but unusable token file never falls back to the cache. The
//! admin socket is never read, and the `FORT_TOKEN` value is ignored (`CredentialStore::new`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use fort_authn::client::{
    ClientError as AuthnError, Credential, CredentialStore, Refresher, TrustStore, load_token_file,
};
use fort_config::CliContext;
use fort_core::Clock;
use zeroize::Zeroizing;

use crate::McpError;
use crate::client::{AuthHint, ClientError};

/// Where the bearer comes from.
enum AuthSource {
    TokenFile(PathBuf),
    Cache(Refresher),
}

/// The credential of one server process.
pub(crate) struct Auth {
    source: AuthSource,
    store: CredentialStore,
    context: String,
    /// Single-flight refresh within the process; the credential file's lock covers other
    /// processes (M07f).
    gate: tokio::sync::Mutex<()>,
}

impl std::fmt::Debug for Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let source = match self.source {
            AuthSource::TokenFile(_) => "token_file",
            AuthSource::Cache(_) => "cli_cache",
        };
        f.debug_struct("Auth")
            .field("source", &source)
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

/// The value for `authorization: Bearer …`, and the credential it came from.
pub(crate) struct Bearer {
    pub(crate) value: Zeroizing<String>,
    used: Option<Credential>,
}

impl std::fmt::Debug for Bearer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Bearer([redacted])")
    }
}

/// The CLI config directory and context name of `credentials`, which must be exactly
/// `<dir>/credentials/<name>.json` (R40).
pub(crate) fn context_of(credentials: &Path) -> Result<(PathBuf, String), McpError> {
    let bad = || McpError::Config {
        key: "credentials",
        why: "must be <config dir>/credentials/<context>.json",
    };
    let name = credentials
        .file_stem()
        .and_then(|s| s.to_str())
        .ok_or_else(bad)?;
    let dir = credentials
        .parent()
        .and_then(Path::parent)
        .ok_or_else(bad)?;
    match CliContext::credentials_path(dir, name) {
        Some(p) if p == credentials => Ok((dir.to_owned(), name.to_owned())),
        _ => Err(bad()),
    }
}

/// The credential source: `token_file` (the `FORT_TOKEN_FILE` value) when set, else the cache.
pub(crate) fn select_source(
    token_file: Option<OsString>,
    credentials: &Path,
    clock: Arc<dyn Clock>,
) -> Result<Auth, McpError> {
    let (dir, context) = context_of(credentials)?;
    let store = CredentialStore::new(dir);
    let source = match token_file {
        Some(path) => AuthSource::TokenFile(PathBuf::from(path)),
        None => AuthSource::Cache(Refresher::new(store.clone(), clock)),
    };
    Ok(Auth {
        source,
        store,
        context,
        gate: tokio::sync::Mutex::new(()),
    })
}

impl Auth {
    /// The context's CA pins (`config.toml`), read on every check, never written.
    pub(crate) fn trust(&self) -> TrustStore {
        TrustStore::new(self.store.clone())
    }

    /// The CLI context.
    pub(crate) fn context_name(&self) -> &str {
        &self.context
    }

    /// The bearer for the next RPC, read fresh (a new `fort login` or a rotated token file is
    /// picked up); the cached credential is refreshed first when it is about to expire.
    pub(crate) async fn bearer(&self) -> Result<Bearer, ClientError> {
        match &self.source {
            AuthSource::TokenFile(path) => token_file(path),
            AuthSource::Cache(refresher) => {
                let _one = self.gate.lock().await;
                let cred = refresher
                    .ensure_fresh(&self.context)
                    .await
                    .map_err(|e| map_authn(&e))?;
                from_credential(cred)
            }
        }
    }

    /// After the daemon answered `TOKEN_EXPIRED` for `used`: one forced refresh.
    pub(crate) async fn after_token_expired(&self, used: &Bearer) -> Result<Bearer, ClientError> {
        let not_auth = ClientError::NotAuthenticated {
            hint: AuthHint::Login,
        };
        let (AuthSource::Cache(refresher), Some(stale)) = (&self.source, &used.used) else {
            return Err(not_auth);
        };
        let _one = self.gate.lock().await;
        let fresh = refresher
            .force_refresh(&self.context, stale)
            .await
            .map_err(|e| map_authn(&e))?;
        if &fresh == stale {
            return Err(not_auth);
        }
        from_credential(fresh)
    }
}

fn token_file(path: &Path) -> Result<Bearer, ClientError> {
    let refused = ClientError::NotAuthenticated {
        hint: AuthHint::TokenFile,
    };
    if !path.is_absolute() {
        return Err(refused);
    }
    let token = load_token_file(path).map_err(|_| refused.clone())?;
    if !token.starts_with("arc_pat_") {
        return Err(refused);
    }
    Ok(Bearer {
        value: token,
        used: None,
    })
}

fn from_credential(cred: Credential) -> Result<Bearer, ClientError> {
    let value = cred
        .bearer_token()
        .map(|t| Zeroizing::new(t.to_owned()))
        .ok_or(ClientError::NotAuthenticated {
            hint: AuthHint::Login,
        })?;
    Ok(Bearer {
        value,
        used: Some(cred),
    })
}

/// An authn failure as a [`ClientError`]; no path or text of it is kept.
pub(crate) fn map_authn(e: &AuthnError) -> ClientError {
    let hint = match e {
        AuthnError::TrustMismatch { .. } => return ClientError::TrustMismatch,
        AuthnError::Idp { .. } => AuthHint::IdpUnavailable,
        _ => AuthHint::Login,
    };
    ClientError::NotAuthenticated { hint }
}
