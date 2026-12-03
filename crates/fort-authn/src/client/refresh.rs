//! [`Refresher`]: refreshes an OIDC credential before it expires (design/05 §2.3) under an
//! exclusive `flock` on the credential file (`std::fs::File::try_lock`). The lock holder re-reads
//! the file, so concurrent CLI processes and concurrent MCP tool calls refresh once. A refused
//! refresh token deletes the file ("run `fort login`"); an unreachable IdP keeps it. The stale
//! token is never handed back as fresh. [`CredentialStore::save`] and
//! [`CredentialStore::delete`] take the same lock, so a login or logout never races a refresh.

use std::fs::{self, File, TryLockError};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use fort_core::Clock;
use tokio::time::{Instant, sleep};

use super::credstore::{
    current_uid, encode_bound, open_private, parse_bound, read_capped, same_file, write_atomic,
};
use super::device::{IdpHttp, RawTokens, code_shown, id_claims};
use super::{BearerKind, ClientError, Credential, CredentialStore, DeviceTokens};

/// Refresh when the bearer expires in less than this.
pub const REFRESH_MARGIN_MS: i64 = 60_000;
pub(crate) const LOCK_WAIT: Duration = Duration::from_secs(30);
pub(crate) const LOCK_RETRY: Duration = Duration::from_millis(50);

/// Keeps a context's credential fresh.
#[derive(Clone)]
pub struct Refresher {
    store: CredentialStore,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Refresher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Refresher")
            .field("store", &self.store)
            .finish_non_exhaustive()
    }
}

impl Refresher {
    /// A refresher over `store`'s credential files.
    pub fn new(store: CredentialStore, clock: Arc<dyn Clock>) -> Self {
        Self { store, clock }
    }

    /// The credential to use for the next RPC: refreshed first when it expires within
    /// [`REFRESH_MARGIN_MS`] and has a refresh token.
    pub async fn ensure_fresh(&self, context: &str) -> Result<Credential, ClientError> {
        let cred = self.store.load(context)?;
        if !self.near_expiry(&cred) {
            return Ok(cred);
        }
        self.refresh_locked(context, |c| self.near_expiry(c)).await
    }

    /// After the daemon answered `token_expired` for `stale`: refresh once, unless another
    /// process already replaced `stale` in the file (then the file's credential is returned).
    pub async fn force_refresh(
        &self,
        context: &str,
        stale: &Credential,
    ) -> Result<Credential, ClientError> {
        self.refresh_locked(context, |c| c == stale).await
    }

    fn near_expiry(&self, c: &Credential) -> bool {
        match c {
            Credential::Oidc {
                refresh_token: Some(_),
                expires_at,
                ..
            } => {
                expires_at
                    .as_millis()
                    .saturating_sub(self.clock.now().as_millis())
                    < REFRESH_MARGIN_MS
            }
            _ => false,
        }
    }

    /// Takes the lock, re-reads the file, and refreshes only if `still_needed` holds for it.
    async fn refresh_locked(
        &self,
        context: &str,
        still_needed: impl Fn(&Credential) -> bool,
    ) -> Result<Credential, ClientError> {
        let path = self.store.cred_path(context)?;
        let not_logged_in = || ClientError::NotLoggedIn {
            context: context.to_owned(),
        };
        let uid = current_uid()?;
        // AUTH-008 on this path too: both directories, then the file.
        if !self.store.dirs_ok(uid)? {
            return Err(not_logged_in());
        }
        // Held until this function returns, after the new file is renamed into place; `save` and
        // `delete` wait for it, so the file cannot change under us.
        let _lock = lock_file(&path, uid).await?.ok_or_else(not_logged_in)?;
        let file = open_private(&path, uid)?.ok_or_else(not_logged_in)?;
        let (cred, ca) = parse_bound(&path, &read_capped(&path, file)?)?;
        if !still_needed(&cred) {
            return Ok(cred);
        }
        let fresh = self.refresh(context, &path, &cred).await?;
        // The refreshed credential keeps the CA it was saved for.
        write_atomic(&path, encode_bound(&fresh, ca)?.as_bytes())?;
        Ok(fresh)
    }

    /// One `grant_type=refresh_token` request.
    async fn refresh(
        &self,
        context: &str,
        path: &Path,
        cred: &Credential,
    ) -> Result<Credential, ClientError> {
        // Under the caller's lock, so not through `CredentialStore::delete` (which takes it).
        let relogin = || -> Result<Credential, ClientError> {
            match fs::remove_file(path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(ClientError::Io {
                        path: path.to_owned(),
                        source: e,
                    });
                }
                _ => {}
            }
            Err(ClientError::ReloginRequired {
                context: context.to_owned(),
            })
        };
        let Credential::Oidc {
            issuer,
            bearer,
            id_token,
            refresh_token: Some(refresh_token),
            ..
        } = cred
        else {
            // Nothing to refresh with: a token credential, or no refresh token.
            return Err(ClientError::ReloginRequired {
                context: context.to_owned(),
            });
        };
        let (Some(kind), Some(client_id)) = (BearerKind::parse(bearer), client_id_of(id_token))
        else {
            return relogin();
        };
        let http = IdpHttp::new(issuer)?;
        let ep = http.endpoints().await?;
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token.as_str()),
            ("client_id", client_id.as_str()),
        ];
        let tokens: DeviceTokens = match http
            .post_form::<RawTokens>(&ep.token, &form, "refresh")
            .await?
        {
            Ok(raw) => raw.into(),
            Err(code) if code == "invalid_grant" => return relogin(),
            Err(code) => {
                return Err(ClientError::Idp {
                    what: format!("refresh: {}", code_shown(&code)),
                });
            }
        };
        // L-K2 [live]: an IdP that returns no new ID token ends an `id_token` session here.
        if kind == BearerKind::IdToken && tokens.id_token().is_none() {
            return relogin();
        }
        merge(cred, kind, tokens, self.clock.now())
    }
}

/// The refreshed credential: new tokens where the IdP sent them, the old ones otherwise. The
/// bearer itself must be new: an old one is never given a later expiry.
pub(crate) fn merge(
    old: &Credential,
    kind: BearerKind,
    tokens: DeviceTokens,
    now: fort_core::TimestampMs,
) -> Result<Credential, ClientError> {
    {
        let mut fresh = old.clone();
        let new_id = tokens.id_token_owned();
        let (access, refresh, expires_in) = tokens.parts();
        let Credential::Oidc {
            id_token,
            access_token,
            refresh_token,
            expires_at,
            ..
        } = &mut fresh
        else {
            return Err(ClientError::Idp {
                what: "refresh: not an OIDC credential".into(),
            });
        };
        if let Some(t) = new_id {
            *id_token = t;
        }
        if kind == BearerKind::AccessToken && access.is_none() {
            return Err(ClientError::Idp {
                what: "refresh: no access_token".into(),
            });
        }
        if access.is_some() {
            *access_token = access;
        }
        if refresh.is_some() {
            *refresh_token = refresh;
        }
        *expires_at = match kind {
            BearerKind::IdToken => {
                let exp = id_claims(id_token)
                    .ok_or_else(|| ClientError::Idp {
                        what: "refresh: id_token has no exp".into(),
                    })?
                    .exp;
                fort_core::TimestampMs::from_millis(exp.saturating_mul(1000))
            }
            BearerKind::AccessToken => {
                let secs = expires_in.ok_or_else(|| ClientError::Idp {
                    what: "refresh: no expires_in".into(),
                })?;
                now.saturating_add(Duration::from_secs(secs))
            }
        };
        Ok(fresh)
    }
}

/// The client id the token was issued to: `azp`, else a single-valued `aud`.
fn client_id_of(id_token: &str) -> Option<String> {
    let c = id_claims(id_token)?;
    if let Some(azp) = c.azp {
        return Some(azp);
    }
    match c.aud? {
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Array(a) => match a.as_slice() {
            [serde_json::Value::String(s)] => Some(s.clone()),
            _ => None,
        },
        _ => None,
    }
}

enum Attempt {
    Locked(File),
    Busy,
    Missing,
}

/// One try at an exclusive lock on the credential file at `path`. A rename by the previous
/// holder swaps the file, so the locked file must still be the one at `path`.
fn try_lock_current(path: &Path, uid: u32) -> Result<Attempt, ClientError> {
    let io = |source| ClientError::Io {
        path: path.to_owned(),
        source,
    };
    let Some(file) = open_private(path, uid)? else {
        return Ok(Attempt::Missing);
    };
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(Attempt::Busy),
        Err(TryLockError::Error(e)) => return Err(io(e)),
    }
    let held = file.metadata().map_err(io)?;
    match fs::symlink_metadata(path) {
        Ok(now) if same_file(&held, &now) => Ok(Attempt::Locked(file)),
        // Replaced since we opened it: try the new file.
        Ok(_) => Ok(Attempt::Busy),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Attempt::Missing),
        Err(e) => Err(io(e)),
    }
}

/// The lock, waiting up to 30 s; `None` when there is no file.
async fn lock_file(path: &Path, uid: u32) -> Result<Option<File>, ClientError> {
    let start = Instant::now();
    loop {
        match try_lock_current(path, uid)? {
            Attempt::Locked(f) => return Ok(Some(f)),
            Attempt::Missing => return Ok(None),
            Attempt::Busy if start.elapsed() >= LOCK_WAIT => {
                return Err(ClientError::LockTimeout {
                    path: path.to_owned(),
                });
            }
            Attempt::Busy => sleep(LOCK_RETRY).await,
        }
    }
}

/// [`lock_file`] for the synchronous `save` and `delete`: the thread sleeps between tries.
pub(crate) fn lock_file_blocking(path: &Path, uid: u32) -> Result<Option<File>, ClientError> {
    let start = std::time::Instant::now();
    loop {
        match try_lock_current(path, uid)? {
            Attempt::Locked(f) => return Ok(Some(f)),
            Attempt::Missing => return Ok(None),
            Attempt::Busy if start.elapsed() >= LOCK_WAIT => {
                return Err(ClientError::LockTimeout {
                    path: path.to_owned(),
                });
            }
            Attempt::Busy => std::thread::sleep(LOCK_RETRY),
        }
    }
}
