//! Delivering a staged local account's temporary password (M25d, design/18 §6).
//!
//! The order is fixed: prepare the invoking user's directories, stage the account (the server
//! returns the password once), write the password to a private file as that user, then finalize
//! the delivery. Only the file's path, the sign-in URL and the expiry are printed; the password
//! never reaches the terminal, a log or an error text. A failure after staging leaves the
//! account in `delivery_pending` and names the one command that recovers it.

use std::path::PathBuf;

use fort_authn::bootstrap::{InvokingUser, prepare_dirs, write_as_user};
use fort_core::PrincipalId;
use fort_core::ledger::ts;
use fort_core::local_auth::LocalUsername;
use fort_core::time::TimestampMs;
use serde::Serialize;
use zeroize::Zeroizing;

use super::UpError;
use super::local_rpc::{LocalRpc, StageRequest, Staged, StagedAccount};

/// The directory under the user's `~/.config/fort` that holds the delivery files.
const DIR: &str = "local-accounts";

/// What was delivered, or why nothing was.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Delivered {
    /// The password is in `path`, and the account is active for its first sign-in.
    Written {
        principal: PrincipalId,
        username: String,
        path: PathBuf,
        expires: String,
    },
    /// An administrator already exists; nothing was written.
    AdminExists,
    /// An earlier install is waiting for its delivery; `reset` finishes it.
    NeedsReissue(PrincipalId),
    /// A disabled account's credentials were revoked; no password exists.
    CredentialsRevoked(PrincipalId),
}

/// The delivery file. Borrows, so the password has no second copy.
#[derive(Serialize)]
struct File<'a> {
    username: &'a str,
    temporary_password: &'a str,
    expires_at: &'a str,
    console_url: &'a str,
}

/// The console's sign-in page for `public_url`.
pub(crate) fn sign_in_url(public_url: &str) -> String {
    format!("{}/auth/local/login", public_url.trim_end_matches('/'))
}

fn failed(what: impl std::fmt::Display) -> UpError {
    UpError::Failed(format!("local account: {what}"))
}

/// The text a failure after staging prints: the account exists, its password is lost, and one
/// command issues a new one.
fn after_staging(username: &str, principal: &PrincipalId, why: impl std::fmt::Display) -> UpError {
    UpError::Failed(format!(
        "local account {username} was created but its password was not delivered ({why}); \
         run `sudo fort admin local reset {principal}`"
    ))
}

fn body(a: &StagedAccount, expires: &str, url: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let file = File {
        username: &a.username,
        temporary_password: &a.password,
        expires_at: expires,
        console_url: url,
    };
    // Sized up front so the buffer never reallocates, which would leave an unzeroed copy.
    let mut out = Zeroizing::new(Vec::with_capacity(1024));
    serde_json::to_writer(&mut *out, &file).map_err(|_| "the file could not be encoded")?;
    out.push(b'\n');
    Ok(out)
}

/// Stages `req` and delivers the password to `user`'s private file; `sign_in` is the URL stored
/// in the file and printed by the caller.
pub(crate) fn deliver(
    rt: &tokio::runtime::Handle,
    user: &InvokingUser,
    rpc: &dyn LocalRpc,
    req: StageRequest,
    sign_in: &str,
) -> Result<Delivered, UpError> {
    // Before any call, so an unusable home refuses before an account is staged.
    prepare_dirs(user).map_err(failed)?;
    let staged = rt
        .block_on(rpc.stage(req))
        .map_err(|e| failed(e.0.as_str()))?;
    let account = match staged {
        Staged::Account(a) => a,
        Staged::AdminExists => return Ok(Delivered::AdminExists),
        Staged::NeedsReissue(p) => return Ok(Delivered::NeedsReissue(p)),
        Staged::CredentialsRevoked(p) => return Ok(Delivered::CredentialsRevoked(p)),
    };
    let StagedAccount {
        principal,
        username,
        epoch,
        expires_ms,
        ..
    } = &account;
    // The server's name becomes a file name: only a valid username is used.
    if LocalUsername::new(username.clone()).is_err() {
        return Err(after_staging(
            "(unnamed)",
            principal,
            "the server returned an invalid username",
        ));
    }
    let expires = ts::format(TimestampMs::from_millis(*expires_ms))
        .map_err(|_| after_staging(username, principal, "the server returned a bad expiry"))?;
    let dir = user.config_dir.join(DIR);
    let path = dir.join(format!("{username}.json"));
    let bytes =
        body(&account, &expires, sign_in).map_err(|e| after_staging(username, principal, e))?;
    write_as_user(user, &dir, &path, &bytes).map_err(|e| after_staging(username, principal, e))?;
    // Activated now or already active at this epoch are both delivered; any error is not.
    rt.block_on(rpc.finalize(principal, *epoch))
        .map_err(|e| after_staging(username, principal, e.text.0.as_str()))?;
    Ok(Delivered::Written {
        principal: *principal,
        username: username.clone(),
        path,
        expires,
    })
}

#[cfg(test)]
#[path = "local_delivery_tests.rs"]
mod tests;
