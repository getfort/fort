//! `fort up --local-auth --local-delivery handoff` (M25e, design/18 §2): S21 stages the first
//! administrator and writes its temporary password to a root-only file, **without** finalizing.
//! A cloud adapter publishes the file to a private secret, then runs `fort admin local
//! finalize`; until then the account is `delivery_pending` and the password cannot sign in.
//!
//! The directory must be absolute, root-owned, `0700`, with no symlink anywhere in its path
//! (created `0700` when absent). The file is written atomically: an exclusive `0600` temporary
//! file, `fsync`, rename, `fsync` of the directory. Only the path, the principal id and the epoch
//! are printed; the password never reaches the terminal, a log or an error text.
//!
//! **Resume.** When staging answers `NEEDS_REISSUE` (an earlier run staged the account) and the
//! handoff file is root-owned `0600`, unexpired and names that same principal, the run treats the
//! delivery as already staged: it stages nothing, resets nothing and rewrites nothing, and S22 to
//! S24 finish the install. Any other file keeps M25d's refusal naming `fort admin local reset`.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Component, Path, PathBuf};

use fort_core::PrincipalId;
use fort_core::ledger::ts;
use fort_core::local_auth::LocalUsername;
use fort_core::time::TimestampMs;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::super::fsops::Change;
use super::super::keys::{Ids, Layout};
use super::super::oflag::O_NOFOLLOW;
use super::local::LocalMode;
use super::local_rpc::{LocalRpc, StageRequest, Staged, StagedAccount};
use super::{UpCtx, UpError};

/// The handoff file as written. Borrows, so the password has no second copy.
#[derive(Serialize)]
struct Out<'a> {
    username: &'a str,
    temporary_password: &'a str,
    expires_at: &'a str,
    console_url: &'a str,
    principal_id: String,
    epoch: i64,
}

/// What a resume reads back: never the password.
#[derive(Deserialize)]
struct Seen {
    username: String,
    expires_at: String,
    principal_id: String,
    epoch: i64,
}

/// The file's path for `username` in `dir`.
pub(crate) fn file_in(dir: &Path, username: &str) -> PathBuf {
    dir.join(format!("{username}.json"))
}

fn refused(dir: &Path, why: &str) -> UpError {
    UpError::Failed(format!(
        "local account: the handoff directory {} {why}",
        dir.display()
    ))
}

fn after_staging(principal: &PrincipalId, why: impl std::fmt::Display) -> UpError {
    UpError::Failed(format!(
        "the local administrator was created but its handoff file was not written ({why}); \
         run `sudo fort admin local reset {principal}`"
    ))
}

/// The handoff directory under `layout`, made safe: every component below the layout root is a
/// real directory (never a symlink), missing ones are created `0700` for `root`, and the last one
/// is owned by `root` with mode `0700` exactly.
pub(crate) fn prepare_dir(layout: &Layout, abs: &Path, root: Ids) -> Result<PathBuf, UpError> {
    let text = abs
        .to_str()
        .filter(|_| abs.is_absolute())
        .ok_or_else(|| refused(abs, "is not an absolute path"))?;
    let mut at = layout.path("/");
    for c in Path::new(text).components() {
        match c {
            Component::RootDir => continue,
            Component::Normal(part) => at.push(part),
            _ => return Err(refused(abs, "has a `.` or `..` component")),
        }
        match fs::symlink_metadata(&at) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(refused(abs, "has a symlink in its path"));
            }
            Ok(m) if !m.is_dir() => return Err(refused(abs, "has a non-directory in its path")),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&at)
                    .map_err(|_| refused(abs, "could not be created"))?;
                std::os::unix::fs::chown(&at, Some(root.uid), Some(root.gid))
                    .map_err(|_| refused(abs, "could not be given to root"))?;
            }
            Err(_) => return Err(refused(abs, "could not be read")),
        }
    }
    let m = fs::symlink_metadata(&at).map_err(|_| refused(abs, "could not be read"))?;
    if m.uid() != root.uid || m.mode() & 0o7777 != 0o700 {
        return Err(refused(abs, "must be owned by root with mode 0700"));
    }
    Ok(at)
}

fn body(a: &StagedAccount, expires: &str, url: &str) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let out = Out {
        username: &a.username,
        temporary_password: &a.password,
        expires_at: expires,
        console_url: url,
        principal_id: a.principal.to_string(),
        epoch: a.epoch,
    };
    // Sized up front so the buffer never reallocates, which would leave an unzeroed copy.
    let mut buf = Zeroizing::new(Vec::with_capacity(1024));
    serde_json::to_writer(&mut *buf, &out).map_err(|_| "the file could not be encoded")?;
    buf.push(b'\n');
    Ok(buf)
}

/// Writes `bytes` to `path` atomically: exclusive `0600` temporary file, `fsync`, rename,
/// `fsync` of the directory.
pub(crate) fn write_atomic(
    dir: &Path,
    path: &Path,
    bytes: &[u8],
    root: Ids,
) -> Result<(), &'static str> {
    let tmp = dir.join(format!(".handoff-{}.tmp", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let write = || -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW)
            .open(&tmp)?;
        std::os::unix::fs::fchown(&f, Some(root.uid), Some(root.gid))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    };
    write().map_err(|_| {
        let _ = fs::remove_file(&tmp);
        "the file could not be written"
    })
}

/// The handoff file for `principal`, when it is root-owned `0600`, a regular file, unexpired at
/// `now` and names exactly that principal; `None` otherwise (the caller refuses).
pub(crate) fn resumable(
    path: &Path,
    username: &str,
    principal: &PrincipalId,
    now: TimestampMs,
    root: Ids,
) -> Option<i64> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.uid() != root.uid || m.mode() & 0o7777 != 0o600 {
        return None;
    }
    let mut text = Zeroizing::new(String::new());
    f.read_to_string(&mut text).ok()?;
    let seen: Seen = serde_json::from_str(&text).ok()?;
    let expires = ts::parse(&seen.expires_at).ok()?;
    let same = seen.principal_id == principal.to_string() && seen.username == username;
    (same && seen.epoch > 0 && expires > now).then_some(seen.epoch)
}

/// A `NEEDS_REISSUE` answer: resumed when the earlier file is still valid, else M25d's refusal.
fn resumed(
    username: &str,
    id: &PrincipalId,
    shown: &Path,
    epoch: Option<i64>,
) -> Result<(String, Change), UpError> {
    match epoch {
        Some(epoch) => Ok((
            format!(
                "local administrator {username} ({id}): staged earlier, handoff file {} kept (epoch {epoch})",
                shown.display()
            ),
            Change::Skip,
        )),
        None => Err(UpError::Failed(format!(
            "an earlier install created the administrator but its handoff file is missing, \
             expired or does not match; run `sudo fort admin local reset {id}`"
        ))),
    }
}

/// S21 in handoff mode: stage, write the handoff file, never finalize. Returns the step's line.
pub(super) fn bootstrap(
    ctx: &UpCtx<'_>,
    rpc: &dyn LocalRpc,
    mode: &LocalMode,
    dir: &Path,
    url: &str,
    root: Ids,
) -> Result<(String, Change), UpError> {
    if ctx.sys.euid() != 0 {
        return Err(UpError::Usage(
            "--local-delivery handoff needs root: run it with sudo".into(),
        ));
    }
    // Before any call, so an unsafe directory refuses before an account is staged.
    let at = prepare_dir(&ctx.layout, dir, root)?;
    let username = mode.admin_username.to_string();
    let path = file_in(&at, &username);
    let shown = file_in(dir, &username);
    let staged = ctx
        .rt
        .block_on(rpc.stage(StageRequest::Bootstrap {
            username: username.clone(),
        }))
        .map_err(|e| UpError::Failed(format!("local account: {}", e.0)))?;
    let account = match staged {
        Staged::Account(a) => a,
        Staged::AdminExists => {
            return Ok((
                "admin exists (no account created, no handoff file)".into(),
                Change::Skip,
            ));
        }
        Staged::NeedsReissue(id) => {
            let epoch = resumable(&path, &username, &id, ctx.sys.now(), root);
            return resumed(&username, &id, &shown, epoch);
        }
        Staged::CredentialsRevoked(_) => {
            return Err(UpError::Failed(
                "local account: unexpected answer for the first administrator".into(),
            ));
        }
    };
    let principal = account.principal;
    // The server's name becomes a file name: only the name asked for is used.
    if LocalUsername::new(account.username.clone()).is_err() || account.username != username {
        return Err(after_staging(
            &principal,
            "the server returned another username",
        ));
    }
    let expires = ts::format(TimestampMs::from_millis(account.expires_ms))
        .map_err(|_| after_staging(&principal, "the server returned a bad expiry"))?;
    let bytes = body(&account, &expires, url).map_err(|e| after_staging(&principal, e))?;
    write_atomic(&at, &path, &bytes, root).map_err(|e| after_staging(&principal, e))?;
    Ok((
        format!(
            "local administrator {username} ({principal}): handoff file {} written (epoch {}); activate it with `fort admin local finalize {principal} --epoch {}`",
            shown.display(),
            account.epoch,
            account.epoch
        ),
        Change::Create,
    ))
}
