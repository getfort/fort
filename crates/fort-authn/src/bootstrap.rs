//! The bootstrap admin (design/05 §2.6, design/11 §3.11), run by `fort admin bootstrap` (M15b)
//! as root over the admin socket. With no admin, it finds or creates `bootstrap-admin`, binds it
//! to `admin @ global` and issues a 24 h token, each step resuming an interrupted run. The token
//! goes only into the invoking user's 0600 `credentials/local.json`; no output, log, error or
//! `Debug` carries it (AUTH-009, OPS-013).

use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use async_trait::async_trait;
use fort_config::cli::CliConfig;
use fort_core::PrincipalId;
use fort_core::identity::{GroupKey, ServiceAccountName};
use fort_core::time::TimestampMs;
use zeroize::Zeroizing;

use crate::client::{self, Credential, Fingerprint};

/// The bootstrap service account's name.
pub const ACCOUNT: &str = "bootstrap-admin";
/// The bootstrap token's lifetime (AUTH-009: at most 24 h).
pub const TOKEN_TTL: Duration = Duration::from_hours(24);
/// The bootstrap token's description.
pub const DESCRIPTION: &str = "bootstrap";
/// The CLI context the token is delivered for.
pub const CONTEXT: &str = "local";
const MAX_CONFIG: u64 = 64 * 1024;

/// One `admin @ global` binding, as the admin-socket RPCs show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdminBinding {
    /// A principal bound directly; `enabled` is false when it is disabled.
    Principal {
        /// The principal.
        id: PrincipalId,
        /// Not disabled.
        enabled: bool,
    },
    /// An IdP group.
    Group(GroupKey),
}

/// What `create_service_account` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Created {
    /// A new account.
    New(PrincipalId),
    /// The name is taken (another run created it first).
    NameTaken,
}

/// The admin-socket calls the bootstrap makes; M15b implements it over the frozen RPCs.
#[async_trait]
pub trait BootstrapApi: Send + Sync {
    /// Every `admin @ global` binding (every page of `ListRoleBindings`, principals' `disabled`
    /// from `ListPrincipals`; a principal missing there counts as enabled). Any error fails the
    /// bootstrap before anything is created.
    async fn global_admin_bindings(&self) -> Result<Vec<AdminBinding>, BootstrapError>;
    /// The service account named `name`.
    async fn find_service_account(
        &self,
        name: &ServiceAccountName,
    ) -> Result<Option<PrincipalId>, BootstrapError>;
    /// Creates the service account `name`.
    async fn create_service_account(
        &self,
        name: &ServiceAccountName,
    ) -> Result<Created, BootstrapError>;
    /// Binds `id` to `admin @ global`; an existing binding is fine.
    async fn bind_admin_global(&self, id: &PrincipalId) -> Result<(), BootstrapError>;
    /// Issues a token for `id`: the token and its expiry.
    async fn issue_token(
        &self,
        id: &PrincipalId,
        ttl: Duration,
        description: &str,
    ) -> Result<(Zeroizing<String>, TimestampMs), BootstrapError>;
    /// Revokes every active token of `id`; returns how many.
    async fn revoke_tokens(&self, id: &PrincipalId) -> Result<u32, BootstrapError>;
}

/// Why the bootstrap stopped. Never carries a token.
#[derive(thiserror::Error, Debug)]
pub enum BootstrapError {
    /// An admin-socket call failed.
    #[error("admin socket call failed: {0}")]
    Api(String),
    /// `--reissue-bootstrap-token` without a `bootstrap-admin` account.
    #[error("no `bootstrap-admin` service account; run `fort admin bootstrap` first")]
    NoBootstrapAccount,
    /// `--reissue-bootstrap-token` when `bootstrap-admin` no longer holds `admin @ global`.
    #[error(
        "bootstrap-admin no longer holds admin @ global; grant roles through the admin socket (break-glass) instead"
    )]
    NotAdmin,
    /// The name was taken, yet no account has it.
    #[error("`bootstrap-admin` exists but cannot be found")]
    AccountVanished,
    /// `$SUDO_UID`, `$SUDO_GID` or the account entry is unusable.
    #[error("cannot determine the invoking user: {0}")]
    InvokingUser(&'static str),
    /// A path that is not safe to write the credential through.
    #[error("{} {why}", path.display())]
    Unsafe {
        /// The path.
        path: PathBuf,
        /// What is wrong.
        why: &'static str,
    },
    /// Reading or writing a file failed.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: std::io::Error,
    },
}

/// Whether an admin exists: any enabled principal bound directly, or any group binding however
/// long ago its members were seen. The client cannot see group members, so this errs toward
/// not issuing (OPS-013 only requires that a token is issued solely when no admin exists).
pub fn admin_exists(bindings: &[AdminBinding]) -> bool {
    bindings.iter().any(|b| match b {
        AdminBinding::Principal { enabled, .. } => *enabled,
        AdminBinding::Group(_) => true,
    })
}

/// Who ran `sudo fort …`, and their CLI config directory (`<home>/.config/fort`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvokingUser {
    /// `$SUDO_UID`, else this process's uid.
    pub uid: u32,
    /// `$SUDO_GID`, else the account's primary group.
    pub gid: u32,
    /// `<home>/.config/fort`, the account's home.
    pub config_dir: PathBuf,
}

/// The invoking user, from `$SUDO_UID`/`$SUDO_GID` and the system account database.
pub fn invoking_user() -> Result<InvokingUser, BootstrapError> {
    let uid = match env_id("SUDO_UID")? {
        Some(uid) => uid,
        None => client::current_uid().map_err(|_| BootstrapError::InvokingUser("no uid"))?,
    };
    let (pw_gid, home) =
        passwd_entry(&account_line(uid)?, uid).ok_or(BootstrapError::InvokingUser("no account"))?;
    let gid = env_id("SUDO_GID")?.unwrap_or(pw_gid);
    let config_dir = home.join(".config").join("fort");
    Ok(InvokingUser {
        uid,
        gid,
        config_dir,
    })
}

fn env_id(k: &'static str) -> Result<Option<u32>, BootstrapError> {
    let v = std::env::var(k).ok().filter(|v| !v.is_empty());
    v.map(|v| v.parse().map_err(|_| BootstrapError::InvokingUser(k)))
        .transpose()
}

/// `uid`'s record from the system account database, not only `/etc/passwd`: NSS on Linux
/// (`getent`: files, LDAP, SSSD), Open Directory on macOS (`id -P`). Absolute paths, so `PATH`
/// is not consulted.
pub(crate) fn account_line(uid: u32) -> Result<String, BootstrapError> {
    let (cmd, flag) = if cfg!(target_os = "linux") {
        ("/usr/bin/getent", "passwd")
    } else {
        ("/usr/bin/id", "-P")
    };
    let run = std::process::Command::new(cmd)
        .args([flag, &uid.to_string()])
        .output();
    let out = run.map_err(io(Path::new(cmd)))?;
    let text = out.status.success().then_some(out.stdout);
    text.and_then(|b| String::from_utf8(b).ok())
        .ok_or(BootstrapError::InvokingUser("no account"))
}

/// The gid and absolute home of `uid` in passwd records: `name:pw:uid:gid:gecos:home:shell`, or
/// the 10-field form of `id -P` (`…:gid:class:change:expire:gecos:home:shell`).
pub(crate) fn passwd_entry(text: &str, uid: u32) -> Option<(u32, PathBuf)> {
    text.lines().find_map(|line| {
        let f: Vec<&str> = line.split(':').collect();
        let home = f.len().checked_sub(2).and_then(|i| f.get(i));
        let (Some(u), Some(g), Some(home)) = (f.get(2), f.get(3), home) else {
            return None;
        };
        let home = Path::new(home);
        (matches!(f.len(), 7 | 10) && u.parse::<u32>() == Ok(uid) && home.is_absolute())
            .then(|| g.parse().ok().map(|g| (g, home.to_owned())))
            .flatten()
    })
}

/// The `local` context's connection details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalContext {
    /// `<host>:<port>` of the API.
    pub server: String,
    /// The CA fingerprint, read locally from `/var/lib/fort/keys/ca.pem` (no TOFU prompt).
    pub ca_fingerprint: Fingerprint,
}

/// First install, or `--reissue-bootstrap-token`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Issue only when no admin exists.
    Install,
    /// Revoke the account's tokens and issue a new one.
    Reissue,
}

/// What the bootstrap did. Holds no token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// An admin exists: nothing was created or issued.
    AdminExists,
    /// A token was issued and written to `credential_path`.
    Issued {
        /// `<config_dir>/credentials/local.json`.
        credential_path: PathBuf,
        /// The token's expiry.
        expires_at: TimestampMs,
    },
}

/// Runs the bootstrap. The invoking user's directories are checked before any call, so an
/// unusable target refuses before a token exists.
pub async fn bootstrap(
    api: &dyn BootstrapApi,
    user: &InvokingUser,
    ctx: &LocalContext,
    mode: Mode,
) -> Result<Outcome, BootstrapError> {
    prepare_dirs(user)?;
    let name = ServiceAccountName::new(ACCOUNT)
        .map_err(|_| BootstrapError::InvokingUser("bad account name"))?;
    let id = match mode {
        Mode::Install => {
            if admin_exists(&api.global_admin_bindings().await?) {
                return Ok(Outcome::AdminExists);
            }
            match api.find_service_account(&name).await? {
                Some(id) => id,
                None => match api.create_service_account(&name).await? {
                    Created::New(id) => id,
                    Created::NameTaken => api
                        .find_service_account(&name)
                        .await?
                        .ok_or(BootstrapError::AccountVanished)?,
                },
            }
        }
        Mode::Reissue => {
            let id = api
                .find_service_account(&name)
                .await?
                .ok_or(BootstrapError::NoBootstrapAccount)?;
            // Reissue never grants admin (design/05 §2.6 step 5, SPA-344): an operator who
            // removed the binding meant it, so it refuses before anything is revoked.
            let bindings = api.global_admin_bindings().await?;
            let holds = bindings
                .iter()
                .any(|b| matches!(b, AdminBinding::Principal { id: p, .. } if *p == id));
            if !holds {
                return Err(BootstrapError::NotAdmin);
            }
            api.revoke_tokens(&id).await?;
            id
        }
    };
    if mode == Mode::Install {
        api.bind_admin_global(&id).await?;
    }
    let (token, expires_at) = api.issue_token(&id, TOKEN_TTL, DESCRIPTION).await?;
    let credential_path = deliver(user, ctx, &token, CONTEXT)?;
    Ok(Outcome::Issued {
        credential_path,
        expires_at,
    })
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> BootstrapError + '_ {
    move |source| BootstrapError::Io {
        path: path.to_owned(),
        source,
    }
}

fn refused_path(path: &Path, why: &'static str) -> BootstrapError {
    BootstrapError::Unsafe {
        path: path.to_owned(),
        why,
    }
}

/// The shell every script that must make a change durable starts with. `flush PATH` is
/// `sync PATH` where `sync` takes operands (GNU, `BusyBox`), else a full `sync`, chosen once; it
/// fails the script when the flush fails (`set -e`). `settle DIR` flushes `DIR`, every directory
/// above it that the invoking user owns, and the parent of each, **whether or not this run made
/// it**: flushing a directory does not make its own entry in the parent durable, and a retry
/// after a failed flush finds the directory already there, so only an unconditional flush makes a
/// retry correct (AUTH-015). A directory the user owns is one this script (or an earlier run of
/// it) could have created; the walk stops above the first one it does not own.
macro_rules! durable_sh {
    () => {
        r#"if sync --help 2>&1 | grep -q FILE; then flush() { sync -- "$1"; }; else flush() { sync; }; fi
settle() {
  s="$1"
  while [ -O "$s" ] && [ "$s" != "/" ]; do
    flush "$s"
    flush "$(dirname -- "$s")"
    s=$(dirname -- "$s")
  done
}
"#
    };
}

/// Creates `config_dir` and `credentials/` (0700), then flushes each with its ancestors and their
/// parents, or narrows existing ones to 0700; a symlink, or a directory the user does not own, is
/// refused (exit 3).
const PREPARE: &str = concat!(
    "set -eu; umask 077\n",
    durable_sh!(),
    r#"for d in "$1" "$1/credentials"; do
  if [ -L "$d" ]; then exit 3; fi
  mkdir -p -- "$d"
  if [ ! -d "$d" ] || [ ! -O "$d" ]; then exit 3; fi
  chmod 700 "$d"
  settle "$d"
done"#
);

/// Creates one directory (0700) with its missing ancestors, or narrows an existing one to 0700,
/// then flushes it with its ancestors and their parents, new or not; a symlink, or a directory
/// the user does not own, is refused (exit 3).
const PREPARE_DIR: &str = concat!(
    "set -eu; umask 077\n",
    durable_sh!(),
    r#"d="$1"
if [ -L "$d" ]; then exit 3; fi
mkdir -p -- "$d"
if [ ! -d "$d" ] || [ ! -O "$d" ]; then exit 3; fi
chmod 700 "$d"
settle "$d""#
);

/// Prints `config.toml` (at most one byte past the limit); a symlink or a file the user does not
/// own is refused (exit 3); a missing file prints nothing.
const READ: &str = r#"set -eu; f="$1/config.toml"
if [ -L "$f" ]; then exit 3; fi
if [ ! -e "$f" ]; then exit 0; fi
if [ ! -f "$f" ] || [ ! -O "$f" ]; then exit 3; fi
head -c 65537 -- "$f""#;

/// Writes stdin to `$2` through a 0600 temp file in directory `$1`: the file is flushed before
/// the rename and the directory after it, and a failed flush fails the write (the old
/// `sync FILE || sync` hid a real fsync error whenever the full `sync` then succeeded).
const WRITE: &str = concat!(
    "set -eu; umask 077\n",
    durable_sh!(),
    r#"if [ -L "$1" ] || [ -d "$2" ]; then exit 3; fi
t=$(mktemp "$1/.fort.XXXXXX"); trap 'rm -f -- "$t"' EXIT
cat > "$t"; flush "$t"
mv -f -- "$t" "$2"; flush "$1""#
);

/// Runs `script` under `/bin/sh` as the invoking user. Root never opens a path in the user's
/// home itself, so a link or directory the user swaps in mid-run gains them nothing: the child
/// has only their rights (std drops root's supplementary groups when it sets the uid).
fn as_user(
    user: &InvokingUser,
    script: &str,
    args: &[&Path],
    input: &[u8],
) -> Result<Vec<u8>, BootstrapError> {
    let sh = Path::new("/bin/sh");
    let mut child = Command::new(sh)
        .args(["-c", script, "fort-bootstrap"])
        .args(args)
        .uid(user.uid)
        .gid(user.gid)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .current_dir("/")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(io(sh))?;
    // The child is always waited on (SPA-344): a failed write still closes its stdin, and only a
    // complete write can count as success.
    let wrote = child
        .stdin
        .take()
        .is_none_or(|mut stdin| stdin.write_all(input).is_ok());
    let out = child.wait_with_output().map_err(io(sh))?;
    let path = args.last().copied().unwrap_or(sh);
    match out.status.code() {
        Some(0) if wrote => Ok(out.stdout),
        Some(3) => Err(refused_path(path, "is a symlink or not the user's own")),
        _ => Err(refused_path(
            path,
            "could not be written as the invoking user",
        )),
    }
}

/// Prepares the user's directories before any call, so an unusable target refuses before a
/// token exists; an existing `config.toml` must also load. Public for `fort-cli`'s local-account
/// delivery (M25d), which writes its own private file the same way.
pub fn prepare_dirs(user: &InvokingUser) -> Result<(), BootstrapError> {
    as_user(user, PREPARE, &[&user.config_dir], b"")?;
    read_config(user).map(|_| ())
}

/// `config.toml`, when it exists: the user's own regular file, at most 64 KiB, that parses.
fn read_config(user: &InvokingUser) -> Result<CliConfig, BootstrapError> {
    let path = user.config_dir.join("config.toml");
    let bytes = as_user(user, READ, &[&user.config_dir], b"")?;
    if bytes.len() as u64 > MAX_CONFIG {
        return Err(refused_path(&path, "is larger than 64 KiB"));
    }
    let text = String::from_utf8(bytes).map_err(|_| refused_path(&path, "is not UTF-8"))?;
    toml::from_str(&text).map_err(|_| refused_path(&path, "does not parse; fix or remove it"))
}

/// Writes `bytes` to `file` in directory `dir` as the invoking user: `dir` is made or narrowed to
/// 0700 (never a symlink, only the user's own), then the file goes through a 0600 temp file in it
/// that is flushed before the rename (the script every delivery uses; no symlink, no directory,
/// the user's own files only). Public for `fort-cli`'s local-account delivery (M25d).
pub fn write_as_user(
    user: &InvokingUser,
    dir: &Path,
    file: &Path,
    bytes: &[u8],
) -> Result<(), BootstrapError> {
    as_user(user, PREPARE_DIR, &[dir], b"")?;
    as_user(user, WRITE, &[dir, file], bytes).map(|_| ())
}

/// Writes the credential and the `context` context as the user; returns the credential's path.
/// Public so `fort ops-account create --context <name>` can deliver its token (M25d).
pub fn deliver(
    user: &InvokingUser,
    ctx: &LocalContext,
    token: &Zeroizing<String>,
    context: &str,
) -> Result<PathBuf, BootstrapError> {
    let (dir, creds) = (&user.config_dir, user.config_dir.join("credentials"));
    let cred_path = creds.join(format!("{context}.json"));
    let cred = Credential::Token {
        token: token.clone(),
    };
    // Bound to the CA, so the CLI sends it only to this server (M13a refuses an unbound file).
    let encoded = client::encode_bound(&cred, Some(ctx.ca_fingerprint))
        .map_err(|_| refused_path(&cred_path, "could not be encoded"))?;
    let mut cfg = read_config(user)?;
    let local = cfg.contexts.entry(context.to_owned()).or_default();
    local.server.clone_from(&ctx.server);
    local.ca_fingerprint = Some(ctx.ca_fingerprint.to_string());
    let cfg_path = dir.join("config.toml");
    cfg.validate()
        .map_err(|_| refused_path(&cfg_path, "would not validate"))?;
    let text =
        toml::to_string(&cfg).map_err(|_| refused_path(&cfg_path, "could not be encoded"))?;
    as_user(user, WRITE, &[dir, &cfg_path], text.as_bytes())?;
    as_user(user, WRITE, &[&creds, &cred_path], encoded.as_bytes())?;
    Ok(cred_path)
}

#[cfg(test)]
#[path = "bootstrap_tests.rs"]
mod tests;
