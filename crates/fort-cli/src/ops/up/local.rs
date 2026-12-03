//! Local accounts for `fort up` (M25d, design/18): `--local-auth` turns them on, with the first
//! administrator's account created at S21 and a one-time password written to a private file
//! instead of an identity-provider sign-in; `--no-local-auth` turns them off. The state is
//! recorded in `install.json` (`inputs.local_auth`), so a plain re-run keeps it. A usage error
//! exits 2, before anything changes.
//!
//! M25e adds two things a cloud install needs: `--local-delivery handoff`, which writes the
//! password to a root-only file and leaves the account pending until `fort admin local
//! finalize`, and the deferral: `--local-auth --no-console` on an install with no local mode yet
//! installs the base without the administrator step, so the console run that follows creates it.

use std::path::PathBuf;

use fort_config::install_record::{InstallRecord, RecordedLocal};
use fort_core::local_auth::LocalUsername;

use super::{UpError, UpOptions};
use crate::cmd::ops::{LocalDeliveryArg, UpArgs};

/// The first administrator's username when none is given.
pub(crate) const DEFAULT_ADMIN: &str = "admin";

/// `--local-auth`, `--no-local-auth`, `--local-admin-username` and the delivery flags as given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalFlags {
    /// `--local-auth` (`Some(true)`) or `--no-local-auth` (`Some(false)`).
    pub enable: Option<bool>,
    /// `--local-admin-username`.
    pub admin_username: Option<String>,
    /// `--local-delivery handoff` (M25e); `false` is the default file delivery.
    pub handoff: bool,
    /// `--local-handoff-dir` (M25e).
    pub handoff_dir: Option<PathBuf>,
}

impl LocalFlags {
    /// The flags as `fort up` was given them.
    pub(crate) fn from_args(a: &UpArgs) -> Self {
        Self {
            enable: match (a.local_auth, a.no_local_auth) {
                (true, _) => Some(true),
                (false, true) => Some(false),
                (false, false) => None,
            },
            admin_username: a.local_admin_username.clone(),
            handoff: a.local_delivery == Some(LocalDeliveryArg::Handoff),
            handoff_dir: a.local_handoff_dir.clone(),
        }
    }
}

/// Where S21 delivers the first administrator's temporary password.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LocalDelivery {
    /// The invoking user's private file, then finalize (M25d).
    File,
    /// A root-only file in this absolute directory; no finalize (M25e).
    Handoff(PathBuf),
}

/// Local accounts are on for this run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LocalMode {
    /// The first administrator's account name.
    pub(crate) admin_username: LocalUsername,
    /// How S21 delivers its password.
    pub(crate) delivery: LocalDelivery,
}

/// What this run does with local accounts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Local {
    /// Off.
    Off,
    /// `--local-auth --no-console` with no local mode recorded (M25e): the base install only.
    /// Nothing is rendered or recorded as local, S21 creates nothing, and S23's no-admin row
    /// warns instead of failing for this run.
    Deferred,
    /// On.
    On(LocalMode),
}

impl Local {
    /// The mode when on.
    pub(crate) fn mode(self) -> Option<LocalMode> {
        match self {
            Self::On(m) => Some(m),
            Self::Off | Self::Deferred => None,
        }
    }
}

/// The record's `inputs.local_auth` for `m`.
pub(crate) fn to_recorded(m: &LocalMode) -> RecordedLocal {
    RecordedLocal {
        admin_username: m.admin_username.to_string(),
    }
}

/// Local accounts need the console, which serves their sign-in. This is the one place that says
/// so. The one exception (M25e) is an explicit `--local-auth` with file delivery on an install
/// with no local mode recorded: it defers the administrator step (`Ok(true)`) instead of
/// refusing. A recorded local install never loses its console this way.
fn require_console(console_on: bool, deferrable: bool) -> Result<bool, UpError> {
    if console_on {
        return Ok(false);
    }
    if deferrable {
        return Ok(true);
    }
    Err(UpError::Usage(
        "--local-auth needs the console, which serves local sign-in: drop --no-console".into(),
    ))
}

/// `--local-delivery` and `--local-handoff-dir` as a [`LocalDelivery`].
fn delivery(flags: &LocalFlags) -> Result<LocalDelivery, UpError> {
    match (flags.handoff, &flags.handoff_dir) {
        (false, None) => Ok(LocalDelivery::File),
        (false, Some(_)) => Err(UpError::Usage(
            "--local-handoff-dir needs --local-delivery handoff".into(),
        )),
        (true, Some(dir)) if dir.is_absolute() => Ok(LocalDelivery::Handoff(dir.clone())),
        (true, _) => Err(UpError::Usage(
            "--local-delivery handoff needs --local-handoff-dir with an absolute path".into(),
        )),
    }
}

/// The flags over the record, as the console does: a flag wins, else the recorded state stays.
pub(crate) fn resolve(
    opts: &UpOptions,
    console_on: bool,
    record: Option<&InstallRecord>,
) -> Result<Local, UpError> {
    let flags = &opts.local;
    let recorded = record
        .and_then(|r| r.inputs.as_ref())
        .and_then(|i| i.local_auth.as_ref());
    let on = flags.enable.unwrap_or(recorded.is_some());
    if !on {
        if flags.admin_username.is_some() || flags.handoff || flags.handoff_dir.is_some() {
            return Err(UpError::Usage(
                "--local-admin-username and --local-delivery need --local-auth".into(),
            ));
        }
        return Ok(Local::Off);
    }
    let delivery = delivery(flags)?;
    let deferrable =
        flags.enable == Some(true) && recorded.is_none() && delivery == LocalDelivery::File;
    let deferred = require_console(console_on, deferrable)?;
    let name = flags
        .admin_username
        .clone()
        .or_else(|| recorded.map(|r| r.admin_username.clone()))
        .unwrap_or_else(|| DEFAULT_ADMIN.to_owned());
    let admin_username = LocalUsername::new(name)
        .map_err(|_| UpError::Usage("--local-admin-username: use 2 to 63 characters, a lowercase letter first, then lowercase letters, digits and dashes".into()))?;
    // A password file replaces the 24-hour token, so the token path is closed while local is on
    // (a failed first-account install is recovered with `fort admin local reset`).
    if opts.reissue_bootstrap_token {
        return Err(UpError::Usage(
            "--reissue-bootstrap-token does not apply with local accounts: run \
             `sudo fort admin local reset <principal-id>` instead"
                .into(),
        ));
    }
    if deferred {
        return Ok(Local::Deferred);
    }
    Ok(Local::On(LocalMode {
        admin_username,
        delivery,
    }))
}

/// What to print when `--no-local-auth` turns recorded local accounts off.
pub(crate) fn off_warning(
    opts: &UpOptions,
    record: Option<&InstallRecord>,
) -> Option<&'static str> {
    let was = record
        .and_then(|r| r.inputs.as_ref())
        .is_some_and(|i| i.local_auth.is_some());
    (was && opts.local.enable == Some(false)).then_some(
        "local accounts are now off: the accounts stay, but nobody can sign in with a password; \
         if they were your only administrators, only break-glass access remains",
    )
}

#[cfg(test)]
#[path = "local_tests.rs"]
mod tests;
