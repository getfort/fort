//! The step-up client for `fort up` (SPA-435): `--step-up-client-id` is recorded in
//! `install.json` (not a secret); `--step-up-client-secret-file` is copied to
//! `/etc/fort/secrets/step_up.client_secret` (`fort:fort` 0600) and never reaches output, the
//! record, a hash or a log (SEC-001, SEC-002, SEC-005), as the Slack tokens are. Everything here
//! that can refuse runs in S02, before S03 changes anything.

use std::fs::OpenOptions;
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use fort_config::install_record::{InstallRecord, RecordedStepUp};
use zeroize::Zeroizing;

use super::super::fsops::{
    Change, Group, HostIds, Planned, STEP_UP_SECRET, User, plan_file, write_file,
};
use super::super::keys::{Backup, Layout, fix_meta, meta_differs};
use super::super::oflag::{O_NOFOLLOW, O_NONBLOCK};
use super::super::render_files::OidcInputs;
use super::params::Params;
use super::pending::{Flag, Pending};
use super::{StepUpSecretFlag, UpCtx, UpError, UpOptions};

/// The largest secret file `fortd` reads (`fort-authn` `stepup/secret.rs`).
const MAX_SECRET_BYTES: usize = 4096;

/// What S02 decided about the step-up secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum Secret {
    /// None installed, none to install.
    #[default]
    None,
    /// Installed earlier and kept (its owner and mode are reconciled).
    Installed,
    /// Install this file now.
    Install(PathBuf),
    /// Remove the installed file: `--no-step-up-client-secret`, or a removal an earlier run
    /// recorded but did not finish.
    Remove,
}

/// The step-up choices `fortd.toml` and the record carry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StepUp {
    /// `step_up.oidc.client_id`: the flag, else the record.
    pub(crate) client_id: Option<String>,
    /// The secret file.
    pub(crate) secret: Secret,
    /// Printed in S22 when the secret is removed while an issuer is configured.
    pub(crate) warning: Option<String>,
}

impl StepUp {
    /// `step_up.oidc.client_secret_path` is rendered: a secret is installed or being installed.
    pub(crate) fn secret_rendered(&self) -> bool {
        matches!(self.secret, Secret::Installed | Secret::Install(_))
    }
}

/// The record's `inputs.step_up` for `s`: absent when there is neither a client id nor a secret,
/// so a record that never had them is unchanged.
pub(crate) fn to_recorded(s: &StepUp) -> Option<RecordedStepUp> {
    let installed = s.secret_rendered();
    (s.client_id.is_some() || installed).then(|| RecordedStepUp {
        client_id: s.client_id.clone(),
        secret_installed: installed,
    })
}

fn recorded(record: Option<&InstallRecord>) -> Option<&RecordedStepUp> {
    record?.inputs.as_ref()?.step_up.as_ref()
}

fn removal_warning(oidc: Option<&OidcInputs>) -> Option<String> {
    oidc.map(|o| {
        format!(
            "browser step-up for {} stops working until a step-up client secret is given again \
             (--step-up-client-secret-file)",
            o.issuer
        )
    })
}

/// S02: the client id (the flag, else the record; never blank; only with an OIDC issuer) and
/// the secret. A file given now, or the one already installed, is read with `fortd`'s rules;
/// an installed secret that has gone missing is refused rather than silently dropped.
pub(crate) fn resolve(
    opts: &UpOptions,
    record: Option<&InstallRecord>,
    layout: &Layout,
    oidc: Option<&OidcInputs>,
) -> Result<StepUp, UpError> {
    if let Some(id) = &opts.step_up_client_id {
        if id.trim().is_empty() {
            return Err(UpError::Usage(
                "--step-up-client-id must not be blank".into(),
            ));
        }
        if oidc.is_none() {
            return Err(UpError::Usage(
                "--step-up-client-id needs --oidc-issuer and --oidc-client-id (none are \
                 recorded yet)"
                    .into(),
            ));
        }
    }
    let was = recorded(record);
    let client_id = opts
        .step_up_client_id
        .clone()
        .or_else(|| was.and_then(|r| r.client_id.clone()));
    let installed = layout.path(STEP_UP_SECRET.path);
    let present = std::fs::symlink_metadata(&installed).is_ok();
    let (secret, warning) = match &opts.step_up_secret {
        StepUpSecretFlag::Install(path) => {
            read_secret(path)?;
            (Secret::Install(path.clone()), None)
        }
        StepUpSecretFlag::Remove => {
            // Warn only when there is a secret to lose.
            let had = present || was.is_some_and(|r| r.secret_installed);
            (
                Secret::Remove,
                if had { removal_warning(oidc) } else { None },
            )
        }
        StepUpSecretFlag::Keep if was.is_some_and(|r| r.secret_installed) => {
            if !present {
                return Err(UpError::Refused(
                    "a step-up client secret is recorded as installed but \
                     /etc/fort/secrets/step_up.client_secret is missing; give \
                     --step-up-client-secret-file again, or --no-step-up-client-secret"
                        .into(),
                ));
            }
            // What `fortd` will read: an unusable file is refused now; S13 repairs only its
            // owner and mode.
            read_secret(&installed)?;
            (Secret::Installed, None)
        }
        // Recorded as not installed, yet the file is there: an earlier removal stopped after
        // S04's record and before the delete. Finish it.
        StepUpSecretFlag::Keep if present => (Secret::Remove, removal_warning(oidc)),
        StepUpSecretFlag::Keep => (Secret::None, None),
    };
    Ok(StepUp {
        client_id,
        secret,
        warning,
    })
}

/// A secret file as `fortd` reads it: a regular file (never through a symlink), at most 4 KiB,
/// UTF-8, one non-empty line with no control character once a trailing newline is removed.
/// Messages name the file, never its contents.
fn read_secret(path: &Path) -> Result<Zeroizing<Vec<u8>>, UpError> {
    let bad = |why: &str| UpError::Refused(format!("{}: {why}", path.display()));
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|e| bad(&format!("cannot be read ({})", e.kind())))?;
    let meta = file.metadata().map_err(|_| bad("cannot be read"))?;
    if !meta.is_file() {
        return Err(bad("is not a regular file"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_SECRET_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| bad("cannot be read"))?;
    if bytes.len() > MAX_SECRET_BYTES {
        return Err(bad("is larger than 4 KiB"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| bad("is not UTF-8"))?;
    let secret = text.trim_end_matches(['\n', '\r']);
    if secret.is_empty() {
        return Err(bad("is blank"));
    }
    if secret.contains('\n') {
        return Err(bad("must hold one line"));
    }
    if secret.chars().any(char::is_control) {
        return Err(bad("holds a control character"));
    }
    Ok(bytes)
}

fn item(change: Change) -> Planned {
    Planned {
        path: STEP_UP_SECRET.path.to_owned(),
        change,
        user: User::Fort,
        group: Group::Fort,
        mode: STEP_UP_SECRET.mode,
    }
}

/// `--dry-run`: what the secret file would undergo (read-only).
pub(crate) fn plan(ctx: &UpCtx<'_>, p: &Params) -> Result<Vec<Planned>, UpError> {
    let path = ctx.layout.path(STEP_UP_SECRET.path);
    Ok(match &p.step_up.secret {
        Secret::Install(src) => {
            let bytes = read_secret(src)?;
            vec![plan_file(
                &ctx.layout,
                &STEP_UP_SECRET,
                &bytes,
                true,
                p.ids.as_ref(),
            )?]
        }
        Secret::Installed => {
            let wrong = p.ids.as_ref().is_some_and(|ids| {
                meta_differs(
                    &path,
                    ids.of(STEP_UP_SECRET.user, STEP_UP_SECRET.group),
                    STEP_UP_SECRET.mode,
                )
            });
            vec![item(if wrong {
                Change::FixPerms
            } else {
                Change::Skip
            })]
        }
        Secret::Remove if std::fs::symlink_metadata(&path).is_ok() => vec![item(Change::Remove)],
        Secret::None | Secret::Remove => Vec::new(),
    })
}

/// Before `fortd.toml` is written (so a failed copy never leaves a config naming a missing
/// file): installs, keeps or removes the secret. A new or replaced secret owes the `fortd`
/// restart on its own account, before the write: `fortd` reads it only at start-up, and its hash
/// is not part of `fortd.toml`'s. A removal is backed up first and owes the restart too.
pub(crate) fn apply(
    ctx: &UpCtx<'_>,
    p: &Params,
    ids: &HostIds,
    backup: &Backup<'_>,
    pending: &mut Pending,
) -> Result<Vec<Planned>, UpError> {
    let path = ctx.layout.path(STEP_UP_SECRET.path);
    match &p.step_up.secret {
        Secret::None => Ok(Vec::new()),
        Secret::Installed => {
            let owner = ids.of(STEP_UP_SECRET.user, STEP_UP_SECRET.group);
            let fixed = fix_meta(&path, owner, STEP_UP_SECRET.mode)?;
            Ok(vec![item(if fixed {
                Change::FixPerms
            } else {
                Change::Skip
            })])
        }
        Secret::Install(src) => {
            let bytes = read_secret(src)?;
            let mut planned = plan_file(&ctx.layout, &STEP_UP_SECRET, &bytes, true, Some(ids))?;
            if matches!(planned.change, Change::Create | Change::Update { .. }) {
                pending.set(Flag::RestartFortd, &ctx.layout, ids)?;
            }
            let change = write_file(backup, &ctx.layout, &STEP_UP_SECRET, &bytes, ids)?;
            planned.change = match (change, planned.change) {
                (Change::Update { .. }, kept @ Change::Update { .. }) => kept,
                (c, _) => c,
            };
            Ok(vec![planned])
        }
        Secret::Remove => {
            if std::fs::symlink_metadata(&path).is_err() {
                return Ok(Vec::new());
            }
            pending.set(Flag::RestartFortd, &ctx.layout, ids)?;
            backup.save(&path)?;
            std::fs::remove_file(&path).map_err(|e| {
                UpError::Failed(format!(
                    "{}: cannot be removed ({})",
                    path.display(),
                    e.kind()
                ))
            })?;
            Ok(vec![item(Change::Remove)])
        }
    }
}
