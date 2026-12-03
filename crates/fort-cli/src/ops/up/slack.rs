//! Slack for `fort up` (SPA-330): the three ids and the two token files go together or not at
//! all. The ids are recorded in `install.json` (they are not secrets); the token files are
//! copied to `/etc/fort/secrets` (`fort:fort` 0600) and never reach output, the record, a hash
//! or a log (SEC-001, SEC-002, SEC-005). Everything here that can refuse runs before S03.

use std::fs::OpenOptions;
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use fort_config::install_record::{InstallRecord, RecordedSlack};
use fort_config::{ConfigError, Ctx};
use zeroize::Zeroizing;

use super::super::fsops::{
    Change, Group, HostIds, Planned, SLACK_TOKEN_FILES, User, plan_file, write_file,
};
use super::super::keys::{Backup, Layout, fix_meta, meta_differs};
use super::super::oflag::{O_NOFOLLOW, O_NONBLOCK};
use super::super::render_files::{InstallInputs, SlackInputs, fortd_config};
use super::params::Params;
use super::pending::{Flag, Pending};
use super::{UpCtx, UpError, UpOptions};

/// The most bytes of a token file `fortd` accepts (`fort_notify_slack::read_token` reads with
/// `secret_file::read(path, 4096)`).
const MAX_TOKEN_BYTES: usize = 4096;

/// The `[slack]` keys the ids fill; other violations of an unresolved default config (such as a
/// `${keys_dir}` path) are not about them.
const ID_KEYS: [&str; 3] = ["slack.app_id", "slack.team_id", "slack.default_channel"];

/// What S02 decided about Slack.
#[derive(Debug, Default)]
pub(crate) struct Setup {
    /// The ids, when Slack is fully configured (on).
    pub(crate) ids: Option<SlackInputs>,
    /// The files to install this run, when the token flags were given.
    pub(crate) sources: Option<(PathBuf, PathBuf)>,
}

pub(super) fn recorded(record: Option<&InstallRecord>) -> Option<SlackInputs> {
    let s = record?.inputs.as_ref()?.slack.as_ref()?;
    Some(SlackInputs {
        app_id: s.app_id.clone(),
        team_id: s.team_id.clone(),
        default_channel: s.default_channel.clone(),
    })
}

/// The record's `inputs.slack` for `ids`.
pub(crate) fn to_recorded(ids: &SlackInputs) -> RecordedSlack {
    RecordedSlack {
        app_id: ids.app_id.clone(),
        team_id: ids.team_id.clone(),
        default_channel: ids.default_channel.clone(),
    }
}

/// Slack is fully configured or not at all: the three ids (flags, else the record) and both
/// token files (given now, or already installed). Any other state that has some Slack input is
/// refused before anything changes; no Slack input and nothing recorded leaves Slack off.
pub(crate) fn resolve(
    opts: &UpOptions,
    record: Option<&InstallRecord>,
    layout: &Layout,
) -> Result<Setup, UpError> {
    if let Some(ids) = &opts.slack_ids {
        check_ids(ids)?;
    }
    if let Some((app, bot)) = &opts.slack_tokens {
        read_pair(app, bot)?;
    }
    let was = recorded(record);
    let installed = SLACK_TOKEN_FILES
        .iter()
        .all(|s| std::fs::symlink_metadata(layout.path(s.path)).is_ok());
    let ids = opts.slack_ids.clone().or_else(|| was.clone());
    match (ids, &opts.slack_tokens) {
        (None, None) => Ok(Setup::default()),
        (None, Some(_)) => Err(UpError::Usage(
            "--slack-app-token-file and --slack-bot-token-file need --slack-app-id, \
             --slack-team-id and --slack-default-channel (none are recorded yet)"
                .into(),
        )),
        (Some(_), None) if was.is_none() => Err(UpError::Usage(
            "--slack-app-id, --slack-team-id and --slack-default-channel need both \
             --slack-app-token-file and --slack-bot-token-file the first time"
                .into(),
        )),
        (Some(ids), None) if installed => {
            // The installed files are what `fortd` will read: unusable ones (a directory, a
            // symlink, empty, blank, too long, not UTF-8) are refused now. Only their owner and
            // mode may differ; S13 repairs those.
            for spec in &SLACK_TOKEN_FILES {
                read_token(&layout.path(spec.path))?;
            }
            Ok(Setup {
                ids: Some(ids),
                sources: None,
            })
        }
        (Some(_), None) => Err(UpError::Refused(
            "Slack is set up but its token files are missing from /etc/fort/secrets; give both \
             --slack-app-token-file and --slack-bot-token-file"
                .into(),
        )),
        (Some(ids), Some(t)) => Ok(Setup {
            ids: Some(ids),
            sources: Some(t.clone()),
        }),
    }
}

/// Non-blank ids: the check `fort-config` makes of `[slack]` when it is on, run on the
/// section `fort up` would render. Only the three id keys count here.
fn check_ids(ids: &SlackInputs) -> Result<(), UpError> {
    let cfg = fortd_config(&InstallInputs {
        api_addr: std::net::Ipv4Addr::new(10, 0, 0, 1),
        docker0_ip: std::net::Ipv4Addr::new(172, 17, 0, 1),
        oidc: None,
        slack: Some(ids.clone()),
        step_up_client_id: None,
        step_up_secret: false,
        ledger_retention_days: None,
        console: None,
        local: false,
    })
    .map_err(|e| UpError::Usage(format!("Slack ids: {e}")))?;
    match cfg.validate(Ctx::default()) {
        Err(ConfigError::Invalid(v)) => {
            let bad: Vec<String> = v
                .iter()
                .filter(|x| ID_KEYS.contains(&x.key.as_str()))
                .map(ToString::to_string)
                .collect();
            if bad.is_empty() {
                Ok(())
            } else {
                Err(UpError::Usage(bad.join("; ")))
            }
        }
        _ => Ok(()),
    }
}

/// One token file: a regular file (not a symlink), at most 4096 bytes, UTF-8, one non-blank
/// line. Messages name the file, never its contents.
fn read_token(path: &Path) -> Result<Zeroizing<Vec<u8>>, UpError> {
    let bad = |why: &str| UpError::Refused(format!("{}: {why}", path.display()));
    let file = OpenOptions::new()
        .read(true)
        // Never follow a symlink, never block on a FIFO: the file type is checked on the handle.
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|e| bad(&format!("cannot be read ({})", e.kind())))?;
    let meta = file.metadata().map_err(|_| bad("cannot be read"))?;
    if !meta.is_file() {
        return Err(bad("is not a regular file"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(MAX_TOKEN_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| bad("cannot be read"))?;
    if bytes.len() > MAX_TOKEN_BYTES {
        return Err(bad("is longer than 4096 bytes"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| bad("is not UTF-8"))?;
    if text.trim().is_empty() {
        return Err(bad("is blank"));
    }
    if text.trim_end_matches('\n').contains('\n') {
        return Err(bad("must hold one line"));
    }
    Ok(bytes)
}

type Pair = (Zeroizing<Vec<u8>>, Zeroizing<Vec<u8>>);

fn read_pair(app: &Path, bot: &Path) -> Result<Pair, UpError> {
    Ok((read_token(app)?, read_token(bot)?))
}

fn item(path: &str, change: Change) -> Planned {
    Planned {
        path: path.to_owned(),
        change,
        user: User::Fort,
        group: Group::Fort,
        mode: 0o600,
    }
}

/// `--dry-run`: what installing the token files would do (read-only).
pub(crate) fn plan(ctx: &UpCtx<'_>, p: &Params) -> Result<Vec<Planned>, UpError> {
    let Some((app, bot)) = &p.slack_sources else {
        // No new files: the installed ones are only checked for owner and mode.
        return Ok(if p.slack.is_some() {
            SLACK_TOKEN_FILES
                .iter()
                .map(|spec| {
                    let wrong = p.ids.as_ref().is_some_and(|ids| {
                        meta_differs(
                            &ctx.layout.path(spec.path),
                            ids.of(spec.user, spec.group),
                            spec.mode,
                        )
                    });
                    item(
                        spec.path,
                        if wrong {
                            Change::FixPerms
                        } else {
                            Change::Skip
                        },
                    )
                })
                .collect()
        } else {
            Vec::new()
        });
    };
    let (a, b) = read_pair(app, bot)?;
    SLACK_TOKEN_FILES
        .iter()
        .zip([&a, &b])
        .map(|(spec, bytes)| Ok(plan_file(&ctx.layout, spec, bytes, true, p.ids.as_ref())?))
        .collect()
}

/// Installs the token files before `fortd.toml` is written: a change owes the `fortd` restart
/// first (saved before the write), the replaced file is backed up, and the write is atomic.
pub(crate) fn apply(
    ctx: &UpCtx<'_>,
    p: &Params,
    ids: &HostIds,
    backup: &Backup<'_>,
    pending: &mut Pending,
) -> Result<Vec<Planned>, UpError> {
    let Some((app, bot)) = &p.slack_sources else {
        // No new files: reconcile the installed ones' owner and mode (an operator who replaced
        // a token as root, or loosened its mode, is repaired by the next run).
        if p.slack.is_none() {
            return Ok(Vec::new());
        }
        return SLACK_TOKEN_FILES
            .iter()
            .map(|spec| {
                let path = ctx.layout.path(spec.path);
                let fixed = fix_meta(&path, ids.of(spec.user, spec.group), spec.mode)?;
                Ok(item(
                    spec.path,
                    if fixed {
                        Change::FixPerms
                    } else {
                        Change::Skip
                    },
                ))
            })
            .collect();
    };
    let (a, b) = read_pair(app, bot)?;
    let mut out = Vec::new();
    for (spec, bytes) in SLACK_TOKEN_FILES.iter().zip([&a, &b]) {
        let mut item = plan_file(&ctx.layout, spec, bytes, true, Some(ids))?;
        if matches!(item.change, Change::Create | Change::Update { .. }) {
            pending.set(Flag::RestartFortd, &ctx.layout, ids)?;
        }
        let change = write_file(backup, &ctx.layout, spec, bytes, ids)?;
        item.change = match (change, item.change) {
            (Change::Update { .. }, planned @ Change::Update { .. }) => planned,
            (c, _) => c,
        };
        out.push(item);
    }
    Ok(out)
}
