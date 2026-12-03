//! SPA-525 (design/11 §4): once S18's recovery has put the previous `fortd.toml` back,
//! `install.json`'s settings for that file go back too, so a plain rerun renders the restored
//! file instead of the refused one. Only the settings `fortd.toml` is rendered from go back;
//! every other field (overrides, versions, the other inputs) stays this run's. The record left
//! on disk is then compared with the restored file, and a setting that still differs is named by
//! its flag, never its value (SEC-002).

use fort_config::DaemonConfig;
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};

use super::super::super::fsops::HostIds;
use super::super::super::keys::Layout;
use super::super::super::render_files::{InstallInputs, fortd_config};
use super::super::record::{Guarded, Prelim, restored_settings, write_restored};
use super::super::{console, params, slack};

const API: &str = "--api-addr";
const OIDC: &str = "--oidc-issuer/--oidc-client-id/--oidc-audience/--oidc-groups-claim";
const SLACK: &str = "--slack-app-id/--slack-team-id/--slack-default-channel";
const STEP_UP_ID: &str = "--step-up-client-id";
const STEP_UP_SECRET: &str = "--step-up-client-secret-file or --no-step-up-client-secret";
const RETENTION: &str = "--ledger-retention-days";
const CONSOLE: &str = "--console-*";

/// The records the fix works from: the one this run started from, and S04's.
#[derive(Clone, Copy)]
pub(crate) struct RecordState<'a> {
    /// `install.json` as this run found it, if there was one.
    pub(crate) before: Option<&'a InstallRecord>,
    /// The record S04 wrote, and its bytes.
    pub(crate) prelim: &'a Prelim,
}

/// What the fix did to `install.json`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RecordFix {
    /// The settings went back.
    Fixed,
    /// S04 kept the earlier file, so its settings already are the earlier ones.
    Unchanged,
    /// There was no earlier record to take the settings from.
    NoEarlier,
    /// The file no longer holds what S04 wrote; left as it is.
    Changed,
    /// The file could not be read or written: why.
    Failed(String),
}

/// Puts the settings `fortd.toml` is rendered from back to the earlier record's, only while
/// `install.json` still holds exactly what S04 wrote. Returns the outcome and the record now on
/// disk, when it is known.
pub(crate) fn fix(
    layout: &Layout,
    ids: &HostIds,
    rec: &RecordState<'_>,
) -> (RecordFix, Option<InstallRecord>) {
    let Some(before) = rec.before else {
        return (RecordFix::NoEarlier, Some(rec.prelim.rec.clone()));
    };
    let Some(written) = rec.prelim.written.as_deref() else {
        return (RecordFix::Unchanged, Some(before.clone()));
    };
    let fixed = restored_settings(&rec.prelim.rec, before);
    match write_restored(layout, ids, &fixed, written) {
        Ok(Guarded::Written) => (RecordFix::Fixed, Some(fixed)),
        Ok(Guarded::Changed) => (RecordFix::Changed, None),
        Err(e) => (RecordFix::Failed(e.to_string()), None),
    }
}

/// The `fortd.toml` configuration S13 renders from `rec`'s settings; `None` when they do not
/// render (an address that does not parse, an issuer the schema refuses).
fn expected(rec: &InstallRecord) -> Option<DaemonConfig> {
    let inputs = rec.inputs.as_ref();
    let step_up = inputs.and_then(|i| i.step_up.clone()).unwrap_or_default();
    let mut cfg = fortd_config(&InstallInputs {
        api_addr: rec.api_addr.parse().ok()?,
        docker0_ip: rec.docker0_ip.parse().ok()?,
        oidc: params::recorded_oidc(inputs),
        slack: slack::recorded(Some(rec)),
        step_up_client_id: step_up.client_id,
        step_up_secret: step_up.secret_installed,
        ledger_retention_days: inputs.and_then(|i| i.ledger_retention_days),
        console: console::recorded(inputs),
        local: inputs.is_some_and(|i| i.local_auth.is_some()),
    })
    .ok()?;
    cfg.toolhost.subnet.clone_from(&rec.tools_subnet);
    Some(cfg)
}

/// The `auth.oidc.issuers` keys `fortd_config` sets agree.
fn same_issuers(a: &DaemonConfig, b: &DaemonConfig) -> bool {
    let (a, b) = (&a.auth.oidc.issuers, &b.auth.oidc.issuers);
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            x.issuer == y.issuer
                && x.client_id == y.client_id
                && x.audience == y.audience
                && x.groups_claim == y.groups_claim
                && x.default == y.default
        })
}

/// The `[slack]` keys `fortd_config` sets agree.
fn same_slack(a: &DaemonConfig, b: &DaemonConfig) -> bool {
    let (a, b) = (&a.slack, &b.slack);
    a.enabled == b.enabled
        && a.app_id == b.app_id
        && a.team_id == b.team_id
        && a.default_channel == b.default_channel
}

/// The `[console]` keys `fortd_config` sets agree.
fn same_console(a: &DaemonConfig, b: &DaemonConfig) -> bool {
    let (a, b) = (&a.console, &b.console);
    a.enabled == b.enabled
        && a.listen == b.listen
        && a.public_url == b.public_url
        && a.tls_cert == b.tls_cert
        && a.tls_key == b.tls_key
        && a.environment_name == b.environment_name
        && a.oidc.client_id == b.oidc.client_id
        && a.oidc.client_secret_file == b.oidc.client_secret_file
}

/// The flags whose recorded settings `restored` does not hold, comparing only the keys
/// `fortd_config` sets, each side as `fort-config` reads it. `None` when the two cannot be
/// compared.
pub(crate) fn stale_flags(rec: &InstallRecord, restored: &[u8]) -> Option<Vec<&'static str>> {
    let want = expected(rec)?;
    let got: DaemonConfig = toml::from_str(std::str::from_utf8(restored).ok()?).ok()?;
    let (ws, gs) = (&want.step_up.oidc, &got.step_up.oidc);
    let checks = [
        (want.api.listen == got.api.listen, API),
        (same_issuers(&want, &got), OIDC),
        (same_slack(&want, &got), SLACK),
        (ws.client_id == gs.client_id, STEP_UP_ID),
        (
            ws.client_secret_path == gs.client_secret_path,
            STEP_UP_SECRET,
        ),
        (
            want.ledger.retention.max_age_days == got.ledger.retention.max_age_days,
            RETENTION,
        ),
        (same_console(&want, &got), CONSOLE),
    ];
    Some(
        checks
            .into_iter()
            .filter(|(same, _)| !same)
            .map(|(_, flag)| flag)
            .collect(),
    )
}

/// The sentence the restore's message gains about `install.json`; `None` when there is nothing
/// to say. `stale` is [`stale_flags`]' answer for the record now on disk.
pub(crate) fn line(fix: &RecordFix, stale: Option<&[&'static str]>) -> Option<String> {
    let lead = if *fix == RecordFix::NoEarlier {
        format!("There was no earlier {INSTALL_RECORD}; ")
    } else {
        String::new()
    };
    let compared = |stale: Option<&[&'static str]>| match stale {
        None => Some(format!(
            "{lead}the restored fortd.toml could not be compared with {INSTALL_RECORD}, which may \
             still list the refused settings."
        )),
        Some([]) if *fix == RecordFix::NoEarlier => None,
        Some([]) => Some(format!(
            "{INSTALL_RECORD}'s settings for fortd.toml match the restored file, so a plain `sudo \
             fort up` renders it again."
        )),
        Some(flags) => Some(format!(
            "{lead}{INSTALL_RECORD} still records settings that the restored fortd.toml does not \
             have, for {}. Pass each again with the previous value, or with the value you want.",
            flags.join(", ")
        )),
    };
    match fix {
        RecordFix::Fixed | RecordFix::Unchanged | RecordFix::NoEarlier => compared(stale),
        RecordFix::Changed => Some(format!(
            "{INSTALL_RECORD} changed during this run and was left as it is; it may still list \
             the refused settings."
        )),
        RecordFix::Failed(e) => Some(format!(
            "{INSTALL_RECORD} could not be corrected ({e}); it still lists the refused settings: \
             pass corrected flags on the next run."
        )),
    }
}

#[cfg(test)]
#[path = "restore_record_tests.rs"]
mod tests;
