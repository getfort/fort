//! The `install.json` writer (design/11 §2.3). After S04 a preliminary record carries the
//! prerequisite overrides (OPS-005), so they are on disk before any service starts; M08i's
//! start-up copies them into the ledger (D18). The record is rewritten only when something
//! other than `updated_at` changed, but its owner and mode are always enforced. S24 writes the
//! final record once the install is done (M15b2). When S18's recovery puts the previous
//! `fortd.toml` back, the settings it is rendered from go back here too (SPA-525).

use std::collections::BTreeMap;
use std::path::Path;

use fort_config::install_record::{
    INSTALL_RECORD, InstallRecord, Previous, RecordedInputs, RecordedOidc,
};
use fort_config::manifest::Manifest;
use fort_core::ledger::ts;
use fort_core::time::TimestampMs;

use super::super::fsops::{Change, Group, HostIds, Planned, RENDERED, User, write_file};
use super::super::keys::{Backup, Layout, fix_meta, meta_differs, read_existing, rename_into};
use super::super::prereq::CheckId;
use super::params::Params;
use super::pending::Pending;
use super::{UpCtx, UpError};

/// The record after S04: a previous record's rendered hashes, held packages, time-wait unit
/// and previous versions are kept; overrides are the sorted union.
pub(crate) fn preliminary(
    p: &Params,
    manifest: &Manifest,
    overrides: &[CheckId],
    now: TimestampMs,
) -> InstallRecord {
    let old = p.record.as_ref();
    let mut all: Vec<String> = old.map(|r| r.overrides.clone()).unwrap_or_default();
    all.extend(overrides.iter().map(|c| c.as_str().to_owned()));
    all.sort();
    all.dedup();
    InstallRecord {
        fort_version: manifest.fort_version.clone(),
        openshell_version: manifest.openshell.version.clone(),
        previous: previous(old, manifest),
        docker0_ip: p.docker0_ip.to_string(),
        api_addr: p.api_addr.0.to_string(),
        tools_subnet: p.tools_subnet.0.to_string(),
        firewall: p.firewall,
        rendered: old.map(|r| r.rendered.clone()).unwrap_or_default(),
        held_packages: old.map(|r| r.held_packages.clone()).unwrap_or_default(),
        time_wait_unit: old.and_then(|r| r.time_wait_unit.clone()),
        overrides: all,
        inputs: Some(RecordedInputs {
            api_names: p.api_names.clone(),
            oidc: p.oidc.as_ref().map(|o| RecordedOidc {
                issuer: o.issuer.clone(),
                client_id: o.client_id.clone(),
                audience: o.audience.clone(),
                groups_claim: o.groups_claim.clone(),
            }),
            slack: p.slack.as_ref().map(super::slack::to_recorded),
            step_up: super::step_up::to_recorded(&p.step_up),
            ledger_retention_days: p.ledger_retention_days,
            console_enabled: Some(p.console.is_some()),
            console: p.console.as_ref().map(super::console::to_recorded),
            local_auth: p.local.as_ref().map(super::local::to_recorded),
        }),
        updated_at: ts::format(now).unwrap_or_default(),
    }
}

/// Writes `rec` (root:fort 0640) unless only `updated_at` differs from `old`; then only the
/// owner and mode are enforced, keeping the bytes and the mtime.
pub(crate) fn write_record(
    backup: &Backup<'_>,
    layout: &Layout,
    ids: &HostIds,
    rec: &InstallRecord,
    old: Option<&InstallRecord>,
) -> Result<Change, UpError> {
    let spec = record_spec()?;
    if old.is_some_and(|o| o.same_except_time(rec)) {
        let changed = fix_meta(
            &layout.path(INSTALL_RECORD),
            ids.of(spec.user, spec.group),
            spec.mode,
        )?;
        return Ok(if changed {
            Change::FixPerms
        } else {
            Change::Skip
        });
    }
    Ok(write_file(
        backup,
        layout,
        spec,
        rec.to_json()?.as_bytes(),
        ids,
    )?)
}

/// The preliminary record, and the bytes S04 wrote (`None` when it kept the file on disk).
pub(crate) struct Prelim {
    pub(crate) rec: InstallRecord,
    pub(crate) written: Option<Vec<u8>>,
    /// What S04's write did to `install.json`.
    pub(crate) change: Change,
}

/// Writes the preliminary record after S04 under this run's `backup`.
pub(crate) fn write_preliminary(
    ctx: &UpCtx<'_>,
    backup: &Backup<'_>,
    p: &Params,
    overrides: &[CheckId],
) -> Result<Prelim, UpError> {
    let ids = p
        .ids
        .ok_or_else(|| UpError::Unresolved("fort or openshell user".into()))?;
    let rec = preliminary(p, &ctx.manifest, overrides, backup.run);
    let change = write_record(backup, &ctx.layout, &ids, &rec, p.record.as_ref())?;
    let written = match change {
        Change::Create | Change::Update { .. } => Some(rec.to_json()?.into_bytes()),
        Change::Skip | Change::FixPerms => None,
        Change::Remove => {
            return Err(UpError::Failed(
                "install record: unexpected removal planned".into(),
            ));
        }
    };
    Ok(Prelim {
        rec,
        written,
        change,
    })
}

/// The `install.json` line of S04 and S24: root:fort 0640.
pub(crate) fn item(change: Change) -> Planned {
    Planned {
        path: INSTALL_RECORD.to_owned(),
        change,
        user: User::Root,
        group: Group::Fort,
        mode: 0o640,
    }
}

/// `--dry-run` S04's `install.json` word: what [`write_record`] would do with `prelim`.
pub(crate) fn preliminary_change(
    layout: &Layout,
    ids: Option<&HostIds>,
    prelim: &InstallRecord,
    disk: Option<&InstallRecord>,
) -> Change {
    let Some(disk) = disk else {
        return Change::Create;
    };
    if !disk.same_except_time(prelim) {
        return Change::Update { diff: None };
    }
    let wrong = match (ids, record_spec()) {
        (Some(ids), Ok(spec)) => meta_differs(
            &layout.path(INSTALL_RECORD),
            ids.of(spec.user, spec.group),
            spec.mode,
        ),
        _ => false,
    };
    if wrong {
        Change::FixPerms
    } else {
        Change::Skip
    }
}

/// `--dry-run` S24: `skip` exactly when the final record this run would write equals the
/// preliminary one S04 leaves (apart from the time), and every hash in it is known; else
/// `update`. An unknown hash (a file whose bytes a dry run cannot know) never reads `skip`.
pub(crate) fn plan_final(
    prelim: &InstallRecord,
    installed: &Installed,
    hash_unknown: bool,
) -> Planned {
    let same = !hash_unknown && final_record(prelim, installed).same_except_time(prelim);
    item(if same {
        Change::Skip
    } else {
        Change::Update { diff: None }
    })
}

/// The Docker packages the record holds after a run: the old record's plus every hold in
/// `pending` (this run's new holds and a failed run's). Real run and dry run use this one rule.
pub(crate) fn held_after(old: Option<&InstallRecord>, pending: Pending) -> Vec<String> {
    let mut held: Vec<String> = old
        .map(|r| r.held_packages.clone())
        .unwrap_or_default()
        .into_iter()
        .chain(pending.holds())
        .collect();
    held.sort();
    held.dedup();
    held
}

/// What S05–S17 add to the record.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Installed {
    /// `"sha256:<hex>"` of each rendered file and installed binary, by absolute path.
    pub(crate) rendered: BTreeMap<String, String>,
    /// The Docker packages held.
    pub(crate) held_packages: Vec<String>,
    /// The time-sync wait unit enabled, if any.
    pub(crate) time_wait_unit: Option<String>,
}

/// The final record: the preliminary one with what the install did.
pub(crate) fn final_record(prelim: &InstallRecord, installed: &Installed) -> InstallRecord {
    InstallRecord {
        rendered: installed.rendered.clone(),
        held_packages: installed.held_packages.clone(),
        time_wait_unit: installed.time_wait_unit.clone(),
        ..prelim.clone()
    }
}

/// The previous versions after installing `manifest` over `old`: the versions it replaces move
/// to `previous` when they change.
pub(crate) fn previous(old: Option<&InstallRecord>, manifest: &Manifest) -> Previous {
    match old {
        Some(r)
            if r.fort_version != manifest.fort_version
                || r.openshell_version != manifest.openshell.version =>
        {
            Previous {
                fort_version: Some(r.fort_version.clone()),
                openshell_version: Some(r.openshell_version.clone()),
            }
        }
        Some(r) => r.previous.clone(),
        None => Previous::default(),
    }
}

/// Whether `install.json` at `path` still holds exactly `prelim`, the bytes S04 wrote.
fn still_prelim(path: &Path, prelim: &[u8]) -> Result<bool, UpError> {
    Ok(read_existing(path)?.as_deref().map(Vec::as_slice) == Some(prelim))
}

/// S24. `install.json` is the one path a run writes twice, so the run's single backup must
/// keep the pre-run bytes: when S04 wrote `prelim`, the file must still hold exactly those bytes
/// and is replaced with no second backup; when S04 kept the file, [`write_record`] backs it up
/// once.
pub(crate) fn write_final(
    backup: &Backup<'_>,
    ids: &HostIds,
    rec: &InstallRecord,
    disk: Option<&InstallRecord>,
    prelim: Option<&[u8]>,
) -> Result<Change, UpError> {
    let Some(prelim) = prelim else {
        return write_record(backup, backup.layout, ids, rec, disk);
    };
    let path = backup.layout.path(INSTALL_RECORD);
    if !still_prelim(&path, prelim)? {
        return Err(UpError::Failed(format!(
            "{INSTALL_RECORD} changed during this run; nothing was written (rerun `fort up`)"
        )));
    }
    let bytes = rec.to_json()?;
    if bytes.as_bytes() == prelim {
        return Ok(Change::Skip);
    }
    let spec = record_spec()?;
    rename_into(
        &path,
        bytes.as_bytes(),
        ids.of(spec.user, spec.group),
        spec.mode,
    )?;
    Ok(Change::Update { diff: None })
}

/// SPA-525: `this` run's record with the settings `fortd.toml` is rendered from taken from
/// `before`, the record the run started from: `api_addr` and the `oidc`, `slack`, `step_up`,
/// `ledger_retention_days` and `console` inputs, with the `console_enabled` marker that goes with
/// the console settings (SPA-515: restored together, or a record could name settings its marker
/// denies, or the reverse). Every other field stays this run's.
pub(crate) fn restored_settings(this: &InstallRecord, before: &InstallRecord) -> InstallRecord {
    let old = before.inputs.clone().unwrap_or_default();
    let mine = this.inputs.clone().unwrap_or_default();
    InstallRecord {
        api_addr: before.api_addr.clone(),
        inputs: Some(RecordedInputs {
            oidc: old.oidc,
            slack: old.slack,
            step_up: old.step_up,
            ledger_retention_days: old.ledger_retention_days,
            console: old.console,
            console_enabled: old.console_enabled,
            local_auth: old.local_auth,
            ..mine
        }),
        ..this.clone()
    }
}

/// What [`write_restored`] did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Guarded {
    /// `install.json` holds the corrected record.
    Written,
    /// `install.json` no longer held what S04 wrote, so it was left as it is.
    Changed,
}

/// Renames `rec` over `install.json` (root:fort 0640) only while the file still holds exactly
/// `written`, the bytes S04 wrote. No backup is taken: this run's backup already holds the bytes
/// from before the run (OPS-001), as in [`write_final`].
pub(crate) fn write_restored(
    layout: &Layout,
    ids: &HostIds,
    rec: &InstallRecord,
    written: &[u8],
) -> Result<Guarded, UpError> {
    let path = layout.path(INSTALL_RECORD);
    if !still_prelim(&path, written)? {
        return Ok(Guarded::Changed);
    }
    let bytes = rec.to_json()?;
    if bytes.as_bytes() != written {
        let spec = record_spec()?;
        rename_into(
            &path,
            bytes.as_bytes(),
            ids.of(spec.user, spec.group),
            spec.mode,
        )?;
    }
    Ok(Guarded::Written)
}

fn record_spec() -> Result<&'static super::super::fsops::PathSpec, UpError> {
    RENDERED
        .iter()
        .find(|s| s.path == INSTALL_RECORD)
        .ok_or_else(|| UpError::Unresolved("install record spec".into()))
}

#[cfg(test)]
#[path = "record_tests.rs"]
mod tests;
