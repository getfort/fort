//! `fort up --rotate` (design/11 §3.5, D16, D20): M15c's `rotate` for each key, its follow-ups
//! as pending restarts, and the tool-secret KEK flow. The KEK flow also runs on any `up` that
//! finds a staged `toolsecrets.kek.next`, so a crashed rotation resumes.
//!
//! Every stored `kek_id` is classified before anything changes: mixed or unknown ids refuse with
//! no key file written, every row unchanged and `fortd` stopped (fail closed).

use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fort_config::keys::{
    API_TLS_CERT, CA_CERT, OPENSHELL_CA_CERT, TOOLSECRETS_KEK, TOOLSECRETS_KEK_NEXT,
};
use fort_core::time::TimestampMs;
use fort_store::repos::ToolSecretRepo;
use fort_store::sqlite::{Db, SqliteDb, SqliteOptions, SqliteStore};
use fort_store::types::{ResealError, SealedBlob, StoredSecret};
use fort_toolhost::KekRotation;
use fort_toolhost::secrets::reseal_stored;
use tokio::runtime::Handle;
use x509_parser::extensions::GeneralName;

use super::super::fsops::{Change, Group, HostIds, Planned, User};
use super::super::keys::{Backup, Layout, io_err, read_existing};
use super::super::pki::with_cert;
use super::super::rotate::{
    FollowUp, KekState, ensure_quiesced, kek_rotation_state, promote_kek, rotate, stage_kek,
};
use super::super::sys::{Cmd, bin, must};
use super::config::{owners, pki_input};
use super::params::Params;
use super::pending::{Flag, Pending};
use super::{Step, StepReport, UpCtx, UpError, UpOptions};
use crate::cmd::ops::RotateKey;

const STATE_DB: &str = "/var/lib/fort/state.db";
const LEDGER_DB: &str = "/var/lib/fort/ledger.db";
const STOP_DEADLINE: Duration = Duration::from_mins(2);

fn note(what: String, change: Change) -> Planned {
    Planned {
        path: what,
        change,
        user: User::Root,
        group: Group::Root,
        mode: 0,
    }
}

fn failed(e: impl std::fmt::Display) -> UpError {
    UpError::Failed(format!("KEK rotation: {e}"))
}

/// After S09, before S10: the requested file rotations, so a rotation can replace a set that
/// S10 would refuse as incoherent (its own repair). A set that does not exist yet is skipped:
/// S10 creates it fresh. The API leaves are also reissued when the API address or names no
/// longer match the certificate. Nothing runs without `--yes` or a confirmed prompt (D20).
#[allow(
    clippy::too_many_arguments,
    reason = "a run step: the run's context, flags and state"
)]
pub(crate) fn rotate_files(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    p: &Params,
    ids: &HostIds,
    backup: &Backup<'_>,
    pending: &mut Pending,
    out: &mut dyn Write,
) -> Result<Vec<StepReport>, UpError> {
    if !opts.rotate.is_empty() && !opts.yes {
        return Err(UpError::Usage(
            "--rotate changes keys: confirm at the prompt, or pass --yes".into(),
        ));
    }
    let mut keys: Vec<RotateKey> = opts.rotate.clone();
    keys.retain(|k| *k != RotateKey::ToolsecretsKek && exists(&ctx.layout, *k));
    let stale = !keys.contains(&RotateKey::CaLeaves)
        && exists(&ctx.layout, RotateKey::CaLeaves)
        && !api_cert_matches(&ctx.layout, p)?;
    if stale {
        keys.push(RotateKey::CaLeaves);
    }
    let (mut items, mut follow) = (Vec::new(), Vec::new());
    let input = pki_input(p, backup);
    for key in keys {
        // The restarts are owed before the key changes, so a later failure cannot lose them.
        for f in restarts(key) {
            pending.set(*f, &ctx.layout, ids)?;
        }
        let r = rotate(key, &ctx.layout, &owners(ids), &input)?;
        items.push(note(
            format!("rotate {}", key.name()),
            Change::Update { diff: None },
        ));
        follow.extend(r.follow_up);
    }
    // The restarts were owed before each key changed; the env file re-renders at S15 anyway.
    if follow.contains(&FollowUp::ResetLocalTokens) {
        let fix = "sudo fort up --reissue-bootstrap-token";
        let _ = writeln!(
            out,
            "notice: local tokens are reset; get a new bootstrap token with `{fix}`"
        );
    }
    Ok(if items.is_empty() {
        Vec::new()
    } else {
        vec![StepReport {
            step: Step::S09,
            items,
        }]
    })
}

/// Whether `key`'s set exists, so it can be rotated (the CAs it is signed by are present).
fn exists(layout: &Layout, key: RotateKey) -> bool {
    match key {
        RotateKey::CaLeaves => layout.path(CA_CERT).exists(),
        RotateKey::OpenshellPki => layout.path(OPENSHELL_CA_CERT).exists(),
        _ => true,
    }
}

/// Whether the API certificate names the API address and every `--api-name`; an absent one
/// matches (S10 issues it with the current names).
fn api_cert_matches(layout: &Layout, p: &Params) -> Result<bool, UpError> {
    let Some(pem) = read_existing(&layout.path(API_TLS_CERT))? else {
        return Ok(true);
    };
    let ip = p.api_addr.0.octets();
    Ok(with_cert(&pem, |c| {
        let san = c.subject_alternative_name().ok()??;
        let names = &san.value.general_names;
        let has_ip = names
            .iter()
            .any(|n| matches!(n, GeneralName::IPAddress(b) if *b == ip.as_slice()));
        let has = |want: &str| {
            names
                .iter()
                .any(|n| matches!(n, GeneralName::DNSName(d) if *d == want))
        };
        Some(has_ip && p.api_names.iter().all(|n| has(n)))
    })
    .unwrap_or(false))
}

/// Between S12 and S13: the KEK flow, when `toolsecrets-kek` is requested or a staged rotation
/// waits to resume. `fortd` is stopped first; S18 starts it again.
///
/// `kek_fresh` ([`kek_fresh`], read before S09, which creates the key): the host has no sealed
/// secrets, so `--rotate toolsecrets-kek` has nothing to rotate.
pub(crate) fn rotate_kek(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    ids: &HostIds,
    backup: &Backup<'_>,
    kek_fresh: bool,
) -> Result<Vec<StepReport>, UpError> {
    let staged = ctx.layout.path(TOOLSECRETS_KEK_NEXT).exists();
    let kek = opts.rotate.contains(&RotateKey::ToolsecretsKek);
    if !kek && !staged {
        return Ok(Vec::new());
    }
    if skip_fresh_kek(kek, kek_fresh, staged) {
        return Ok(vec![fresh_kek_report()]);
    }
    must(
        ctx.sys,
        &Cmd::with_deadline(bin::SYSTEMCTL, &["stop", "fortd.service"], STOP_DEADLINE),
    )?;
    let store = open_state(ctx)?;
    let repo = store.as_ref().map(|s| s as &dyn ToolSecretRepo);
    let item = kek_flow(&ctx.layout, &ctx.rt, ids, backup.run, kek && !staged, repo)?;
    chown_db_files(&ctx.layout, ids)?;
    Ok(vec![StepReport {
        step: Step::S12,
        items: vec![item],
    }])
}

const FRESH_KEK: &str = "toolsecrets.kek is created fresh on this host; nothing to rotate";

/// A host is fresh for the KEK when it has no key and no `state.db`: nothing is sealed yet. A
/// missing key beside an existing `state.db` is a lost key, not a fresh host: the sealed secrets
/// need the old one, so the rotation keeps its checks.
pub(crate) fn kek_fresh(layout: &Layout) -> bool {
    !layout.path(TOOLSECRETS_KEK).exists() && !layout.path(STATE_DB).exists()
}

/// `--rotate toolsecrets-kek` on a fresh host (S09 creates the key) rotates nothing, and
/// `fortd` is not installed to stop. A staged `.next` still resumes as normal.
pub(crate) fn skip_fresh_kek(requested: bool, kek_fresh: bool, staged: bool) -> bool {
    requested && kek_fresh && !staged
}

fn fresh_kek_report() -> StepReport {
    StepReport {
        step: Step::S12,
        items: vec![note(FRESH_KEK.into(), Change::Skip)],
    }
}

/// Whether this run replaces the OTLP token, so the env file built from it has bytes not known
/// before the run.
pub(crate) fn rotates_otlp(opts: &UpOptions) -> bool {
    opts.rotate.contains(&RotateKey::Otlp)
}

/// The restarts a rotation of `key` needs (M15c's follow-ups for it).
fn restarts(key: RotateKey) -> &'static [Flag] {
    match key {
        RotateKey::Otlp | RotateKey::OpenshellPki => &[Flag::RestartFortd, Flag::RestartGateway],
        RotateKey::ToolsecretsKek => &[],
        _ => &[Flag::RestartFortd],
    }
}

/// `--dry-run` S12: the rotations asked for, or a staged KEK rotation that would resume; their
/// restarts are marked. The flag says the KEK flow stops `fortd` (S18 then starts it).
pub(crate) fn plan(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    p: &Params,
    pending: &mut Pending,
) -> Result<(Vec<StepReport>, bool), UpError> {
    let staged = ctx.layout.path(TOOLSECRETS_KEK_NEXT).exists();
    let kek = opts.rotate.contains(&RotateKey::ToolsecretsKek);
    // A dry run creates nothing, so the host is fresh exactly as it is now.
    let skip = skip_fresh_kek(kek, kek_fresh(&ctx.layout), staged);
    let mut items: Vec<Planned> = Vec::new();
    for k in &opts.rotate {
        if *k == RotateKey::ToolsecretsKek && skip {
            items.push(note(FRESH_KEK.into(), Change::Skip));
            continue;
        }
        for f in restarts(*k) {
            pending.mark(*f);
        }
        items.push(note(
            format!("rotate {}", k.name()),
            Change::Update { diff: None },
        ));
    }
    if staged && !kek {
        items.push(note(
            "resume the staged toolsecrets.kek rotation".into(),
            Change::Update { diff: None },
        ));
    }
    let ca = exists(&ctx.layout, RotateKey::CaLeaves);
    if ca && !opts.rotate.contains(&RotateKey::CaLeaves) && !api_cert_matches(&ctx.layout, p)? {
        pending.mark(Flag::RestartFortd);
        items.push(note(
            format!(
                "rotate {} (the API address or names changed)",
                RotateKey::CaLeaves.name()
            ),
            Change::Update { diff: None },
        ));
    }
    let stops_fortd = (kek && !skip) || staged;
    if items.is_empty() {
        return Ok((Vec::new(), stops_fortd));
    }
    Ok((
        vec![StepReport {
            step: Step::S12,
            items,
        }],
        stops_fortd,
    ))
}

/// `state.db` through `fort-store`; `None` when it does not exist yet (nothing is stored).
fn open_state(ctx: &UpCtx<'_>) -> Result<Option<SqliteStore>, UpError> {
    let (state, ledger) = (ctx.layout.path(STATE_DB), ctx.layout.path(LEDGER_DB));
    if !state.exists() {
        return Ok(None);
    }
    let opts = SqliteOptions::default();
    let store = ctx.rt.block_on(async {
        let s = SqliteDb::open(Db::State, &state, &opts).await?;
        let l = SqliteDb::open(Db::Ledger, &ledger, &opts).await?;
        SqliteStore::new(Arc::new(s), Arc::new(l))
    });
    store.map(Some).map_err(failed)
}

/// Every stored `kek_id`, by a pass that writes each row back byte-identical (the store has no
/// read-only listing).
fn classify(rt: &Handle, repo: Option<&dyn ToolSecretRepo>) -> Result<Vec<String>, UpError> {
    let Some(repo) = repo else {
        return Ok(Vec::new());
    };
    let ids = Mutex::new(Vec::new());
    let same = |s: &StoredSecret| -> Result<SealedBlob, ResealError> {
        ids.lock()
            .map_err(|_| ResealError)?
            .push(s.sealed.kek_id.clone());
        Ok(s.sealed.clone())
    };
    rt.block_on(repo.reseal_all(&same)).map_err(failed)?;
    ids.into_inner().map_err(|_| failed("classify"))
}

/// The KEK flow with `fortd` stopped. `start` stages a new KEK; otherwise a staged one
/// resumes. `now` names the backup directory.
pub(crate) fn kek_flow(
    layout: &Layout,
    rt: &Handle,
    ids: &HostIds,
    now: TimestampMs,
    start: bool,
    repo: Option<&dyn ToolSecretRepo>,
) -> Result<Planned, UpError> {
    let o = owners(ids);
    let quiet = ensure_quiesced(layout)?;
    let found = classify(rt, repo)?;
    let mut state = kek_rotation_state(layout, &found, &quiet)?;
    if state == KekState::Inconsistent {
        return Err(failed(
            "stored secrets use mixed or unknown keys; nothing was changed (fortd stays stopped)",
        ));
    }
    if state == KekState::Stable && start {
        stage_kek(layout, &o, &quiet)?;
        state = kek_rotation_state(layout, &found, &quiet)?;
    }
    if state == KekState::NeedsReseal {
        reseal(layout, rt, repo)?;
        state = kek_rotation_state(layout, &classify(rt, repo)?, &quiet)?;
    }
    match state {
        KekState::NeedsPromote(ready) => {
            promote_kek(layout, &o, &quiet, ready, now)?;
            Ok(note(
                format!("rotate {}", RotateKey::ToolsecretsKek.name()),
                Change::Update { diff: None },
            ))
        }
        KekState::Stable => Ok(note(
            format!("rotate {}", RotateKey::ToolsecretsKek.name()),
            Change::Skip,
        )),
        _ => Err(failed("the re-seal did not complete; fortd stays stopped")),
    }
}

/// One pass re-sealing every row from the current KEK to the staged one; any other id fails the
/// whole pass, which rolls back.
fn reseal(layout: &Layout, rt: &Handle, repo: Option<&dyn ToolSecretRepo>) -> Result<(), UpError> {
    let Some(repo) = repo else {
        return Ok(());
    };
    // `FileKek::load` refuses while `.next` exists (the start-up barrier, D3); the rotation
    // reads both keys from their files, side by side, with `fortd` stopped. No other crate
    // builds a key from bytes (TLH-014).
    let rotation = KekRotation::load(&layout.path(TOOLSECRETS_KEK)).map_err(|_| {
        failed(format!(
            "{TOOLSECRETS_KEK} or {TOOLSECRETS_KEK_NEXT} is missing, not a regular file, or not 32 bytes"
        ))
    })?;
    let f = |s: &StoredSecret| reseal_stored(&rotation, s).map_err(|_| ResealError);
    rt.block_on(repo.reseal_all(&f)).map_err(failed)?;
    Ok(())
}

/// Opening the databases as root may create `-wal` and `-shm`: they go back to `fort`.
fn chown_db_files(layout: &Layout, ids: &HostIds) -> Result<(), UpError> {
    for db in [STATE_DB, LEDGER_DB] {
        for suffix in ["", "-wal", "-shm"] {
            let path = layout.path(&format!("{db}{suffix}"));
            if path.exists() {
                std::os::unix::fs::chown(&path, Some(ids.fort.uid), Some(ids.fort.gid))
                    .map_err(io_err(&path))?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "rotate_tests.rs"]
mod tests;
