//! S05–S24 in order (design/11 §3.2), after S04. The first error stops the run (exit 1); the
//! pending file keeps every restart or rule load still owed, so a rerun completes it even though
//! every file is then identical. Each step prints its lines as it finishes.

use std::io::Write;

use super::bins::{self, Installed as Bins};
use super::config::{apply_keys, apply_rendered, daemon_config, plan_keys, plan_rendered};
use super::finish::{
    bootstrap_admin, ca_fingerprint, deferred_admin, doctor_dry, hints, local_admin, run_doctor,
    server, summary,
};
use super::images::{images, network};
use super::params::Params;
use super::pending::{self, Flag, Pending};
use super::record::{Installed, Prelim, final_record, held_after, item, plan_final, write_final};
use super::report::write_steps;
use super::restore::record_fix::RecordState;
use super::units::units;
use super::{Step, StepReport, UpCtx, UpError, UpOptions, services};
use crate::ops::doctor::RunFlags;
use crate::ops::fsops::Change;
use crate::ops::fsops::HostIds;
use crate::ops::keys::Backup;
use fort_config::install_record::InstallRecord;

fn step(s: Step, items: Vec<crate::ops::fsops::Planned>) -> StepReport {
    StepReport { step: s, items }
}

/// The recorded `sha256:` of the installed gateway binary, if any.
fn recorded_gateway(ctx: &UpCtx<'_>, p: &Params) -> Option<String> {
    let ver = &ctx.manifest.openshell.version;
    let key = format!("/opt/openshell/releases/{ver}/bin/openshell-gateway");
    p.record.as_ref()?.rendered.get(&key).cloned()
}

/// The Slack token files are S13's, listed before `fortd.toml`. Their hashes are not recorded.
fn splice_tokens(reports: &mut [StepReport], tokens: Vec<crate::ops::fsops::Planned>) {
    if let Some(s13) = reports.iter_mut().find(|r| r.step == Step::S13) {
        s13.items.splice(0..0, tokens);
    }
}

/// A changed S13 file owes a `fortd` restart, a changed S14 or S15 file a gateway restart, as the
/// real run sets them before each write.
fn owe_restarts(reports: &[StepReport], pending: &mut Pending) {
    for r in reports {
        if r.items
            .iter()
            .any(|i| matches!(i.change, Change::Create | Change::Update { .. }))
        {
            pending.mark(if r.step == Step::S13 {
                Flag::RestartFortd
            } else {
                Flag::RestartGateway
            });
        }
    }
}

/// `--dry-run`: every step's plan; only reads run. `prelim` is the record S04 would leave.
pub(crate) fn plan(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    p: &Params,
    prelim: &InstallRecord,
) -> Result<Vec<StepReport>, UpError> {
    let cfg = daemon_config(p)?;
    let mut pending = Pending::load(&ctx.layout)?;
    let recorded = recorded_gateway(ctx, p);
    let gw = bins::gateway(ctx, opts, recorded.as_deref(), None)?;
    let fort = bins::fort_binaries(ctx, None)?;
    pending.restart_fortd |= fort.changed;
    pending.restart_gateway |= gw.changed;
    // What S05–S17 would leave in the record, collected as the real run collects it.
    let mut installed = Installed::default();
    let mut unknown = gw.hash_unknown;
    installed
        .rendered
        .extend(fort.hashes.iter().chain(&gw.hashes).cloned());
    let keys = plan_keys(&ctx.layout, p.ids.as_ref(), ctx.sys.now(), &mut pending);
    let mut out = vec![
        step(Step::S05, fort.items),
        step(Step::S06, gw.items),
        step(Step::S07, images(ctx, opts, false)?),
        step(Step::S08, network(ctx, &cfg.toolhost, false)?),
        keys,
    ];
    let (rotations, fortd_stopped) = super::rotate::plan(ctx, opts, p, &mut pending)?;
    out.extend(rotations);
    let rendered = plan_rendered(ctx, p, &cfg, super::rotate::rotates_otlp(opts))?;
    unknown |= rendered.unknown;
    installed.rendered.extend(rendered.hashes);
    let mut reports = rendered.reports;
    splice_tokens(&mut reports, super::slack::plan(ctx, p)?);
    splice_tokens(&mut reports, super::step_up::plan(ctx, p)?);
    owe_restarts(&reports, &mut pending);
    out.extend(reports);
    let u = units(
        ctx.sys,
        &ctx.layout,
        p.firewall,
        &cfg,
        p.ids.as_ref(),
        None,
        &mut pending,
        p.record.as_ref(),
    )?;
    installed.rendered.extend(u.hashes);
    installed.held_packages = held_after(p.record.as_ref(), pending);
    installed.time_wait_unit = u.time_wait;
    out.extend(u.reports);
    out.extend(services::plan(ctx, pending, fortd_stopped)?);
    out.extend(plan_finish(
        p,
        opts,
        plan_final(prelim, &installed, unknown),
    ));
    Ok(out)
}

/// `--dry-run` S20–S24: what runs once the services are up.
fn plan_finish(p: &Params, opts: &UpOptions, s24: crate::ops::fsops::Planned) -> Vec<StepReport> {
    let note = |what: &str, change| crate::ops::fsops::Planned {
        path: what.to_owned(),
        change,
        user: crate::ops::fsops::User::Root,
        group: crate::ops::fsops::Group::Root,
        mode: 0,
    };
    let s21 = if p.local_deferred {
        note(
            "local administrator deferred until the console run",
            Change::Skip,
        )
    } else if let Some(mode) = &p.local {
        note(
            &format!(
                "local administrator {}: temporary password written to a private file, only if no admin exists",
                mode.admin_username
            ),
            Change::Create,
        )
    } else if opts.reissue_bootstrap_token {
        note(
            "revoke and reissue the bootstrap token",
            Change::Update { diff: None },
        )
    } else {
        note("bootstrap token, only if no admin exists", Change::Create)
    };
    let mut out = vec![
        step(
            Step::S20,
            vec![note("wait until the runtime is governed", Change::Skip)],
        ),
        step(Step::S21, vec![s21]),
    ];
    out.push(hints(p, true));
    out.push(doctor_dry());
    out.push(step(Step::S24, vec![s24]));
    out
}

/// Owes `flag` when the plan would change something, then applies; when the apply found the
/// same bytes after all (an unrecorded gateway the verified tarball matches), the restart is
/// dropped again.
fn binaries(
    ctx: &UpCtx<'_>,
    ids: &HostIds,
    pending: &mut Pending,
    flag: Flag,
    backup: &Backup<'_>,
    run: impl Fn(Option<&Backup<'_>>) -> Result<Bins, UpError>,
) -> Result<Bins, UpError> {
    let before = *pending;
    if run(None)?.changed {
        pending.set(flag, &ctx.layout, ids)?;
    }
    let done = run(Some(backup))?;
    if !done.changed {
        pending.restore(before, &ctx.layout, ids)?;
    }
    Ok(done)
}

/// S05–S24.
#[allow(clippy::too_many_lines, reason = "the step order, read top to bottom")]
pub(crate) fn apply(
    ctx: &UpCtx<'_>,
    opts: &UpOptions,
    p: &Params,
    backup: &Backup<'_>,
    prelim: &Prelim,
    out: &mut dyn Write,
) -> Result<Vec<StepReport>, UpError> {
    let ids = p
        .ids
        .ok_or_else(|| UpError::Unresolved("fort or openshell user".into()))?;
    let mut pending = Pending::load(&ctx.layout)?;
    let mut done: Vec<StepReport> = Vec::new();
    let emit = |r: Vec<StepReport>, done: &mut Vec<StepReport>, out: &mut dyn Write| {
        write_steps(out, &r);
        done.extend(r);
    };
    let mut installed = Installed::default();

    let fort = binaries(ctx, &ids, &mut pending, Flag::RestartFortd, backup, |r| {
        bins::fort_binaries(ctx, r)
    })?;
    let recorded = recorded_gateway(ctx, p);
    let gw = binaries(ctx, &ids, &mut pending, Flag::RestartGateway, backup, |r| {
        bins::gateway(ctx, opts, recorded.as_deref(), r)
    })?;
    installed
        .rendered
        .extend(fort.hashes.into_iter().chain(gw.hashes));
    emit(
        vec![step(Step::S05, fort.items), step(Step::S06, gw.items)],
        &mut done,
        out,
    );

    let cfg = daemon_config(p)?;
    let s07 = step(Step::S07, images(ctx, opts, true)?);
    let s08 = step(Step::S08, network(ctx, &cfg.toolhost, true)?);
    emit(vec![s07, s08], &mut done, out);

    let rotations = |pend: &mut Pending| {
        super::rotate::rotate_files(ctx, opts, p, &ids, backup, pend, &mut *out)
    };
    // S09 creates the KEK, so whether this host is fresh for it is read before S09.
    let kek_fresh = super::rotate::kek_fresh(&ctx.layout);
    let keys = apply_keys(ctx, p, &ids, backup, &mut pending, rotations)?;
    emit(keys, &mut done, out);
    let kek = super::rotate::rotate_kek(ctx, opts, &ids, backup, kek_fresh)?;
    emit(kek, &mut done, out);
    // The Slack token files go in before `fortd.toml` is written, so a failed copy never leaves a
    // config that names files that are not there.
    let tokens = super::slack::apply(ctx, p, &ids, backup, &mut pending)?;
    let secret = super::step_up::apply(ctx, p, &ids, backup, &mut pending)?;
    let (mut rendered, hashes) = apply_rendered(ctx, p, &cfg, &ids, backup, &mut pending)?;
    installed.rendered.extend(hashes);
    splice_tokens(&mut rendered, tokens);
    splice_tokens(&mut rendered, secret);
    emit(rendered, &mut done, out);
    let u = units(
        ctx.sys,
        &ctx.layout,
        p.firewall,
        &cfg,
        Some(&ids),
        Some(backup),
        &mut pending,
        p.record.as_ref(),
    )?;
    installed.rendered.extend(u.hashes);
    // Only Fort's own holds: one the operator already had is not Fort's to release later.
    installed.held_packages = held_after(p.record.as_ref(), pending);
    installed.time_wait_unit = u.time_wait;
    emit(u.reports, &mut done, out);

    let rec = RecordState {
        before: p.record.as_ref(),
        prelim,
    };
    emit(
        services::apply(ctx, &ids, backup, &mut pending, &rec, out)?,
        &mut done,
        out,
    );
    let s21 = match &p.local {
        Some(mode) => local_admin(ctx, p, mode, &ids)?,
        // The deferred base install (M25e) creates no account and no token.
        None if p.local_deferred => deferred_admin(),
        None => bootstrap_admin(ctx, server(p), opts.reissue_bootstrap_token)?,
    };
    emit(vec![s21], &mut done, out);
    emit(vec![hints(p, false)], &mut done, out);

    // S23 checks the record S24 is about to write, so it is built first.
    let rec = final_record(&prelim.rec, &installed);
    let flags = RunFlags {
        deferred_admin: p.local_deferred,
    };
    let s23 = run_doctor(ctx, &rec, &ids, &mut pending, flags, out)?;
    emit(vec![s23], &mut done, out);
    let change = write_final(
        backup,
        &ids,
        &rec,
        p.record.as_ref(),
        prelim.written.as_deref(),
    )?;
    pending::remove(&ctx.layout)?;
    emit(vec![step(Step::S24, vec![item(change)])], &mut done, out);
    summary(out, &server(p), &ca_fingerprint(ctx)?);
    Ok(done)
}
