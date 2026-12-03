//! S21 (the bootstrap admin, design/05 §2.6), S22–S23 (hints) and S24's summary. The bootstrap
//! is `fort-authn`'s, over the admin socket: the token goes only into the invoking user's
//! credential file and is never printed (AUTH-009); it is issued only when no principal holds
//! `admin` globally (OPS-013).

use std::io::Write;

use fort_authn::bootstrap::{BootstrapApi, LocalContext, Mode, Outcome, bootstrap};
use fort_authn::client::Fingerprint;
use fort_config::keys::CA_CERT;
use x509_parser::pem::parse_x509_pem;

use fort_config::install_record::InstallRecord;

use super::super::doctor::{Level, Report, RunFlags};
use super::super::fsops::{Change, Group, HostIds, Planned, User};
use super::super::keys::read_existing;
use super::local::{LocalDelivery, LocalMode};
use super::local_delivery::{Delivered, deliver, sign_in_url};
use super::local_rpc::StageRequest;
use super::params::Params;
use super::pending::{Flag, Pending};
use super::{Step, StepReport, UpCtx, UpError};

/// What gets an operator a token when an earlier bootstrap bound the account but issued none
/// (design/11 §3.11).
const REISSUE: &str = "`sudo fort up --reissue-bootstrap-token` issues a new bootstrap token";

fn note(what: String, change: Change) -> Planned {
    Planned {
        path: what,
        change,
        user: User::Root,
        group: Group::Root,
        mode: 0,
    }
}

/// The CA fingerprint, read locally from `/etc/fort/ca.pem` (no TOFU, D15).
pub(crate) fn ca_fingerprint(ctx: &UpCtx<'_>) -> Result<Fingerprint, UpError> {
    let pem = read_existing(&ctx.layout.path(CA_CERT))?
        .ok_or_else(|| UpError::Failed(format!("{CA_CERT} is missing")))?;
    let (_, block) =
        parse_x509_pem(&pem).map_err(|_| UpError::Failed(format!("{CA_CERT}: not a PEM")))?;
    Ok(Fingerprint::of_der(&block.contents))
}

/// The API address `fort login` and the `local` context use.
pub(crate) fn server(p: &Params) -> String {
    format!("{}:7443", p.api_addr.0)
}

/// S21. `fort admin bootstrap` runs the same (D21).
pub(crate) fn bootstrap_admin(
    ctx: &UpCtx<'_>,
    server: String,
    reissue: bool,
) -> Result<StepReport, UpError> {
    let user = ctx
        .user
        .as_ref()
        .ok_or_else(|| UpError::Failed("cannot determine the user who ran `sudo`".into()))?;
    let local = LocalContext {
        server,
        ca_fingerprint: ca_fingerprint(ctx)?,
    };
    let mode = if reissue {
        Mode::Reissue
    } else {
        Mode::Install
    };
    let api: &dyn BootstrapApi = ctx.admin;
    let outcome = ctx
        .rt
        .block_on(bootstrap(api, user, &local, mode))
        .map_err(|e| UpError::Failed(format!("bootstrap admin: {e}; {REISSUE}")))?;
    let item = match outcome {
        Outcome::AdminExists => note(
            format!("admin exists (no token issued; {REISSUE})"),
            Change::Skip,
        ),
        Outcome::Issued {
            credential_path, ..
        } => note(
            format!(
                "bootstrap token written to {} (context local, 24 h)",
                credential_path.display()
            ),
            Change::Create,
        ),
    };
    Ok(StepReport {
        step: Step::S21,
        items: vec![item],
    })
}

/// S21 with local accounts on (M25d): the first administrator's account, its temporary password
/// in a private file for the invoking user. No token is issued and nothing falls back to one
/// (the token path is closed while local is on).
pub(crate) fn local_admin(
    ctx: &UpCtx<'_>,
    p: &Params,
    mode: &LocalMode,
    ids: &HostIds,
) -> Result<StepReport, UpError> {
    let rpc = ctx
        .admin
        .local_rpc()
        .ok_or_else(|| UpError::Failed("local account: fortd offers no local accounts".into()))?;
    let url = sign_in_url(p.console.as_ref().map_or("", |c| c.public_url.as_str()));
    if let LocalDelivery::Handoff(dir) = &mode.delivery {
        let item = super::local_handoff::bootstrap(ctx, rpc, mode, dir, &url, ids.root)?;
        return Ok(StepReport {
            step: Step::S21,
            items: vec![note(item.0, item.1)],
        });
    }
    let user = ctx
        .user
        .as_ref()
        .ok_or_else(|| UpError::Failed("cannot determine the user who ran `sudo`".into()))?;
    let req = StageRequest::Bootstrap {
        username: mode.admin_username.to_string(),
    };
    let item = match deliver(&ctx.rt, user, rpc, req, &url)? {
        Delivered::Written {
            principal,
            username,
            path,
            expires,
        } => note(
            format!(
                "local administrator {username} ({principal}): temporary password written to {} (valid until {expires}); sign in at {url} and choose a new password. Before it can approve, record the person it is for: `sudo fort admin local attest {principal} --person <email>`",
                path.display()
            ),
            Change::Create,
        ),
        Delivered::AdminExists => note(
            "admin exists (no account created); `sudo fort admin local create <username> --person <email> --role admin` adds another".into(),
            Change::Skip,
        ),
        Delivered::NeedsReissue(id) => {
            return Err(UpError::Failed(format!(
                "an earlier install created the administrator but never delivered its password; run `sudo fort admin local reset {id}`"
            )));
        }
        Delivered::CredentialsRevoked(_) => {
            return Err(UpError::Failed(
                "local account: unexpected answer for the first administrator".into(),
            ));
        }
    };
    Ok(StepReport {
        step: Step::S21,
        items: vec![item],
    })
}

/// S21 in the deferred base install (M25e): no account, no password, no token.
pub(crate) fn deferred_admin() -> StepReport {
    StepReport {
        step: Step::S21,
        items: vec![note(
            "local administrator deferred: local sign-in stays off until `sudo fort up --local-auth` runs with the console".into(),
            Change::Skip,
        )],
    }
}

/// S22: what this release leaves to `fort doctor` (D3, D4, D11); `dry_run` adds the note that
/// the console files are not probed.
pub(crate) fn hints(p: &Params, dry_run: bool) -> StepReport {
    let mut s22 = Vec::new();
    if p.oidc.is_some() {
        s22.push(note(
            "OIDC set: run `fort doctor` to check discovery and JWKS".into(),
            Change::Skip,
        ));
    }
    if p.slack.is_some() {
        s22.push(note(
            "Slack is on: run `fort doctor` to check it (D17)".into(),
            Change::Skip,
        ));
    }
    if let Some(w) = &p.step_up.warning {
        s22.push(note(format!("WARN: {w}"), Change::Skip));
    }
    if let Some(c) = &p.console {
        s22.push(note(
            format!(
                "Console is on at {}: run `fort doctor` to check it (D22)",
                c.public_url
            ),
            Change::Skip,
        ));
        if dry_run {
            s22.push(note(
                "console files are not probed in a dry run".into(),
                Change::Skip,
            ));
        }
    }
    StepReport {
        step: Step::S22,
        items: s22,
    }
}

/// `--dry-run` S23: what the real run will do.
pub(crate) fn doctor_dry() -> StepReport {
    StepReport {
        step: Step::S23,
        items: vec![note(
            "doctor checks run against the new record (not in a dry run)".into(),
            Change::Skip,
        )],
    }
}

/// S23: the doctor checks over `rec`, the record S24 is about to write. The `record` marker is
/// set first and only S24's success removes it, so a run these checks stop counts as unfinished:
/// another `fort up` finishes it, and `upgrade`, `restore` and `uninstall` refuse meanwhile. The
/// full table prints; a `fail` row stops `up` before S24, a `warn` only prints.
pub(crate) fn run_doctor(
    ctx: &UpCtx<'_>,
    rec: &InstallRecord,
    ids: &HostIds,
    pending: &mut Pending,
    flags: RunFlags,
    out: &mut dyn Write,
) -> Result<StepReport, UpError> {
    pending.set(Flag::Record, &ctx.layout, ids)?;
    let report = ctx.doctor.check(ctx, rec, flags)?;
    let _ = out.write_all(report.text(false).as_bytes());
    if report.failed > 0 {
        return Err(UpError::Failed(failure_message(&report)));
    }
    let item = format!(
        "doctor: {} checks, {} warn, {} fail",
        report.checks.len(),
        report.warnings,
        report.failed
    );
    Ok(StepReport {
        step: Step::S23,
        items: vec![note(item, Change::Skip)],
    })
}

/// Each failing check with its fix, then what to do: the run is unfinished.
fn failure_message(report: &Report) -> String {
    let mut lines: Vec<String> = report
        .checks
        .iter()
        .filter(|c| c.result == Level::Fail)
        .map(|c| format!("{} {}: {} (fix: {})", c.id, c.check, c.detail, c.fix))
        .collect();
    lines.push(
        "S23 stopped `fort up` before it saved install.json; fix the above and run `sudo fort up` again"
            .into(),
    );
    lines.join("\n")
}

/// S24's summary: where the API is, the CA to trust, and what to do next.
pub(crate) fn summary(out: &mut dyn Write, server: &str, ca: &Fingerprint) {
    let _ = writeln!(out, "Fort is running.");
    let _ = writeln!(out, "  API:            {server}");
    let _ = writeln!(out, "  CA fingerprint: {ca}");
    let _ = writeln!(out, "Next: `fort login`, `fort provider add`, `fort init`.");
}

#[cfg(test)]
#[path = "finish_tests.rs"]
mod tests;
