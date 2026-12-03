//! S09–S12 (keys and PKI, M15c) and S13–S15 (`fortd.toml` from M15a, `gateway.toml` and the
//! gateway env file from `fort-openshell`). A changed file sets its service's pending restart
//! before it is written (`pending`), and every write goes through `fsops::write_file`: same bytes
//! are skipped, different ones backed up and replaced atomically.

use std::collections::BTreeMap;
use std::path::Path;

use fort_config::DaemonConfig;
use fort_config::keys::{CA_CERT, OTLP_TOKEN, REGISTRY};
use fort_openshell::render::{GatewayInputs, OtlpToken, gateway_env, gateway_toml};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::super::fsops::{
    Change, HostIds, PathSpec, Planned, RENDERED, from_owner, plan_file, write_file,
};
use super::super::keys::{
    Backup, KeysReport, Layout, Owners, ensure_keys, hex, meta_differs, read_existing,
    sweep_candidates, sweep_temps,
};
use super::super::pki::{LEAVES, PkiInput, ensure_pki, with_cert};
use super::super::render_files::{InstallInputs, fortd_config, fortd_toml};
use super::super::rotate::RENEW_WITHIN_DAYS;
use super::params::Params;
use super::pending::{Flag, Pending};
use super::{Step, StepReport, UpCtx, UpError};
use fort_core::time::TimestampMs;

/// `fort-config`'s defaults with the install values, and `[toolhost].subnet` set to S02's
/// resolved subnet. S08's network, `fortd.toml` and S16's firewall all use this one value.
pub(crate) fn daemon_config(p: &Params) -> Result<DaemonConfig, UpError> {
    let mut cfg = fortd_config(&InstallInputs {
        api_addr: p.api_addr.0,
        docker0_ip: p.docker0_ip,
        oidc: p.oidc.clone(),
        slack: p.slack.clone(),
        step_up_client_id: p.step_up.client_id.clone(),
        step_up_secret: p.step_up.secret_rendered(),
        ledger_retention_days: p.ledger_retention_days,
        console: p.console.clone(),
        local: p.local.is_some(),
    })
    .map_err(|e| UpError::Failed(format!("fortd.toml: {e}")))?;
    cfg.toolhost.subnet = p.tools_subnet.0.to_string();
    Ok(cfg)
}

/// The three owners, from S03's ids.
pub(crate) fn owners(ids: &HostIds) -> Owners {
    Owners {
        fort: ids.fort,
        openshell: ids.openshell,
        root: ids.root,
    }
}

fn key_item(layout: &Layout, full: &Path, change: Change) -> Planned {
    let abs = full.strip_prefix(&layout.root).map_or_else(
        |_| full.display().to_string(),
        |r| format!("/{}", r.display()),
    );
    let found = REGISTRY.iter().find(|k| k.path == abs);
    let (user, group) = found.map_or(
        (
            super::super::fsops::User::Root,
            super::super::fsops::Group::Root,
        ),
        |k| from_owner(k.owner),
    );
    Planned {
        path: abs,
        change,
        user,
        group,
        mode: found.map_or(0, |k| k.mode),
    }
}

fn key_items(layout: &Layout, r: &KeysReport) -> Vec<Planned> {
    let each = |v: &[std::path::PathBuf], c: Change| {
        v.iter()
            .map(|p| key_item(layout, p, c.clone()))
            .collect::<Vec<_>>()
    };
    let mut out = each(&r.created, Change::Create);
    out.extend(each(&r.renewed, Change::Update { diff: None }));
    out.extend(each(&r.fixed, Change::FixPerms));
    out.extend(each(&r.unchanged, Change::Skip));
    out.extend(each(&r.removed, Change::Remove));
    out
}

/// `--dry-run` S09: every key `fort up` creates, with the word the real run reports. Only reads
/// run; the restarts the real run would owe for what it creates or renews (the same `owed`) are
/// marked in `pending`. `ids` (known once S03 has run) lets a wrong owner or mode read as
/// `fix-perms`.
pub(crate) fn plan_keys(
    layout: &Layout,
    ids: Option<&HostIds>,
    now: TimestampMs,
    pending: &mut Pending,
) -> StepReport {
    let mut report = KeysReport::default();
    let mut items = Vec::new();
    for k in REGISTRY.iter().filter(|k| k.created) {
        let full = layout.path(k.path);
        let (user, group) = from_owner(k.owner);
        let change = if !full.exists() {
            report.created.push(full.clone());
            Change::Create
        } else if renews(layout, k.path, now) {
            report.renewed.push(full.clone());
            Change::Update { diff: None }
        } else if ids.is_some_and(|i| meta_differs(&full, i.of(user, group), k.mode)) {
            Change::FixPerms
        } else {
            Change::Skip
        };
        items.push(key_item(layout, &full, change));
    }
    *pending = owed(*pending, layout, &report);
    // Leftover temp files the real run removes first; listed, not removed (reads only).
    for path in sweep_candidates(layout).unwrap_or_default() {
        items.push(key_item(layout, &path, Change::Remove));
    }
    StepReport {
        step: Step::S09,
        items,
    }
}

/// Whether S10 would renew this Fort leaf: fewer than 30 days left, as `ensure_leaves` decides.
fn renews(layout: &Layout, path: &str, now: TimestampMs) -> bool {
    let Some(leaf) = LEAVES.iter().find(|l| l.cert == path) else {
        return false;
    };
    let not_after = read_existing(&layout.path(leaf.cert))
        .ok()
        .flatten()
        .and_then(|pem| with_cert(&pem, |c| Some(c.validity().not_after.timestamp())));
    let left = not_after.map(|t| t.saturating_sub(now.as_millis().div_euclid(1000)));
    left.is_some_and(|s| s < RENEW_WITHIN_DAYS * 86_400)
}

/// The certificate names (the host name is the one S02 resolved and printed); `now` is this run's
/// backup timestamp.
pub(crate) fn pki_input(p: &Params, backup: &Backup<'_>) -> PkiInput {
    PkiInput {
        hostname: p.hostname.name.clone(),
        api_addr: std::net::IpAddr::V4(p.api_addr.0),
        api_names: p.api_names.clone(),
        now: backup.run,
    }
}

/// What is owed once `r` is known: any new or renewed file restarts `fortd`; the gateway
/// restarts only for what it reads itself (the OpenShell set, the Fort CA it trusts, the OTLP
/// bearer in its env file), so renewing a Fort leaf restarts no agent.
fn owed(before: Pending, layout: &Layout, r: &KeysReport) -> Pending {
    let mut want = before;
    let changed: Vec<String> = r
        .created
        .iter()
        .chain(&r.renewed)
        .map(|p| {
            p.strip_prefix(&layout.root)
                .map_or_else(|_| p.display().to_string(), |r| format!("/{}", r.display()))
        })
        .collect();
    if !changed.is_empty() {
        want.mark(Flag::RestartFortd);
    }
    let gateway = |p: &String| p.starts_with("/etc/openshell/") || p == CA_CERT || p == OTLP_TOKEN;
    if changed.iter().any(gateway) {
        want.mark(Flag::RestartGateway);
    }
    want
}

/// S09–S12: the secrets, then `between` (the requested rotations, which may repair a set S10
/// would refuse), then the PKI. Which file `ensure_*` will create or renew is known only
/// afterwards, so both restarts are owed before any write and dropped when nothing changed.
pub(crate) fn apply_keys(
    ctx: &UpCtx<'_>,
    p: &Params,
    ids: &HostIds,
    backup: &Backup<'_>,
    pending: &mut Pending,
    between: impl FnOnce(&mut Pending) -> Result<Vec<StepReport>, UpError>,
) -> Result<Vec<StepReport>, UpError> {
    let o = owners(ids);
    let before = *pending;
    pending.set(Flag::RestartFortd, &ctx.layout, ids)?;
    pending.set(Flag::RestartGateway, &ctx.layout, ids)?;
    // Leftover temp files first (under the lifecycle lock): they can hold key bytes.
    let swept = sweep_temps(&ctx.layout)?;
    let mut keys = ensure_keys(&ctx.layout, &o)?;
    keys.removed = swept;
    pending.restore(owed(before, &ctx.layout, &keys), &ctx.layout, ids)?;
    let mut out = vec![StepReport {
        step: Step::S09,
        items: key_items(&ctx.layout, &keys),
    }];
    out.extend(between(pending)?);
    let before = *pending;
    pending.set(Flag::RestartFortd, &ctx.layout, ids)?;
    pending.set(Flag::RestartGateway, &ctx.layout, ids)?;
    let pki = ensure_pki(&ctx.layout, &o, &pki_input(p, backup))?;
    pending.restore(owed(before, &ctx.layout, &pki), &ctx.layout, ids)?;
    out.push(StepReport {
        step: Step::S10,
        items: key_items(&ctx.layout, &pki),
    });
    Ok(out)
}

fn spec(path: &str) -> Result<&'static PathSpec, UpError> {
    RENDERED
        .iter()
        .find(|s| s.path == path)
        .ok_or_else(|| UpError::Unresolved(format!("{path} spec")))
}

/// One rendered file: where, its bytes, whether it is secret, and the restart it owes.
struct Render {
    step: Step,
    path: &'static str,
    bytes: Zeroizing<Vec<u8>>,
    secret: bool,
    flag: Flag,
}

/// S13–S15's bytes. The env file needs the OTLP token; without it (a dry run on a fresh
/// host) the env file is planned as a create and not rendered.
fn renders(ctx: &UpCtx<'_>, p: &Params, cfg: &DaemonConfig) -> Result<Vec<Render>, UpError> {
    let toml = fortd_toml(cfg).map_err(|e| UpError::Failed(format!("fortd.toml: {e}")))?;
    let o = &ctx.manifest.openshell;
    let token = read_existing(&ctx.layout.path(OTLP_TOKEN))?;
    let inputs = |t: OtlpToken| GatewayInputs {
        docker0_ip: p.docker0_ip,
        supervisor_image: o.supervisor.clone(),
        sandbox_runtime_image: o.sandbox_runtime.clone(),
        default_image: o.default_image.clone(),
        max_payload_bytes: cfg.gate.max_payload_bytes,
        otlp_token: t,
    };
    let otlp = |t: &[u8]| {
        let s = Zeroizing::new(String::from_utf8_lossy(t).into_owned());
        OtlpToken::new(s).map_err(|e| UpError::Failed(format!("{OTLP_TOKEN}: {e}")))
    };
    // The images in gateway.toml do not depend on the token.
    let placeholder = otlp(b"placeholder")?;
    let gw = gateway_toml(&inputs(placeholder))
        .map_err(|e| UpError::Failed(format!("gateway.toml: {e}")))?;
    let mut out = vec![
        Render {
            step: Step::S13,
            path: "/etc/fort/fortd.toml",
            bytes: Zeroizing::new(toml.into_bytes()),
            secret: false,
            flag: Flag::RestartFortd,
        },
        Render {
            step: Step::S14,
            path: "/etc/openshell/gateway.toml",
            bytes: Zeroizing::new(gw.into_bytes()),
            secret: false,
            flag: Flag::RestartGateway,
        },
    ];
    if let Some(t) = token {
        let env = gateway_env(&inputs(otlp(&t)?))
            .map_err(|e| UpError::Failed(format!("gateway env: {e}")))?;
        out.push(Render {
            step: Step::S15,
            path: "/etc/fort/openshell-gateway.env",
            bytes: Zeroizing::new(env.into_bytes()),
            secret: true,
            flag: Flag::RestartGateway,
        });
    }
    Ok(out)
}

/// What `--dry-run` knows of S13–S15: the reports, the `sha256:` each file would hold, and
/// whether one is unknown.
pub(crate) struct PlannedRender {
    pub(crate) reports: Vec<StepReport>,
    pub(crate) hashes: BTreeMap<String, String>,
    /// A file's bytes cannot be known in advance (it does not exist yet, or a rotation will
    /// change the key material it is built from): S24 then reads `update`.
    pub(crate) unknown: bool,
}

/// `--dry-run` S13–S15. `otlp_rotates`: the OTLP token will be replaced, so the env file built
/// from it (the only rendered file built from key material) has bytes not known yet.
pub(crate) fn plan_rendered(
    ctx: &UpCtx<'_>,
    p: &Params,
    cfg: &DaemonConfig,
    otlp_rotates: bool,
) -> Result<PlannedRender, UpError> {
    let mut out = PlannedRender {
        reports: Vec::new(),
        hashes: BTreeMap::new(),
        unknown: otlp_rotates,
    };
    for r in renders(ctx, p, cfg)? {
        let item = plan_file(
            &ctx.layout,
            spec(r.path)?,
            &r.bytes,
            r.secret,
            p.ids.as_ref(),
        )?;
        if !(otlp_rotates && r.step == Step::S15) {
            out.hashes.insert(
                r.path.to_owned(),
                format!("sha256:{}", hex(&Sha256::digest(&*r.bytes))),
            );
        }
        out.reports.push(StepReport {
            step: r.step,
            items: vec![item],
        });
    }
    if out.reports.len() < 3 {
        let s = spec("/etc/fort/openshell-gateway.env")?;
        let mut item = plan_file(&ctx.layout, s, b"", true, p.ids.as_ref())?;
        item.change = Change::Create;
        out.unknown = true;
        out.reports.push(StepReport {
            step: Step::S15,
            items: vec![item],
        });
    }
    Ok(out)
}

/// S13–S15: each changed file sets its restart first, then is written. Returns the reports and
/// each file's `sha256:` for `install.json`.
pub(crate) fn apply_rendered(
    ctx: &UpCtx<'_>,
    p: &Params,
    cfg: &DaemonConfig,
    ids: &HostIds,
    backup: &Backup<'_>,
    pending: &mut Pending,
) -> Result<(Vec<StepReport>, BTreeMap<String, String>), UpError> {
    let mut out = Vec::new();
    let mut hashes = BTreeMap::new();
    let all = renders(ctx, p, cfg)?;
    if all.len() < 3 {
        return Err(UpError::Failed(format!(
            "{OTLP_TOKEN} is missing after S09"
        )));
    }
    for r in all {
        let s = spec(r.path)?;
        let plan = plan_file(&ctx.layout, s, &r.bytes, r.secret, Some(ids))?;
        if matches!(plan.change, Change::Create | Change::Update { .. }) {
            pending.set(r.flag, &ctx.layout, ids)?;
        }
        let change = write_file(backup, &ctx.layout, s, &r.bytes, ids)?;
        let mut item = plan;
        item.change = match (change, item.change) {
            (Change::Update { .. }, planned @ Change::Update { .. }) => planned,
            (c, _) => c,
        };
        hashes.insert(
            r.path.to_owned(),
            format!("sha256:{}", hex(&Sha256::digest(&*r.bytes))),
        );
        out.push(StepReport {
            step: r.step,
            items: vec![item],
        });
    }
    Ok((out, hashes))
}
