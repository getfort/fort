//! File checks under the layout root: D02 (versions), D07 (config drift, OPS-007), D09 (key
//! file modes and owners), D10 (certificate expiry) and D11 (docker0 everywhere it is
//! recorded). Details name paths, versions and counts, never file contents (SEC-002).

use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt as _;

use fort_config::keys::{self, KEY_DIRS, REGISTRY};
use fort_config::manifest::Manifest;
use fort_config::toolhost::RelayBind;
use fort_proto::v1::ServingStatus;

use super::ids::{D02, D07, D09, D10, D11};
use super::{Check, Run};
use crate::ops::fsops::{self, Group, HostIds, Kind, PathSpec, User};
use crate::ops::keys::Ids;
use crate::ops::prereq::gather;
use crate::ops::sys::{Sys, lookup_group, lookup_user};
use crate::ops::up::sha256_file;

/// The fix for a file a non-root run cannot read.
const AS_ROOT: &str = "run: sudo fort doctor";

/// At most this many paths are named in one detail.
const NAMED: usize = 3;

/// D02: the running fortd and gateway are the recorded pair, and the pair is the pinned one.
pub fn d02(r: &Run<'_>) -> Result<Check, String> {
    let record = r.record()?;
    let manifest = Manifest::embedded().map_err(|e| format!("the embedded manifest: {e}"))?;
    let pair = format!(
        "fort {} / openshell {}",
        record.fort_version, record.openshell_version
    );
    if record.fort_version != manifest.fort_version
        || record.openshell_version != manifest.openshell.version
    {
        return Ok(D02.fail(
            format!(
                "install.json records {pair}; this binary pins fort {} / openshell {}",
                manifest.fort_version, manifest.openshell.version
            ),
            "run: fort up",
        ));
    }
    let api = r.api()?;
    let fortd = r
        .block_on(api.health())
        .map_err(|e| format!("fortd health: {e}"))?;
    // Health answers even when readiness fails (a store probe, a shutdown): only SERVING is up.
    if fortd.status != ServingStatus::Serving as i32 {
        return Ok(D02.fail(
            format!("fortd {} is not serving", shown(&fortd.version)),
            "run: sudo journalctl -u fortd",
        ));
    }
    let gateway = r
        .block_on(api.runtime_info())
        .map_err(|e| format!("fortd runtime info: {e}"))?;
    if fortd.version != record.fort_version || gateway.gateway_version != record.openshell_version {
        return Ok(D02.fail(
            format!(
                "running fortd {} / gateway {}; install.json records {pair}",
                shown(&fortd.version),
                shown(&gateway.gateway_version)
            ),
            "restart the services, or run: fort up",
        ));
    }
    Ok(D02.ok(format!("{pair} (pinned pair)")))
}

/// D07 (OPS-007): every rendered file hashes to what `install.json` records.
pub fn d07(r: &Run<'_>) -> Result<Check, String> {
    let record = r.record()?;
    if record.rendered.is_empty() {
        // Nothing to compare is not a match: `fort up` always records what it rendered.
        return Ok(D07.fail("install.json lists no rendered files", "run: fort up"));
    }
    let (mut drifted, mut unreadable) = (vec![], vec![]);
    for (path, want) in &record.rendered {
        match sha256_file(&r.ctx.layout.path(path)) {
            Ok(hex) if want.strip_prefix("sha256:") == Some(hex.as_str()) => {}
            Ok(_) => drifted.push(path.as_str()),
            Err(_) => unreadable.push(path.as_str()),
        }
    }
    if !drifted.is_empty() {
        return Ok(D07.fail(
            format!("{} sha256 differs from install.json", named(&drifted)),
            "run: fort up",
        ));
    }
    if !unreadable.is_empty() {
        let fix = if r.root { "run: fort up" } else { AS_ROOT };
        return Ok(D07.fail(format!("{} cannot be read", named(&unreadable)), fix));
    }
    Ok(D07.ok(format!(
        "{} rendered files match install.json",
        record.rendered.len()
    )))
}

/// The secret files `fortd.toml` points at, each fort-owned 0600 (SEC-001, SEC-005), and whether
/// it is required:
/// - the Slack token files, required while Slack is on. An unreadable `fortd.toml` falls back
///   to the default paths, with Slack off;
/// - the step-up client secret, while `fortd.toml` names one (SPA-435), and each issuer's own
///   step-up client secret (SPA-456).
fn secret_files(r: &Run<'_>) -> Vec<(PathSpec, bool, String)> {
    let spec = PathSpec {
        path: "",
        user: User::Fort,
        group: Group::Fort,
        mode: 0o600,
        kind: Kind::File,
    };
    let default = fort_config::approvals::SlackConfig::default();
    let slack = r.cfg.as_ref().map_or(&default, |c| &c.slack);
    let mut out: Vec<(PathSpec, bool, String)> = [&slack.app_token_path, &slack.bot_token_path]
        .into_iter()
        .map(|p| (spec, slack.enabled, p.display().to_string()))
        .collect();
    let step_up = r.cfg.as_ref().ok();
    if let Some(p) = step_up.and_then(|c| c.step_up.oidc.client_secret_path.as_ref()) {
        out.push((spec, true, p.display().to_string()));
    }
    // Each issuer's own step-up client secret (SPA-456).
    let own = step_up.into_iter().flat_map(|c| &c.auth.oidc.issuers);
    for p in own.filter_map(|i| i.step_up_client_secret_path.as_ref()) {
        out.push((spec, true, p.display().to_string()));
    }
    out
}

/// D09's fix hint. `fort up` does not manage an issuer's own step-up secret (SPA-456), so a bad
/// one gets the commands to mend it by hand.
fn d09_fix(r: &Run<'_>, bad: &[String]) -> String {
    let own: Vec<&String> = r
        .cfg
        .as_ref()
        .ok()
        .into_iter()
        .flat_map(|c| &c.auth.oidc.issuers)
        .filter_map(|i| i.step_up_client_secret_path.as_ref())
        .filter_map(|p| bad.iter().find(|b| **b == p.display().to_string()))
        .collect();
    let Some(p) = own.first() else {
        return "run: fort up".to_owned();
    };
    let others = if bad.len() > own.len() {
        "; for the other paths run: fort up"
    } else {
        ""
    };
    format!(
        "an issuer's own secret is not managed by fort up: chown fort:fort {p} && chmod 600 {p}{others}"
    )
}

/// D09 (r): key, secret and rendered files and their directories have §3.3's owner and mode.
pub fn d09(r: &Run<'_>) -> Result<Check, String> {
    if !r.root {
        return Ok(D09.skip_not_root());
    }
    let ids = host_ids(r.ctx.sys)?.ok_or("the fort, openshell or fort-icp account is missing")?;
    let mut bad: Vec<String> = vec![];
    let mut checked = 0usize;
    let mut all: Vec<(PathSpec, bool, String)> = specs()
        .into_iter()
        .map(|(spec, required)| (spec, required, spec.path.to_owned()))
        .collect();
    all.extend(secret_files(r));
    for (spec, required, abs) in all {
        let path = r.ctx.layout.path(&abs);
        match std::fs::symlink_metadata(&path) {
            Ok(m) => {
                checked += 1;
                let want = ids.of(spec.user, spec.group);
                let kind_ok = match spec.kind {
                    Kind::Dir => m.file_type().is_dir(),
                    Kind::File => m.file_type().is_file(),
                };
                if !kind_ok
                    || (m.uid(), m.gid(), m.mode() & 0o7777) != (want.uid, want.gid, spec.mode)
                {
                    bad.push(abs);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !required => {}
            Err(_) => bad.push(abs),
        }
    }
    if bad.is_empty() {
        Ok(D09.ok(format!("{checked} key, secret and config paths as §3.3")))
    } else {
        let fix = d09_fix(r, &bad);
        Ok(D09.fail(
            format!(
                "{} wrong owner, mode or type, or missing",
                named(&bad.iter().map(String::as_str).collect::<Vec<_>>())
            ),
            fix,
        ))
    }
}

/// What D09 checks: each path and whether it must exist.
fn specs() -> Vec<(PathSpec, bool)> {
    let owned = |path, owner, mode, kind| {
        let (user, group): (User, Group) = fsops::from_owner(owner);
        PathSpec {
            path,
            user,
            group,
            mode,
            kind,
        }
    };
    let key_files = REGISTRY
        .iter()
        .map(|k| (owned(k.path, k.owner, k.mode, Kind::File), k.created));
    let key_dirs = KEY_DIRS
        .iter()
        .map(|d| (owned(d.path, d.owner, d.mode, Kind::Dir), true));
    let private_dirs = fsops::HOST_DIRS
        .iter()
        .filter(|d| d.mode == 0o700)
        .map(|d| (*d, true));
    let rendered = fsops::RENDERED.iter().map(|f| (*f, true));
    key_dirs
        .chain(private_dirs)
        .chain(key_files)
        .chain(rendered)
        .collect()
}

/// The ids of `root`, `fort`, `openshell` (each with its namesake group) and `fort-icp`;
/// `None` while any is missing.
fn host_ids(sys: &dyn Sys) -> Result<Option<HostIds>, String> {
    let named = |name: &str| -> Result<Option<Ids>, String> {
        let user = lookup_user(sys, name).map_err(|e| e.to_string())?;
        let gid = lookup_group(sys, name).map_err(|e| e.to_string())?;
        Ok(user.zip(gid).map(|(u, gid)| Ids { uid: u.uid, gid }))
    };
    let icp = lookup_group(sys, "fort-icp").map_err(|e| e.to_string())?;
    let (Some(root), Some(fort), Some(openshell), Some(icp)) =
        (named("root")?, named("fort")?, named("openshell")?, icp)
    else {
        return Ok(None);
    };
    Ok(Some(HostIds {
        root,
        fort,
        openshell,
        fort_icp_gid: icp,
    }))
}

/// D10: days left on each certificate against design/11 §3.6's thresholds.
pub fn d10(r: &Run<'_>) -> Result<Check, String> {
    // (path, fail under, warn under) in days.
    const CERTS: [(&str, i64, i64); 5] = [
        (keys::API_TLS_CERT, 14, 30),
        (keys::GATE_TLS_CERT, 14, 30),
        (keys::OPENSHELL_CA_CERT, 30, 90),
        (keys::OPENSHELL_SERVER_CERT, 30, 90),
        (keys::OPERATOR_CERT, 30, 90),
    ];
    let (mut fails, mut warns, mut unreadable) = (vec![], vec![], vec![]);
    let mut soonest: Option<i64> = None;
    for (path, fail, warn) in CERTS {
        let Some(not_after) = std::fs::read(r.ctx.layout.path(path)).ok().and_then(|pem| {
            crate::ops::pki::with_cert(&pem, |c| Some(c.validity().not_after.timestamp()))
        }) else {
            unreadable.push(path);
            continue;
        };
        let days = (not_after.saturating_mul(1000) - r.now.as_millis()).div_euclid(86_400_000);
        soonest = Some(soonest.map_or(days, |s| s.min(days)));
        if days < fail {
            fails.push(format!("{path} {days} days"));
        } else if days < warn {
            warns.push(format!("{path} {days} days"));
        }
    }
    let renew = "run: sudo fort up --rotate <key> (design/11 §3.4)";
    if !unreadable.is_empty() {
        let fix = if r.root { "run: fort up" } else { AS_ROOT };
        return Ok(D10.fail(format!("{} cannot be read", named(&unreadable)), fix));
    }
    if !fails.is_empty() {
        return Ok(D10.fail(format!("expiring: {}", fails.join(", ")), renew));
    }
    if !warns.is_empty() {
        return Ok(D10.warn(format!("expiring soon: {}", warns.join(", ")), renew));
    }
    Ok(D10.ok(format!(
        "{} certificates; the soonest expires in {} days",
        CERTS.len(),
        soonest.unwrap_or_default()
    )))
}

/// D11: docker0's address on the host = `install.json` = `gateway.toml`'s `host_gateway_ip` =
/// `fortd.toml`'s `openshell.docker0_ip` and relay bind.
pub fn d11(r: &Run<'_>) -> Result<Check, String> {
    let record = r.record()?;
    let cfg = r.cfg.as_ref().map_err(Clone::clone)?;
    let live = gather(r.ctx.sys)
        .docker0_ip
        .map_err(|e| format!("docker0: {e}"))?;
    let gateway_path = r.ctx.layout.path(GATEWAY_TOML);
    let Ok(text) = std::fs::read_to_string(&gateway_path) else {
        let fix = if r.root { "run: fort up" } else { AS_ROOT };
        return Ok(D11.fail(format!("{GATEWAY_TOML} cannot be read"), fix));
    };
    let gateway = text
        .parse::<toml::Table>()
        .ok()
        .and_then(|t| {
            t.get("openshell")?
                .get("drivers")?
                .get("docker")?
                .get("host_gateway_ip")?
                .as_str()?
                .parse::<Ipv4Addr>()
                .ok()
        })
        .ok_or_else(|| format!("{GATEWAY_TOML} has no host_gateway_ip"))?;
    let relay = match cfg.relay.parsed_bind() {
        Some(RelayBind::Interface { .. }) => None,
        Some(RelayBind::Addr(a)) => Some(*a.ip()),
        None => return Err("fortd.toml relay.bind is not valid".to_owned()),
    };
    let mut wrong = vec![];
    if record.docker0_ip.parse::<Ipv4Addr>().ok() != Some(live) {
        wrong.push(format!("install.json {}", shown(&record.docker0_ip)));
    }
    if gateway != live {
        wrong.push(format!("{GATEWAY_TOML} {gateway}"));
    }
    if cfg.openshell.docker0_ip.parse::<Ipv4Addr>().ok() != Some(live) {
        wrong.push(format!("fortd.toml {}", shown(&cfg.openshell.docker0_ip)));
    }
    if let Some(ip) = relay.filter(|ip| *ip != live) {
        wrong.push(format!("relay.bind {ip}"));
    }
    if wrong.is_empty() {
        Ok(D11.ok(format!("docker0 {live} everywhere")))
    } else {
        Ok(D11.fail(
            format!("docker0 is {live}; {}", wrong.join(", ")),
            "run: fort up",
        ))
    }
}

/// `/etc/openshell/gateway.toml`.
const GATEWAY_TOML: &str = "/etc/openshell/gateway.toml";

/// The first [`NAMED`] paths and how many more.
fn named(paths: &[&str]) -> String {
    let shown = paths
        .iter()
        .take(NAMED)
        .copied()
        .collect::<Vec<_>>()
        .join(", ");
    match paths.len().saturating_sub(NAMED) {
        0 => shown,
        more => format!("{shown} and {more} more"),
    }
}

/// A version or address as reported, `none` when empty.
fn shown(s: &str) -> &str {
    if s.is_empty() { "none" } else { s }
}
