//! S02: the install parameters. [`effective`] resolves the API address and the tools subnet once,
//! read-only, before S01 checks them; [`resolve`] then takes those values. A flag wins over the
//! recorded value (D10); a recorded subnet is revalidated, never silently renumbered.

use std::net::Ipv4Addr;
use std::path::PathBuf;

use fort_config::install_record::{FirewallMode, INSTALL_RECORD, InstallRecord, RecordedInputs};
use fort_config::toolhost::ToolhostConfig;

use super::super::fsops::HostIds;
use super::super::keys::{Ids, Layout, read_existing};
use super::super::prereq::Ipv4Net;
use super::super::prereq::{DockerNet, Effective, HostFacts, Resolved, Source};
use super::super::render_files::{ConsoleInputs, OidcInputs, SlackInputs};
use super::super::sys::{Sys, lookup_group, lookup_user};
use super::{UpError, UpOptions};
use crate::cmd::ops::Firewall;

/// What S03–S04 and the record use.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Params {
    pub(crate) docker0_ip: Ipv4Addr,
    /// The host name for the certificates, and where it came from.
    pub(crate) hostname: super::hostname::Hostname,
    pub(crate) api_addr: (Ipv4Addr, Source),
    pub(crate) api_names: Vec<String>,
    pub(crate) tools_subnet: (Ipv4Net, Source),
    pub(crate) firewall: FirewallMode,
    pub(crate) oidc: Option<OidcInputs>,
    /// The Slack ids, when Slack is fully configured (set by `slack::resolve`).
    pub(crate) slack: Option<SlackInputs>,
    /// The token files to install this run.
    pub(crate) slack_sources: Option<(PathBuf, PathBuf)>,
    /// The step-up client id and secret (set by `step_up::resolve`, SPA-435).
    pub(crate) step_up: super::step_up::StepUp,
    /// `ledger.retention.max_age_days`: the flag, else the record (SPA-435).
    pub(crate) ledger_retention_days: Option<u32>,
    /// The console, when it is on (set by `console::resolve`).
    pub(crate) console: Option<ConsoleInputs>,
    /// Local accounts, when on (set by `local::resolve`, M25d).
    pub(crate) local: Option<super::local::LocalMode>,
    /// `--local-auth --no-console` deferred the administrator step (M25e).
    pub(crate) local_deferred: bool,
    pub(crate) record: Option<InstallRecord>,
    /// `None` until S03 has created the users.
    pub(crate) ids: Option<HostIds>,
}

/// `install.json`, if any. One that does not parse refuses: it is never silently overwritten.
pub(crate) fn load_record(layout: &Layout) -> Result<Option<InstallRecord>, UpError> {
    let Some(bytes) = read_existing(&layout.path(INSTALL_RECORD))? else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
        fort_config::install_record::InstallRecordError::Invalid("not UTF-8".into())
    })?;
    Ok(Some(InstallRecord::parse(&text)?))
}

fn resolved<T>(value: Option<(T, Source)>, conflict: Option<String>) -> Resolved<T> {
    Resolved { value, conflict }
}

fn api_addr(opts: &UpOptions, record: Option<&InstallRecord>, f: &HostFacts) -> Resolved<Ipv4Addr> {
    let recorded = match record.map(|r| (r.api_addr.parse(), &r.api_addr)) {
        // A flag replaces the recorded value (D10); otherwise a bad one is never skipped.
        Some((Err(_), raw)) if opts.api_addr.is_none() => {
            let why = format!("install.json records an invalid API address {raw:?}");
            return resolved(None, Some(why));
        }
        Some((Ok(a), _)) => Some(a),
        _ => None,
    };
    let value = opts
        .api_addr
        .map(|a| (a, Source::Flag))
        .or(recorded.map(|a| (a, Source::Recorded)))
        .or(f.default_iface_addr.map(|a| (a, Source::DefaultRoute)));
    let Some((a, _)) = value else {
        return resolved(
            None,
            Some("no default route with an IPv4 address; pass --api-addr".into()),
        );
    };
    let conflict = match &f.local_addrs {
        Err(e) => Some(format!("cannot read local addresses: {e}")),
        Ok(addrs) if a != Ipv4Addr::LOCALHOST && !addrs.iter().any(|(_, l)| *l == a) => {
            Some(format!("{a} is not a local address"))
        }
        Ok(_) => None,
    };
    resolved(value, conflict)
}

/// The first network or route in the collision set that `net` overlaps. The default route
/// and routes on the tools bridge itself never collide.
fn overlap(net: Ipv4Net, f: &HostFacts, cfg: &ToolhostConfig) -> Result<Option<String>, String> {
    let nets = f
        .networks
        .as_ref()
        .map_err(|e| format!("cannot read Docker networks: {e}"))?;
    let other = nets
        .iter()
        .filter(|n| n.name != cfg.network_name)
        .find(|n| n.subnets.iter().any(|s| s.overlaps(&net)));
    if let Some(n) = other {
        return Ok(Some(format!("network {}", n.name)));
    }
    let routes = f
        .routes
        .as_ref()
        .map_err(|e| format!("cannot read routes: {e}"))?;
    Ok(routes
        .iter()
        .filter(|r| !r.is_default() && r.iface != cfg.bridge_name)
        .find(|r| r.dest.overlaps(&net))
        .map(|r| format!("route {} via {}", r.dest, r.iface)))
}

fn tools_subnet(record: Option<&InstallRecord>, f: &HostFacts) -> Resolved<Ipv4Net> {
    let cfg = ToolhostConfig::default();
    let recorded = match record.map(|r| (Ipv4Net::parse(&r.tools_subnet), &r.tools_subnet)) {
        // Never renumbered: a recorded subnet that does not parse blocks.
        Some((None, raw)) => {
            let why = format!("install.json records an invalid tools subnet {raw:?}");
            return resolved(None, Some(why));
        }
        Some((net, _)) => net,
        None => None,
    };
    let nets = match &f.networks {
        Err(e) => {
            let why = format!("cannot read Docker networks: {e}");
            return resolved(recorded.map(|n| (n, Source::Recorded)), Some(why));
        }
        Ok(n) => n,
    };
    if let Some(ours) = nets.iter().find(|n| n.name == cfg.network_name) {
        let Some(net) = ours
            .subnets
            .first()
            .copied()
            .filter(|_| ours.managed_by_fort)
        else {
            return resolved(
                None,
                Some(format!(
                    "a {} network not made by Fort exists",
                    cfg.network_name
                )),
            );
        };
        let conflict = match (recorded, overlap(net, f, &cfg)) {
            (Some(r), _) if r != net => Some(format!(
                "{} has {net}, install.json records {r}",
                cfg.network_name
            )),
            (_, Err(e)) => Some(e),
            (_, Ok(hit)) => hit.map(|h| format!("tools subnet {net} overlaps {h}")),
        };
        return resolved(Some((net, Source::ExistingNetwork)), conflict);
    }
    if let Some(net) = recorded {
        let conflict = match overlap(net, f, &cfg) {
            Err(e) => Some(e),
            Ok(hit) => hit.map(|h| {
                format!("recorded tools subnet {net} now overlaps {h}; remove the overlap or override `subnet`")
            }),
        };
        return resolved(Some((net, Source::Recorded)), conflict);
    }
    first_free(f, nets, &cfg)
}

/// The first /24 of 172.30.0.0/15 that misses the collision set. With the routes unreadable,
/// the first one free of Docker networks is kept, flagged.
fn first_free(f: &HostFacts, nets: &[DockerNet], cfg: &ToolhostConfig) -> Resolved<Ipv4Net> {
    let candidates =
        (0..=1u8).flat_map(|b| (0..=255u8).map(move |c| Ipv4Addr::new(172, 30 + b, c, 0)));
    let mut routes_err = None;
    for addr in candidates.filter_map(|a| Ipv4Net::new(a, 24)) {
        match overlap(addr, f, cfg) {
            Ok(None) => return resolved(Some((addr, Source::Default)), None),
            Ok(Some(_)) => {}
            Err(e) => {
                let free = nets
                    .iter()
                    .all(|n| n.subnets.iter().all(|s| !s.overlaps(&addr)));
                if free {
                    return resolved(Some((addr, Source::Default)), Some(e));
                }
                routes_err = Some(e);
            }
        }
    }
    resolved(
        None,
        Some(routes_err.unwrap_or_else(|| "no free /24 in 172.30.0.0/15".into())),
    )
}

/// The API address and tools subnet, each resolved once (pure).
pub(crate) fn effective(
    opts: &UpOptions,
    record: Option<&InstallRecord>,
    f: &HostFacts,
) -> Effective {
    Effective {
        api_addr: api_addr(opts, record, f),
        tools_subnet: tools_subnet(record, f),
        console_listen: None,
        firewall: firewall_mode(opts, record),
    }
}

/// The firewall mode the flags ask for, else the recorded one, else the default (nftables).
fn firewall_mode(opts: &UpOptions, record: Option<&InstallRecord>) -> FirewallMode {
    match opts.firewall {
        Some(Firewall::Nftables) => FirewallMode::Nftables,
        Some(Firewall::None) => FirewallMode::None,
        None => record.map_or(FirewallMode::Nftables, |r| r.firewall),
    }
}

pub(super) fn recorded_oidc(inputs: Option<&RecordedInputs>) -> Option<OidcInputs> {
    inputs.and_then(|i| i.oidc.as_ref()).map(|o| OidcInputs {
        issuer: o.issuer.clone(),
        client_id: o.client_id.clone(),
        audience: o.audience.clone(),
        groups_claim: o.groups_claim.clone(),
    })
}

/// S02: the effective values (a missing one is `Unresolved`), docker0, and the flags or their
/// recorded values.
pub(crate) fn resolve(
    sys: &dyn Sys,
    opts: &UpOptions,
    record: Option<InstallRecord>,
    f: &HostFacts,
    eff: &Effective,
) -> Result<Params, UpError> {
    let unresolved = |what: &str| UpError::Unresolved(what.into());
    let inputs = record.as_ref().and_then(|r| r.inputs.as_ref());
    let firewall = firewall_mode(opts, record.as_ref());
    let api_names = if opts.api_names.is_empty() {
        inputs.map(|i| i.api_names.clone()).unwrap_or_default()
    } else {
        opts.api_names.clone()
    };
    // `fort-config`'s bounds for `ledger.retention.max_age_days`, checked here so a bad value is
    // refused before S03 changes anything (SPA-435).
    if let Some(d) = opts
        .ledger_retention_days
        .filter(|d| !matches!(d, 0 | 30..=36_500))
    {
        return Err(UpError::Usage(format!(
            "--ledger-retention-days {d}: give 0 (keep everything) or 30 to 36500"
        )));
    }
    if let Some(name) = api_names.iter().find(|n| n.contains('*')) {
        return Err(UpError::Failed(format!(
            "--api-name {name}: wildcard names are not allowed"
        )));
    }
    Ok(Params {
        hostname: super::hostname::resolve(sys)?,
        docker0_ip: *f
            .docker0_ip
            .as_ref()
            .map_err(|_| unresolved("docker0 address"))?,
        api_addr: eff
            .api_addr
            .value
            .ok_or_else(|| unresolved("API address"))?,
        tools_subnet: eff
            .tools_subnet
            .value
            .ok_or_else(|| unresolved("tools subnet"))?,
        api_names,
        firewall,
        oidc: opts.oidc.clone().or_else(|| recorded_oidc(inputs)),
        slack: None,
        slack_sources: None,
        step_up: super::step_up::StepUp::default(),
        ledger_retention_days: opts
            .ledger_retention_days
            .or_else(|| inputs.and_then(|i| i.ledger_retention_days)),
        console: None,
        local: None,
        local_deferred: false,
        ids: resolve_ids(sys)?,
        record,
    })
}

/// A user's uid with the gid of its namesake group, not its primary group: an existing account's
/// primary group may differ, and the ownership table names the group (SEC-005).
fn named(sys: &dyn Sys, name: &str) -> Result<Option<Ids>, UpError> {
    let (Some(user), Some(gid)) = (lookup_user(sys, name)?, lookup_group(sys, name)?) else {
        return Ok(None);
    };
    Ok(Some(Ids { uid: user.uid, gid }))
}

/// The ids of `root`, `fort`, `openshell` and `fort-icp`; `None` while any is missing.
pub(crate) fn resolve_ids(sys: &dyn Sys) -> Result<Option<HostIds>, UpError> {
    let (Some(root), Some(fort), Some(openshell), Some(icp)) = (
        named(sys, "root")?,
        named(sys, "fort")?,
        named(sys, "openshell")?,
        lookup_group(sys, "fort-icp")?,
    ) else {
        return Ok(None);
    };
    Ok(Some(HostIds {
        root,
        fort,
        openshell,
        fort_icp_gid: icp,
    }))
}

#[cfg(test)]
#[path = "params_tests.rs"]
mod tests;
