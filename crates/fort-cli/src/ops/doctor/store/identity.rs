//! D17: at least one global admin (RBAC-007), fortd's authorisation set (RBAC-012), the
//! bootstrap token's age, OIDC discovery and Slack (owner decision Q3).

use std::time::Duration;

use fort_core::OrgId;
use fort_store::StoreError;

use super::{Part, combine};
use crate::ops::doctor::fortd::METRICS_ARGS;
use crate::ops::doctor::ids::D17;
use crate::ops::doctor::{Check, Level, Run};
use crate::ops::sys::{Cmd, bin};

/// The bootstrap token's description (`fort_authn::bootstrap::DESCRIPTION`).
const BOOTSTRAP: &str = fort_authn::bootstrap::DESCRIPTION;
/// A bootstrap token older than this warns: move to OIDC.
const TOKEN_AGE: Duration = Duration::from_hours(30 * 24);
/// `auth.last_admin_group_seen_within` when `fortd.toml` cannot be read.
const GROUP_SEEN: Duration = Duration::from_hours(30 * 24);
/// The gauge fortd sets while its last authorisation rebuild failed (design/06 §3.16).
const AUTHZ: &str = "fort_degraded{reason=\"authz_rebuild\"}";

/// D17: identity health.
pub fn d17(r: &Run<'_>) -> Result<Check, String> {
    let mut parts = vec![admins(r), authz(r)];
    match r.api() {
        Ok(api) => {
            parts.push(match r.block_on(api.tokens()) {
                Ok(tokens) => bootstrap_token(r, &tokens),
                Err(e) => Part::new(Level::Fail, format!("tokens cannot be listed: {e}"), ""),
            });
            match r.block_on(api.auth_config()) {
                Ok(cfg) => parts.extend(cfg.issuers.iter().map(|i| oidc(r, &i.name, &i.issuer))),
                Err(e) => parts.push(Part::new(
                    Level::Fail,
                    format!("auth config cannot be read: {e}"),
                    "",
                )),
            }
        }
        Err(e) => parts.push(Part::new(Level::Fail, e, "run as root, or `fort login`")),
    }
    parts.push(slack(r));
    Ok(combine(D17, &parts))
}

/// Enabled principals bound to `admin @ global`, directly or through a group seen recently.
fn admins(r: &Run<'_>) -> Part {
    let unavailable = |why: &str| {
        Part::new(
            Level::Fail,
            format!("identity store not available ({why})"),
            "run as root or as a member of group fort",
        )
    };
    let store = match r.store() {
        Ok(s) => s,
        Err(e) => return unavailable(&e),
    };
    let Some(identity) = store.identity.as_ref() else {
        return unavailable("not readable by this release");
    };
    let within = r
        .cfg
        .as_ref()
        .map_or(GROUP_SEEN, |c| c.auth.last_admin_group_seen_within.get());
    let seen_after = r.now.saturating_sub(within);
    match r.block_on(identity.admin_holders(&OrgId::default(), seen_after)) {
        Ok(h) => {
            let groups = h.groups.iter().filter(|(_, m)| !m.is_empty()).count();
            let n = h.principals.len() + groups;
            if n == 0 && r.flags.deferred_admin {
                // Only `fort up --local-auth --no-console`, whose next console run creates it.
                Part::new(
                    Level::Warn,
                    "no enabled global admin: the local administrator step is deferred",
                    "run `sudo fort up --local-auth` with the console to create the administrator",
                )
            } else if n == 0 {
                Part::new(
                    Level::Fail,
                    "no enabled global admin",
                    "bind admin @ global to an enabled principal (`fort admin bootstrap`)",
                )
            } else {
                Part::ok(format!(
                    "{} global admin principal(s), {groups} admin group(s) with members",
                    h.principals.len()
                ))
            }
        }
        Err(StoreError::NotImplemented) => unavailable("not implemented"),
        Err(e) => unavailable(&e.to_string()),
    }
}

/// fortd's authorisation set, from its metrics page: 1 (or NaN) fails, 0 is ok, a missing line
/// warns (an older fortd: an unknown state, as D20), an unreadable page or value fails.
fn authz(r: &Run<'_>) -> Part {
    let out = match crate::ops::sys::must(r.ctx.sys, &Cmd::read(bin::CURL, &METRICS_ARGS)) {
        Ok(out) => out,
        Err(e) => {
            return Part::new(
                Level::Fail,
                format!("fortd's metrics cannot be read: {e}"),
                "check that fortd runs and `[metrics]` is enabled",
            );
        }
    };
    match gauge(&out.stdout, AUTHZ) {
        None => Part::new(
            Level::Warn,
            "fortd does not report the authorisation state",
            "upgrade fortd; meanwhile read fortd's log for 'authorisation'",
        ),
        Some(Err(())) => Part::new(Level::Fail, "fortd's authorisation gauge is unreadable", ""),
        Some(Ok(v)) if v > 0.0 || v.is_nan() => Part::new(
            Level::Fail,
            "fortd's last authorisation rebuild failed: the previous set is active and handouts \
             are refused",
            "read fortd's log for 'authorisation'; once fixed, restart fortd or make any role or \
             binding change",
        ),
        Some(Ok(_)) => Part::ok("authorisation set current"),
    }
}

/// The value of the series named exactly `name` (the text before the last space), if any.
fn gauge(metrics: &str, name: &str) -> Option<Result<f64, ()>> {
    metrics
        .lines()
        .filter_map(|l| l.trim_end().rsplit_once(' '))
        .find(|(n, _)| *n == name)
        .map(|(_, v)| v.parse::<f64>().map_err(|_| ()))
}

/// The oldest unrevoked bootstrap token's age.
fn bootstrap_token(r: &Run<'_>, tokens: &[fort_proto::v1::TokenInfo]) -> Part {
    let now_s = r.now.as_millis() / 1000;
    let oldest = tokens
        .iter()
        .filter(|t| t.description == BOOTSTRAP && t.revoked_time.is_none())
        .filter_map(|t| t.created_time.as_ref().map(|c| c.seconds))
        .min();
    let Some(created) = oldest else {
        return Part::ok("no bootstrap token");
    };
    let age = Duration::from_secs(u64::try_from(now_s - created).unwrap_or(0));
    let days = age.as_secs() / 86_400;
    if age > TOKEN_AGE {
        Part::new(
            Level::Warn,
            format!("bootstrap token {days} days old"),
            "move to OIDC and revoke the bootstrap token",
        )
    } else {
        Part::ok(format!("bootstrap token {days} days old"))
    }
}

/// `<issuer>/.well-known/openid-configuration` answers 200.
fn oidc(r: &Run<'_>, name: &str, issuer: &str) -> Part {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let cmd = Cmd::read(
        bin::CURL,
        &[
            "--silent",
            "--output",
            "/dev/null",
            "--max-time",
            "5",
            "--write-out",
            "%{http_code}",
            &url,
        ],
    );
    match r.ctx.sys.run(&cmd) {
        Ok(out) if out.ok() && out.stdout.trim() == "200" => {
            Part::ok(format!("OIDC issuer {name} reachable"))
        }
        _ => Part::new(
            Level::Warn,
            format!("OIDC issuer {name}: discovery not reachable"),
            "check the issuer URL and the host's outbound HTTPS",
        ),
    }
}

/// Slack per owner decision Q3 (a): fortd does not report its connection yet.
fn slack(r: &Run<'_>) -> Part {
    match r.cfg.as_ref() {
        Ok(c) if !c.slack.enabled => Part::ok("Slack not configured"),
        Ok(_) => Part::new(
            Level::Warn,
            "fortd does not report Slack's connection yet",
            "check fortd's log for Slack",
        ),
        Err(e) => Part::new(Level::Warn, format!("Slack unknown: {e}"), ""),
    }
}
