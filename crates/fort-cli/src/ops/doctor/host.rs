//! Host checks through `Sys`: D01, D04, D05, D08, D18, D21.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use super::ids::{D01, D04, D05, D08, D18, D21};
use super::{Check, Run, journal};
use crate::ops::prereq::{CheckId, Listener, Outcome, check_all, gather_with, parse_listeners};
use crate::ops::sys::{Cmd, FORT_PORTS, Sys, bin, listeners, must};
use crate::ops::up::{UpOptions, active, effective};

/// The units `fort up` installs (design/11 §3.7), in start order.
const UNITS: [&str; 3] = [
    "fort-firewall.service",
    "fortd.service",
    "openshell-gateway.service",
];

/// `journalctl`'s line for each automatic restart.
const RESTART_LINE: &str = "Scheduled restart job";

/// More restarts than this in the last hour warn (design/11 §3.6 D04).
const MAX_RESTARTS: usize = 3;

/// The flag OPS-002 requires in the gateway's environment.
const TELEMETRY_OFF: &str = "OPENSHELL_TELEMETRY_ENABLED=false";

/// D01: §3.1's checks re-run, with the recorded values winning. A check overridden at install
/// (OPS-005) that still fails is a warning, not a failure.
pub fn d01(r: &Run<'_>) -> Result<Check, String> {
    // One value for the console's address, the enabled `[console]` of the running `fortd.toml`:
    // the port `ss` collects and what the ports check judges are the same.
    let console = r
        .cfg
        .as_ref()
        .ok()
        .filter(|c| c.console.enabled)
        .map(|c| c.console.listen);
    let facts = gather_with(r.ctx.sys, console.map(|a| a.port()));
    let record = r.record.as_ref().ok();
    let mut eff = effective(&UpOptions::default(), record, &facts);
    eff.console_listen = console;
    let overridden =
        |id: CheckId| record.is_some_and(|rec| rec.overrides.iter().any(|o| o == id.as_str()));
    let (mut fails, mut warns) = (vec![], vec![]);
    for c in check_all(&facts, &eff) {
        match c.outcome {
            Outcome::Pass => {}
            Outcome::Fail(why) if overridden(c.id) => {
                warns.push(format!("{}: {why} (overridden)", c.id.as_str()));
            }
            Outcome::Fail(why) => fails.push(format!("{}: {why}", c.id.as_str())),
            Outcome::Warn(why) => warns.push(format!("{}: {why}", c.id.as_str())),
        }
    }
    let fix = "see design/11 §3.1 for each check";
    Ok(if !fails.is_empty() {
        D01.fail(fails.join("; "), fix)
    } else if !warns.is_empty() {
        D01.warn(warns.join("; "), fix)
    } else {
        D01.ok(format!("{} checks passed", CheckId::ALL.len()))
    })
}

/// D04: every unit active; as root, also at most three restarts each in the last hour.
pub fn d04(r: &Run<'_>) -> Result<Check, String> {
    let sys = r.ctx.sys;
    let mut inactive = vec![];
    for u in UNITS {
        if !active(sys, u).map_err(|e| e.to_string())? {
            inactive.push(u);
        }
    }
    if !inactive.is_empty() {
        return Ok(D04.fail(
            format!("not active: {}", inactive.join(", ")),
            "run: sudo systemctl start <unit>, then sudo journalctl -u <unit>",
        ));
    }
    if !r.root {
        return Ok(D04.ok("3 units active (partial: restart counts need root)"));
    }
    let mut restarting = vec![];
    for u in UNITS {
        let args = journal::query(u, RESTART_LINE);
        let text = journal::lines(sys, &args, &[RESTART_LINE], &format!("{u}'s journal"))?;
        let n = text.lines().filter(|l| l.contains(RESTART_LINE)).count();
        if n > MAX_RESTARTS {
            restarting.push(format!("{u} restarted {n} times"));
        }
    }
    Ok(if restarting.is_empty() {
        D04.ok("3 units active, none restarting")
    } else {
        D04.warn(
            format!("{} in the last hour", restarting.join(", ")),
            "run: sudo journalctl -u <unit> --since -1h",
        )
    })
}

/// D05: exactly design/11 §A's listeners, the console's when it is enabled (design/17 §2.3),
/// and fortd's sockets; nothing on a wildcard address (ARC-007). The console's port is listed
/// whenever `fortd.toml` can be read, so a stray listener there fails while it is disabled.
pub fn d05(r: &Run<'_>) -> Result<Check, String> {
    let rec = r.record()?;
    let api: Ipv4Addr = rec
        .api_addr
        .parse()
        .map_err(|_| "install.json's api_addr is not an IPv4 address".to_owned())?;
    let docker0: Ipv4Addr = rec
        .docker0_ip
        .parse()
        .map_err(|_| "install.json's docker0_ip is not an IPv4 address".to_owned())?;
    let lo = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut want = vec![
        (7443, IpAddr::V4(api)),
        (7444, lo),
        (7417, lo),
        (7449, lo),
        (7450, IpAddr::V4(docker0)),
        (17670, lo),
        (17671, lo),
        (17672, lo),
    ];
    let console = r.cfg.as_ref().ok().map(|c| &c.console);
    let served = console
        .filter(|c| c.enabled)
        .map(|c| (c.listen.port(), c.listen.ip().to_canonical()));
    want.extend(served);
    let mut found = listeners(r.ctx.sys).map_err(|e| e.to_string())?;
    if let Some(c) = console {
        found.extend(port_listeners(r.ctx.sys, c.listen.port())?);
    }
    if let Some(why) = compare(&found, &want) {
        return Ok(D05.fail(why, "run: sudo ss -ltnp, then sudo fort up"));
    }
    // A path on disk is not a listener (a regular file, or a socket its process left behind):
    // each must be listening, by `ss -Hlx`.
    let sockets = sockets(r);
    let listening = unix_listeners(r, &sockets)?;
    let absent: Vec<&str> = sockets
        .iter()
        .filter(|s| !listening.contains(s))
        .map(String::as_str)
        .collect();
    if !absent.is_empty() {
        return Ok(D05.fail(
            format!("not listening: {}", absent.join(" ")),
            "run: sudo systemctl restart fortd.service",
        ));
    }
    let console = served.map_or_else(String::new, |(port, ip)| format!(" {port}@{ip} console"));
    Ok(D05.ok(format!(
        "7443@{api} 7444,7417,7449,17670-17672@127.0.0.1 7450@{docker0}{console}; {} sockets",
        sockets.len()
    )))
}

/// The listeners on `port` when `listeners` does not already cover it (the console's port is
/// not one of §3.1's Fort ports), by its own `ss -Hltnp` filter.
fn port_listeners(sys: &dyn Sys, port: u16) -> Result<Vec<Listener>, String> {
    if FORT_PORTS.contains(&port) {
        return Ok(vec![]);
    }
    let filter = format!("( sport = :{port} )");
    let out = must(sys, &Cmd::read(bin::SS, &["-Hltnp", &filter])).map_err(|e| e.to_string())?;
    let all =
        parse_listeners(&out.stdout).ok_or_else(|| "ss printed unreadable listeners".to_owned())?;
    Ok(all.into_iter().filter(|l| l.port == port).collect())
}

/// Why `found` is not exactly `want`, or `None` when it is. Addresses compare in canonical
/// form, so an IPv4-mapped IPv6 listener matches its IPv4 entry and a native IPv6 one only an
/// IPv6 entry.
fn compare(found: &[Listener], want: &[(u16, IpAddr)]) -> Option<String> {
    if let Some(l) = found
        .iter()
        .find(|l| l.addr.to_canonical().is_unspecified())
    {
        return Some(format!("port {} listens on {} (ARC-007)", l.port, l.addr));
    }
    let stray: Vec<String> = found
        .iter()
        .filter(|l| !want.contains(&(l.port, l.addr.to_canonical())))
        .map(|l| format!("{}:{}", l.addr, l.port))
        .collect();
    if !stray.is_empty() {
        return Some(format!("unexpected listeners: {}", stray.join(" ")));
    }
    let missing: Vec<String> = want
        .iter()
        .filter(|(port, addr)| {
            !found
                .iter()
                .any(|l| l.port == *port && l.addr.to_canonical() == *addr)
        })
        .map(|(port, addr)| format!("{}", SocketAddr::new(*addr, *port)))
        .collect();
    (!missing.is_empty()).then(|| format!("not listening: {}", missing.join(" ")))
}

/// The interceptor's two sockets and the admin socket, as `fortd.toml` names them.
/// The paths of the listening Unix sockets among `wanted` (`ss -Hlx`: one line each, the path a
/// field). Only the lines that name one of them are read: a host has any number of others.
fn unix_listeners(r: &Run<'_>, wanted: &[String]) -> Result<Vec<String>, String> {
    let needles: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let cmd = Cmd::read(bin::SS, &UNIX_LISTENERS_ARGS).keeping(&needles);
    let out = must(r.ctx.sys, &cmd).map_err(|e| e.to_string())?;
    Ok(out
        .stdout
        .lines()
        .flat_map(str::split_whitespace)
        .filter(|f| f.starts_with('/'))
        .map(str::to_owned)
        .collect())
}

/// `ss` arguments listing listening Unix sockets without a header.
pub const UNIX_LISTENERS_ARGS: [&str; 1] = ["-Hlx"];

fn sockets(r: &Run<'_>) -> Vec<String> {
    match &r.cfg {
        Ok(cfg) => [
            &cfg.interceptor.socket,
            &cfg.interceptor.audit_socket,
            &cfg.api.admin_socket,
        ]
        .iter()
        .map(|p| p.display().to_string())
        .collect(),
        Err(_) => [
            "/run/fort/icp/validate.sock",
            "/run/fort/icp/audit.sock",
            "/run/fort/admin.sock",
        ]
        .map(str::to_owned)
        .to_vec(),
    }
}

/// D08 (r): the running gateway's environment has telemetry off (OPS-002).
pub fn d08(r: &Run<'_>) -> Result<Check, String> {
    if !r.root {
        return Ok(D08.skip_not_root());
    }
    let sys = r.ctx.sys;
    let args = ["show", "-p", "MainPID", "--value", UNITS[2]];
    let out = must(sys, &Cmd::read(bin::SYSTEMCTL, &args)).map_err(|e| e.to_string())?;
    let pid: u32 = out
        .stdout
        .trim()
        .parse()
        .map_err(|_| "systemctl printed an unreadable MainPID".to_owned())?;
    if pid == 0 {
        return Ok(D08.fail(
            "the gateway is not running",
            "run: sudo systemctl start openshell-gateway.service",
        ));
    }
    let environ = sys
        .read_host(&format!("/proc/{pid}/environ"))
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "the gateway's environment cannot be read".to_owned())?;
    Ok(if environ.split('\0').any(|v| v == TELEMETRY_OFF) {
        D08.ok(TELEMETRY_OFF)
    } else {
        D08.fail(
            format!("the gateway runs without {TELEMETRY_OFF} (OPS-002)"),
            "run: sudo fort up, then sudo systemctl restart openshell-gateway.service",
        )
    })
}

/// D18: the clock is synchronised, and not by systemd-timesyncd (M0 finding 12).
pub fn d18(r: &Run<'_>) -> Result<Check, String> {
    let sys = r.ctx.sys;
    let args = ["show", "-p", "NTPSynchronized", "--value"];
    let synced = must(sys, &Cmd::read(bin::TIMEDATECTL, &args))
        .map(|o| o.stdout.trim() == "yes")
        .map_err(|e| e.to_string())?;
    if !synced {
        return Ok(D18.warn(
            "the clock is not synchronised; step-ups may fail",
            "enable an NTP client such as chrony",
        ));
    }
    if active(sys, "systemd-timesyncd.service").map_err(|e| e.to_string())? {
        return Ok(D18.warn(
            "synchronised by systemd-timesyncd, which steps the clock on a large offset",
            "install chrony, which slews the clock",
        ));
    }
    Ok(D18.ok("synchronised"))
}

/// D21: a Docker package `fort up` holds that has a pending upgrade.
pub fn d21(r: &Run<'_>) -> Result<Check, String> {
    let held = &r.record()?.held_packages;
    if held.is_empty() {
        return Ok(D21.ok("no held packages"));
    }
    // `--ignore-hold` simulates the held packages too; nothing is installed.
    let args = ["-s", "--ignore-hold", "upgrade"];
    // Only the held packages' `Inst` lines are read: a host can have thousands of other upgrades.
    let needles: Vec<String> = held.iter().map(|p| format!("Inst {p} ")).collect();
    let needles: Vec<&str> = needles.iter().map(String::as_str).collect();
    let cmd = Cmd::read(bin::APT_GET, &args).keeping(&needles);
    let out = must(r.ctx.sys, &cmd).map_err(|e| e.to_string())?;
    let pending: Vec<String> = held
        .iter()
        .filter_map(|p| {
            let line = out.stdout.lines().find(|l| {
                l.strip_prefix("Inst ")
                    .and_then(|rest| rest.split_whitespace().next())
                    .is_some_and(|name| name == p)
            })?;
            Some(if line.contains("-security") {
                format!("{p} (security)")
            } else {
                p.clone()
            })
        })
        .collect();
    Ok(if pending.is_empty() {
        D21.ok(format!("{} held packages up to date", held.len()))
    } else {
        D21.warn(
            format!("held packages with an upgrade: {}", pending.join(", ")),
            "review the release notes, then: sudo apt-mark unhold <pkg>; sudo apt-get install <pkg>; sudo fort up",
        )
    })
}
