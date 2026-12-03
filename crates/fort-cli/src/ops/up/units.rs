//! S16 (the firewall, design/11 §3.9) and S17 (the units, §3.7). The live rules converge without
//! a gap: an inactive `fort-firewall` is started; an active one whose rules changed (in this run
//! or a failed earlier one) gets `nft -f`, which replaces `table inet fort` in one transaction.
//! `restart` is never used, because its `ExecStop` deletes the table first.

use std::collections::BTreeMap;
use std::fs;
use std::fs::DirBuilder;
use std::os::unix::fs::PermissionsExt as _;
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_config::install_record::{FirewallMode, InstallRecord};
use sha2::{Digest, Sha256};

use super::super::fsops::{
    Change, FIREWALL_UNIT, FORTD_UNIT, GATEWAY_UNIT, Group, HostIds, PathSpec, Planned, RENDERED,
    TIME_WAIT_DROPIN, UNITS, User, plan_file, write_file,
};
use super::super::keys::{Backup, Layout, hex, io_err};
use super::super::render_files::{
    FORT_FIREWALL_SERVICE, OPENSHELL_GATEWAY_SERVICE, firewall_nft, fortd_service,
};
use super::super::sys::{Cmd, Sys, SysError, bin, must};
use super::pending::{DOCKER_PACKAGES, Flag, Pending, TIME_WAIT_UNITS};
use super::{Step, StepReport, UpError};

/// `--firewall none`: the unit stays installed over a table it only deletes (D9).
pub(crate) const NO_FIREWALL: &str = "\
# Managed by `fort up`: --firewall none (design/11 §3.9). No Fort host rules.
table inet fort
delete table inet fort
";
const NFT_PATH: &str = "/etc/fort/firewall.nft";
const FIREWALL: &str = "fort-firewall.service";
const START_DEADLINE: Duration = Duration::from_mins(2);
/// `systemd-time-wait-sync` otherwise waits without limit (design/11 §3.7.2).
const TIME_WAIT_CONF: &str = "[Service]\nTimeoutStartSec=180\n";
const TIME_WAIT_DEADLINE: Duration = Duration::from_secs(200);

/// What S16–S17 add to `install.json`.
#[derive(Debug, Default)]
pub(crate) struct UnitsOut {
    pub(crate) reports: Vec<StepReport>,
    pub(crate) hashes: BTreeMap<String, String>,
    pub(crate) time_wait: Option<String>,
}

fn spec(table: &'static [PathSpec], path: &str) -> Result<&'static PathSpec, UpError> {
    table
        .iter()
        .find(|s| s.path == path)
        .ok_or_else(|| UpError::Unresolved(format!("{path} spec")))
}

fn note(what: String, change: Change) -> Planned {
    Planned {
        path: what,
        change,
        user: User::Root,
        group: Group::Root,
        mode: 0,
    }
}

fn systemctl(sys: &dyn Sys, args: &[&str]) -> Result<(), UpError> {
    must(
        sys,
        &Cmd::with_deadline(bin::SYSTEMCTL, args, START_DEADLINE),
    )?;
    Ok(())
}

/// `systemctl is-active <unit>` prints `active`.
pub(crate) fn active(sys: &dyn Sys, unit: &str) -> Result<bool, UpError> {
    let out = sys.run(&Cmd::read(bin::SYSTEMCTL, &["is-active", unit]))?;
    Ok(out.stdout.trim() == "active")
}

/// The rules for `mode` on `cfg`'s subnet.
fn rules(mode: FirewallMode, cfg: &DaemonConfig) -> Result<String, UpError> {
    match mode {
        FirewallMode::None => Ok(NO_FIREWALL.to_owned()),
        FirewallMode::Nftables => {
            firewall_nft(&cfg.toolhost).map_err(|e| UpError::Failed(format!("firewall: {e}")))
        }
    }
}

/// One file of S16–S17: plan, or (with `apply`) set `flag` first, then write.
struct Writer<'a> {
    layout: &'a Layout,
    ids: Option<&'a HostIds>,
    backup: Option<&'a Backup<'a>>,
    hashes: BTreeMap<String, String>,
}

impl Writer<'_> {
    /// Plans `s`; when it changes, `flags` are owed (saved before the write, or only marked
    /// in a dry run), then the file is written.
    fn file(
        &mut self,
        s: &PathSpec,
        bytes: &[u8],
        flags: &[Flag],
        pending: &mut Pending,
    ) -> Result<Planned, UpError> {
        let plan = plan_file(self.layout, s, bytes, false, self.ids)?;
        self.hashes.insert(
            s.path.to_owned(),
            format!("sha256:{}", hex(&Sha256::digest(bytes))),
        );
        let changes = matches!(plan.change, Change::Create | Change::Update { .. });
        let (Some(backup), Some(ids)) = (self.backup, self.ids) else {
            if changes {
                for f in flags {
                    pending.mark(*f);
                }
            }
            return Ok(plan);
        };
        if changes {
            for f in flags {
                pending.set(*f, self.layout, ids)?;
            }
        }
        if let Some(dir) = self.layout.path(s.path).parent().filter(|d| !d.exists()) {
            DirBuilder::new()
                .recursive(true)
                .create(dir)
                .map_err(io_err(dir))?;
            // Set outright: `DirBuilder::mode` is narrowed by the umask.
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).map_err(io_err(dir))?;
        }
        write_file(backup, self.layout, s, bytes, ids)?;
        Ok(plan)
    }
}

/// S16–S17. Without `backup` (a dry run) nothing is written and only reads run.
#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "the two steps' inputs and order, read top to bottom"
)]
pub(crate) fn units(
    sys: &dyn Sys,
    layout: &Layout,
    mode: FirewallMode,
    cfg: &DaemonConfig,
    ids: Option<&HostIds>,
    backup: Option<&Backup<'_>>,
    pending: &mut Pending,
    prior: Option<&InstallRecord>,
) -> Result<UnitsOut, UpError> {
    let apply = backup.is_some();
    let mut w = Writer {
        layout,
        ids,
        backup,
        hashes: BTreeMap::new(),
    };
    let nft = rules(mode, cfg)?;
    let reload = [Flag::DaemonReload];
    let mut s16 = vec![w.file(
        spec(RENDERED, NFT_PATH)?,
        nft.as_bytes(),
        &[Flag::ApplyFirewall],
        pending,
    )?];
    let unit = FORT_FIREWALL_SERVICE.as_bytes();
    s16.push(w.file(spec(UNITS, FIREWALL_UNIT)?, unit, &reload, pending)?);
    if let Some(ids) = ids.filter(|_| apply) {
        reload_if_owed(sys, layout, ids, pending)?;
        converge_firewall(sys, layout, ids, pending)?;
    } else {
        s16.extend(plan_reload(pending));
        let path = layout.path(NFT_PATH).to_string_lossy().into_owned();
        match firewall_action(active(sys, FIREWALL)?, pending.apply_firewall) {
            Some(FwAction::Start) => s16.push(note(format!("start {FIREWALL}"), Change::Create)),
            Some(FwAction::Reload) => {
                s16.push(note(
                    format!("nft -f {path}"),
                    Change::Update { diff: None },
                ));
            }
            None => {}
        }
    }

    let mut s17 = vec![
        w.file(
            spec(UNITS, FORTD_UNIT)?,
            fortd_service(cfg).as_bytes(),
            &[Flag::DaemonReload, Flag::RestartFortd],
            pending,
        )?,
        w.file(
            spec(UNITS, GATEWAY_UNIT)?,
            OPENSHELL_GATEWAY_SERVICE.as_bytes(),
            &[Flag::DaemonReload, Flag::RestartGateway],
            pending,
        )?,
    ];
    let time_wait = time_wait_unit(sys)?;
    if time_wait.as_deref() == Some("systemd-time-wait-sync.service") {
        s17.push(w.file(
            spec(UNITS, TIME_WAIT_DROPIN)?,
            TIME_WAIT_CONF.as_bytes(),
            &reload,
            pending,
        )?);
    }
    if let Some(ids) = ids.filter(|_| apply) {
        reload_if_owed(sys, layout, ids, pending)?;
    } else {
        s17.extend(plan_reload(pending));
    }
    let mut enable = vec![FIREWALL, "fortd.service", "openshell-gateway.service"];
    enable.extend(time_wait.as_deref());
    let mut fort_wait = false;
    for u in enable {
        let out = sys.run(&Cmd::read(bin::SYSTEMCTL, &["is-enabled", u]))?;
        let change = if out.stdout.trim() == "enabled" {
            Change::Skip
        } else {
            if let Some(ids) = ids.filter(|_| apply) {
                // A wait unit Fort enables is Fort's; that is saved before the enable, so a
                // failed run cannot lose it.
                if Some(u) == time_wait.as_deref() {
                    pending.own_wait(u, layout, ids)?;
                }
                systemctl(sys, &["enable", u])?;
            }
            Change::Create
        };
        fort_wait |= Some(u) == time_wait.as_deref() && change == Change::Create;
        s17.push(note(format!("enable {u}"), change));
    }
    // Enabling acts only at the next boot: until an install has completed (a record with
    // rendered hashes), an inactive wait unit is started now; later runs leave it to the boot.
    let completed = prior.is_some_and(|r| !r.rendered.is_empty());
    let start_wait = match time_wait.as_deref() {
        Some(u) if !completed => !active(sys, u)?,
        _ => false,
    };
    // Recorded only when it is Fort's: enabled by Fort now, or recorded by an earlier run.
    let recorded = prior.and_then(|r| r.time_wait_unit.as_deref());
    let ours = fort_wait
        || (recorded.is_some() && recorded == time_wait.as_deref())
        || pending.wait_unit() == time_wait.as_deref();
    if let (true, Some(u)) = (start_wait, time_wait.as_deref()) {
        if !apply {
            s17.push(note(format!("start {u}"), Change::Create));
        } else if !start_time_wait(sys, u)? {
            let warn = format!("{u}: the clock is not synchronized yet (warn)");
            s17.push(note(warn, Change::Skip));
        }
    }
    if time_wait.is_none() {
        s17.push(note(
            "time-sync wait unit: none found (warn)".into(),
            Change::Skip,
        ));
    }
    hold_docker(sys, layout, ids.filter(|_| apply), pending, &mut s17)?;
    Ok(UnitsOut {
        reports: vec![
            StepReport {
                step: Step::S16,
                items: s16,
            },
            StepReport {
                step: Step::S17,
                items: s17,
            },
        ],
        hashes: w.hashes,
        time_wait: time_wait.filter(|_| ours),
    })
}

/// `systemctl daemon-reload` when a unit changed in this run or a failed earlier one.
fn reload_if_owed(
    sys: &dyn Sys,
    layout: &Layout,
    ids: &HostIds,
    pending: &mut Pending,
) -> Result<(), UpError> {
    if pending.daemon_reload {
        systemctl(sys, &["daemon-reload"])?;
    }
    pending.clear(Flag::DaemonReload, layout, ids)
}

/// The live rules: start an inactive unit (its `ExecStart` loads the file), or load the file
/// into an active one that owes it. The syntax is checked first.
fn converge_firewall(
    sys: &dyn Sys,
    layout: &Layout,
    ids: &HostIds,
    pending: &mut Pending,
) -> Result<(), UpError> {
    let path = layout.path(NFT_PATH).to_string_lossy().into_owned();
    must(sys, &Cmd::read(bin::NFT, &["-c", "-f", &path]))?;
    match firewall_action(active(sys, FIREWALL)?, pending.apply_firewall) {
        Some(FwAction::Start) => systemctl(sys, &["start", FIREWALL])?,
        Some(FwAction::Reload) => {
            must(sys, &Cmd::read(bin::NFT, &["-f", &path]))?;
        }
        None => {}
    }
    pending.clear(Flag::ApplyFirewall, layout, ids)
}

/// What the live firewall needs: an inactive unit is started (its `ExecStart` loads the file);
/// an active one loads the file only when a reload is owed. The real run and `--dry-run` both
/// ask this.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FwAction {
    Start,
    Reload,
}

fn firewall_action(active: bool, reload_owed: bool) -> Option<FwAction> {
    if !active {
        Some(FwAction::Start)
    } else if reload_owed {
        Some(FwAction::Reload)
    } else {
        None
    }
}

/// `--dry-run`: the `daemon-reload` the real run issues here, and the flag as that run leaves it.
fn plan_reload(pending: &mut Pending) -> Option<Planned> {
    if !pending.daemon_reload {
        return None;
    }
    pending.daemon_reload = false;
    Some(note(
        "systemctl daemon-reload".into(),
        Change::Update { diff: None },
    ))
}

/// Starts the wait unit. Its own timeout expiring (no NTP yet) is a warning, as design/11
/// §3.7.2 says: the gateway starts after the bounded wait. Any other failure stops `up`.
fn start_time_wait(sys: &dyn Sys, unit: &str) -> Result<bool, UpError> {
    let cmd = Cmd::with_deadline(bin::SYSTEMCTL, &["start", unit], TIME_WAIT_DEADLINE);
    let out = sys.run(&cmd)?;
    if out.ok() {
        return Ok(true);
    }
    let result = must(
        sys,
        &Cmd::read(bin::SYSTEMCTL, &["show", "-p", "Result", "--value", unit]),
    )?;
    if result.stdout.trim() == "timeout" {
        return Ok(false);
    }
    Err(SysError::Failed {
        program: cmd.program,
        status: out.status,
        stderr_tail: out.stderr_tail(),
    }
    .into())
}

/// The time-sync wait unit of the NTP client in use: `chrony-wait` for chrony, else
/// `systemd-time-wait-sync` for systemd-timesyncd, else none.
fn time_wait_unit(sys: &dyn Sys) -> Result<Option<String>, UpError> {
    let names = TIME_WAIT_UNITS;
    let mut args = vec!["list-unit-files", "--no-legend", "--no-pager"];
    args.extend(names);
    let out = sys.run(&Cmd::read(bin::SYSTEMCTL, &args))?;
    let listed: Vec<&str> = out
        .stdout
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .collect();
    Ok(names
        .iter()
        .find(|n| listed.contains(n))
        .map(|n| (*n).to_owned()))
}

/// dpkg's selection states (`${db:Status-Want}`); `apt-mark hold` sets `hold`.
const WANTS: [&str; 5] = ["unknown", "install", "hold", "deinstall", "purge"];
/// dpkg's package states (`${db:Status-Status}`).
const STATUSES: [&str; 8] = [
    "not-installed",
    "config-files",
    "half-installed",
    "unpacked",
    "half-configured",
    "triggers-awaited",
    "triggers-pending",
    "installed",
];

/// The installed Docker packages, each with whether it is held, from `dpkg-query -W` output in
/// the form `<package> <Status-Want> <Status-Status>`. A line in any other form, or a selection
/// state or package state dpkg does not define (an empty one included), is an error, never "not
/// held" or "not installed". The holds
/// are read from dpkg, where `apt-mark` keeps them: `apt-mark showhold` would first rebuild
/// apt's whole package cache, which can pass a read's deadline on a cold host (SPA-642).
pub(crate) fn docker_holds(stdout: &str) -> Result<Vec<(String, bool)>, SysError> {
    let bad = || SysError::BadOutput {
        program: bin::DPKG_QUERY,
    };
    let mut out = Vec::new();
    for line in stdout.lines().filter(|l| !l.is_empty()) {
        let fields: Vec<&str> = line.split(' ').collect();
        let [package, want, status] = fields[..] else {
            return Err(bad());
        };
        if !DOCKER_PACKAGES.contains(&package)
            || !WANTS.contains(&want)
            || !STATUSES.contains(&status)
        {
            return Err(bad());
        }
        if status == "installed" {
            out.push((package.to_owned(), want == "hold"));
        }
    }
    Ok(out)
}

/// `apt-mark hold` on the installed Docker packages not held yet; Fort's holds are recorded in
/// `pending` first. With `ids` `None` (a dry run) nothing is held.
fn hold_docker(
    sys: &dyn Sys,
    layout: &Layout,
    ids: Option<&HostIds>,
    pending: &mut Pending,
    items: &mut Vec<Planned>,
) -> Result<(), UpError> {
    let mut args = vec![
        "-W",
        "-f=${Package} ${db:Status-Want} ${db:Status-Status}\\n",
    ];
    args.extend(DOCKER_PACKAGES);
    let out = sys.run(&Cmd::read(bin::DPKG_QUERY, &args))?;
    if !matches!(out.status, 0 | 1) {
        must(sys, &Cmd::read(bin::DPKG_QUERY, &args))?;
    }
    let mut hold = Vec::new();
    for (p, held) in docker_holds(&out.stdout)? {
        items.push(note(
            format!("hold {p}"),
            if held { Change::Skip } else { Change::Create },
        ));
        if !held {
            hold.push(p);
        }
    }
    if let (Some(ids), false) = (ids, hold.is_empty()) {
        pending.hold(&hold, layout, ids)?;
        let mut a = vec!["hold"];
        a.extend(hold.iter().map(String::as_str));
        must(sys, &Cmd::with_deadline(bin::APT_MARK, &a, START_DEADLINE))?;
    } else if ids.is_none() {
        // A dry run records what it would hold, in memory, as the real run records it.
        pending.mark_hold(&hold);
    }
    Ok(())
}

#[cfg(test)]
#[path = "units_tests.rs"]
mod tests;
