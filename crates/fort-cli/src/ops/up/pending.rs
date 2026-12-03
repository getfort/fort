//! `/var/lib/fort/up.pending`: the applies a run still owes. A step that changes what a service
//! or the firewall runs on sets its flag and saves the file **before** the change lands; the
//! apply clears it only after it succeeded; S24 removes the file. A run that fails in between
//! leaves the flag, so the next run restarts or reloads even though every file is now identical.
//!
//! The file changes several times in one run, so it never goes through `Backup`: each save is
//! an atomic rename (`keys::rename_into`), and it holds no secret.

use std::fs;

use super::super::fsops::{HostIds, PENDING};
use super::super::keys::{Layout, io_err, read_existing, rename_into, sync_dir};
use super::UpError;

/// The applies owed.
#[allow(clippy::struct_excessive_bools, reason = "one flag per owed apply")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Pending {
    /// Restart `fortd` (S18).
    pub(crate) restart_fortd: bool,
    /// Restart the gateway (S19).
    pub(crate) restart_gateway: bool,
    /// Load `firewall.nft` into a running `fort-firewall` (S16).
    pub(crate) apply_firewall: bool,
    /// `systemctl daemon-reload` after a unit file changed (S16–S17).
    pub(crate) daemon_reload: bool,
    /// The Docker packages Fort holds, a bit per [`DOCKER_PACKAGES`], saved before `apt-mark
    /// hold` so a failed run cannot lose which holds are Fort's (design/11 §3.15).
    pub(crate) holds: u8,
    /// The time-sync wait unit Fort enabled, a bit per [`TIME_WAIT_UNITS`], saved before
    /// `systemctl enable` for the same reason.
    pub(crate) wait: u8,
    /// S23 has begun: the final record is not yet written (S24 clears this by removing the
    /// file), so the run counts as unfinished if a check stops it.
    pub(crate) record: bool,
}

/// The time-sync wait units, by NTP client (design/11 §3.7.2).
pub(crate) const TIME_WAIT_UNITS: [&str; 2] =
    ["chrony-wait.service", "systemd-time-wait-sync.service"];

/// The Docker packages `fort up` may hold: Docker's repository and Ubuntu's.
pub(crate) const DOCKER_PACKAGES: [&str; 4] =
    ["docker-ce", "containerd.io", "docker.io", "containerd"];

/// One flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flag {
    /// [`Pending::restart_fortd`].
    RestartFortd,
    /// [`Pending::restart_gateway`].
    RestartGateway,
    /// [`Pending::apply_firewall`].
    ApplyFirewall,
    /// [`Pending::daemon_reload`].
    DaemonReload,
    /// [`Pending::record`].
    Record,
}

impl Flag {
    fn word(self) -> &'static str {
        match self {
            Self::RestartFortd => "restart_fortd",
            Self::RestartGateway => "restart_gateway",
            Self::ApplyFirewall => "apply_firewall",
            Self::DaemonReload => "daemon_reload",
            Self::Record => "record",
        }
    }
}

const ALL: [Flag; 5] = [
    Flag::RestartFortd,
    Flag::RestartGateway,
    Flag::ApplyFirewall,
    Flag::DaemonReload,
    Flag::Record,
];

impl Pending {
    fn slot(&mut self, f: Flag) -> &mut bool {
        match f {
            Flag::RestartFortd => &mut self.restart_fortd,
            Flag::RestartGateway => &mut self.restart_gateway,
            Flag::ApplyFirewall => &mut self.apply_firewall,
            Flag::DaemonReload => &mut self.daemon_reload,
            Flag::Record => &mut self.record,
        }
    }

    /// Whether `f` is set.
    pub(crate) fn has(mut self, f: Flag) -> bool {
        *self.slot(f)
    }

    /// The file, or nothing owed when it is absent. A line this binary does not know refuses:
    /// a dropped flag would skip an apply (fail closed).
    pub(crate) fn load(layout: &Layout) -> Result<Self, UpError> {
        let path = layout.path(PENDING.path);
        let Some(bytes) = read_existing(&path)? else {
            return Ok(Self::default());
        };
        let bad = || {
            UpError::Failed(format!(
                "{}: unreadable; nothing was changed. Each line is restart_fortd, restart_gateway, \
                 apply_firewall, daemon_reload, record or `hold <docker package>`: correct it rather than \
                 remove it, which would drop what a failed run still owes",
                PENDING.path
            ))
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| bad())?;
        let mut p = Self::default();
        for line in text.lines().filter(|l| !l.is_empty()) {
            let held = line.strip_prefix("hold ");
            if let Some(i) = held.and_then(|h| DOCKER_PACKAGES.iter().position(|d| *d == h)) {
                p.holds |= 1 << i;
                continue;
            }
            let wait = line.strip_prefix("wait ");
            if let Some(i) = wait.and_then(|w| TIME_WAIT_UNITS.iter().position(|u| *u == w)) {
                p.wait |= 1 << i;
                continue;
            }
            let f = ALL.iter().find(|f| f.word() == line).ok_or_else(bad)?;
            *p.slot(*f) = true;
        }
        Ok(p)
    }

    /// Sets `f` and saves before the caller changes anything; nothing is written when it was
    /// already set.
    pub(crate) fn set(&mut self, f: Flag, layout: &Layout, ids: &HostIds) -> Result<(), UpError> {
        if self.has(f) {
            return Ok(());
        }
        *self.slot(f) = true;
        self.save(layout, ids)
    }

    /// Records that Fort holds `pkgs`, before it holds them.
    pub(crate) fn hold(
        &mut self,
        pkgs: &[String],
        layout: &Layout,
        ids: &HostIds,
    ) -> Result<(), UpError> {
        if !self.mark_hold(pkgs) {
            return Ok(());
        }
        self.save(layout, ids)
    }

    /// Marks `pkgs` as held in memory only (`--dry-run`); true if that changed anything.
    pub(crate) fn mark_hold(&mut self, pkgs: &[String]) -> bool {
        let before = self.holds;
        for (i, d) in DOCKER_PACKAGES.iter().enumerate() {
            if pkgs.iter().any(|p| p == d) {
                self.holds |= 1 << i;
            }
        }
        self.holds != before
    }

    /// Records that Fort enables the wait unit `unit`, before it enables it.
    pub(crate) fn own_wait(
        &mut self,
        unit: &str,
        layout: &Layout,
        ids: &HostIds,
    ) -> Result<(), UpError> {
        let Some(i) = TIME_WAIT_UNITS.iter().position(|u| *u == unit) else {
            return Ok(());
        };
        if self.wait & (1 << i) != 0 {
            return Ok(());
        }
        self.wait |= 1 << i;
        self.save(layout, ids)
    }

    /// The wait unit Fort enabled in a run that has not completed, if any.
    pub(crate) fn wait_unit(self) -> Option<&'static str> {
        TIME_WAIT_UNITS
            .iter()
            .enumerate()
            .find(|(i, _)| self.wait & (1 << i) != 0)
            .map(|(_, u)| *u)
    }

    /// The Docker packages Fort holds.
    pub(crate) fn holds(self) -> impl Iterator<Item = String> {
        let bits = self.holds;
        DOCKER_PACKAGES
            .iter()
            .enumerate()
            .filter(move |(i, _)| bits & (1 << i) != 0)
            .map(|(_, d)| (*d).to_owned())
    }

    /// Marks `f` in memory only (`--dry-run`).
    pub(crate) fn mark(&mut self, f: Flag) {
        *self.slot(f) = true;
    }

    /// Back to `before`, once a step found that it changed nothing after all.
    pub(crate) fn restore(
        &mut self,
        before: Self,
        layout: &Layout,
        ids: &HostIds,
    ) -> Result<(), UpError> {
        if *self == before {
            return Ok(());
        }
        *self = before;
        self.save(layout, ids)
    }

    /// Clears `f` after its apply succeeded.
    pub(crate) fn clear(&mut self, f: Flag, layout: &Layout, ids: &HostIds) -> Result<(), UpError> {
        if !self.has(f) {
            return Ok(());
        }
        *self.slot(f) = false;
        self.save(layout, ids)
    }

    /// Writes the file atomically, root:root 0600; with nothing owed it is removed.
    fn save(self, layout: &Layout, ids: &HostIds) -> Result<(), UpError> {
        if self == Self::default() {
            return remove(layout);
        }
        let flags = ALL
            .iter()
            .filter(|f| self.has(**f))
            .map(|f| f.word().to_owned());
        let holds = self.holds().map(|p| format!("hold {p}"));
        let wait = self.wait_unit().map(|u| format!("wait {u}"));
        let mut text = flags
            .chain(holds)
            .chain(wait)
            .collect::<Vec<_>>()
            .join("\n");
        text.push('\n');
        let owner = ids.of(PENDING.user, PENDING.group);
        Ok(rename_into(
            &layout.path(PENDING.path),
            text.as_bytes(),
            owner,
            PENDING.mode,
        )?)
    }
}

/// Removes the file (S24, or once nothing is owed).
pub(crate) fn remove(layout: &Layout) -> Result<(), UpError> {
    let path = layout.path(PENDING.path);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err(&path)(e).into()),
    }
    let dir = path
        .parent()
        .ok_or_else(|| UpError::Unresolved("pending file directory".into()))?;
    Ok(sync_dir(dir)?)
}

#[cfg(test)]
#[path = "pending_tests.rs"]
mod tests;
