//! fortd held down for a fortd-down window (ICP-006, ENF-020): a runtime drop-in whose
//! `ConditionPathExists=` never holds, so nothing starts fortd, not even the gateway's
//! `Wants=fortd.service` (design/11 §3.7.2), and whose `Restart=no` stops the unit's own
//! `Restart=always` from bringing a crashed fortd back. The drop-in applies on top of the
//! installed unit in `/etc`; a `--runtime` mask would not, since `/etc` takes precedence over
//! `/run`.

use std::path::Path;
use std::time::Duration;

use crate::util::{Context as _, Res, ensure};

const HOLD: &str = "/run/systemd/system/fortd.service.d/90-e2e-hold.conf";

/// The hold. The condition refuses every start job. It does not stop the automatic restart after
/// the crash: systemd does not check conditions again for a unit already in its restart back-off,
/// so with only the condition, `Restart=always` starts fortd 2 s after the SIGKILL and the unit is
/// never seen down (SPA-648). `Restart=no` leaves the crashed unit `failed`; [`release`] removes
/// the drop-in, which brings `Restart=always` back.
pub const HOLD_CONF: &str =
    "[Unit]\nConditionPathExists=/run/fort-e2e-never\n[Service]\nRestart=no\n";

/// The crash: SIGKILL, which fortd cannot handle. A plain `systemctl kill` sends SIGTERM, which
/// its graceful shutdown handles, so the window would follow a clean stop, not a crash.
///
/// Only the main process (`--kill-whom=main`), as a crash takes it. The default (`all`) also walks
/// the unit's `cgroup.threads`, and systemd 255 (Ubuntu 24.04) opens a pidfd for each thread id
/// there; on a 6.8 kernel that is EINVAL for any fortd thread still exiting, so `systemctl` fails
/// although the main process got its SIGKILL (SPA-648; systemd 256 no longer does this). The kill
/// still fails closed: `systemctl` refuses with no main process, and `abrupt_loss` must then see
/// the main process killed by signal 9.
pub const KILL: [&str; 4] = ["kill", "--kill-whom=main", "--signal=SIGKILL", "fortd"];

/// Whether `systemctl show fortd -p ExecMainCode -p ExecMainStatus` says the main process was
/// killed by signal 9 (`CLD_KILLED` or `CLD_DUMPED`, status 9): the abrupt loss the window needs.
pub fn abrupt_loss(show: &str) -> Res<()> {
    let field = |key: &str| {
        let prefix = format!("{key}=");
        show.lines().find_map(|l| l.strip_prefix(prefix.as_str()))
    };
    let (code, status) = (field("ExecMainCode"), field("ExecMainStatus"));
    ensure(
        matches!(code, Some("2" | "3")) && status == Some("9"),
        format!("fortd was not killed by SIGKILL (code {code:?}, status {status:?}): {show}"),
    )
}

/// Removes the hold (idempotent) and starts fortd.
pub fn release() -> Res<()> {
    let _ = std::fs::remove_file(HOLD);
    crate::util::stdout("systemctl", &["daemon-reload"])?;
    crate::util::stdout("systemctl", &["start", "fortd"]).map(drop)
}

/// fortd held down: a runtime drop-in `ConditionPathExists=` that never holds, so nothing (not
/// the gateway's `Wants=fortd.service`) starts it. Released on drop, a panic included.
pub struct FortdDown {
    done: bool,
}

impl FortdDown {
    /// Holds fortd, then crashes it (SIGKILL, checked), and checks the hold works.
    pub fn begin() -> Res<Self> {
        let dir = Path::new(HOLD).parent().ctx("hold dir")?;
        std::fs::create_dir_all(dir).ctx("hold dir")?;
        std::fs::write(HOLD, HOLD_CONF).ctx("hold")?;
        let guard = Self { done: false };
        crate::util::stdout("systemctl", &["daemon-reload"])?;
        crate::util::stdout("systemctl", &KILL)?;
        let dead = crate::util::wait_until(Duration::from_secs(30), "fortd to be down", || {
            let args = [
                "show",
                "fortd",
                "-p",
                "ActiveState",
                "-p",
                "ExecMainCode",
                "-p",
                "ExecMainStatus",
            ];
            let show = crate::util::stdout("systemctl", &args)?;
            let down = show.contains("ActiveState=inactive") || show.contains("ActiveState=failed");
            Ok(down.then_some(show))
        })?;
        abrupt_loss(&dead)?;
        crate::util::stdout("systemctl", &["reset-failed", "fortd"])?;
        crate::util::stdout("systemctl", &["stop", "fortd"])?;
        let paths = crate::util::stdout("systemctl", &["show", "fortd", "-p", "DropInPaths"])?;
        ensure(
            paths.contains(HOLD),
            format!("the hold is not loaded: {paths}"),
        )?;
        let _ = crate::util::run("systemctl", &["start", "fortd"]);
        let show = crate::util::stdout(
            "systemctl",
            &[
                "show",
                "fortd",
                "-p",
                "ActiveState",
                "-p",
                "ConditionResult",
            ],
        )?;
        ensure(
            show.contains("ActiveState=inactive") && show.contains("ConditionResult=no"),
            format!("fortd is not held down: {show}"),
        )?;
        Ok(guard)
    }

    /// Releases the hold and starts fortd.
    pub fn end(mut self) -> Res<()> {
        self.done = true;
        release()
    }
}

impl Drop for FortdDown {
    fn drop(&mut self) {
        if !self.done {
            let _ = release();
        }
    }
}
