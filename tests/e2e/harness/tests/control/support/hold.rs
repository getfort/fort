//! fortd held down (M18b's lesson): a runtime drop-in whose `ConditionPathExists=` never holds,
//! so nothing starts fortd, not even the gateway's `Wants=fortd.service`. The unit is in `/etc`,
//! so a `--runtime` mask would not apply. Released on drop, a panic included.

use std::path::Path;
use std::time::Duration;

use crate::util::{Context as _, Res, ensure, stdout};

const HOLD: &str = "/run/systemd/system/fortd.service.d/90-e2e-hold.conf";
/// The drop-in's text.
pub const HOLD_TEXT: &str = "[Unit]\nConditionPathExists=/run/fort-e2e-never\n";

/// Removes the hold (idempotent), clears the start limit and starts fortd.
pub fn release() -> Res<()> {
    let _ = std::fs::remove_file(HOLD);
    stdout("systemctl", &["daemon-reload"])?;
    let _ = stdout("systemctl", &["reset-failed", "fortd"]);
    stdout("systemctl", &["start", "fortd"]).map(drop)
}

/// fortd stopped and held.
pub struct FortdHold {
    done: bool,
}

impl FortdHold {
    /// Holds fortd, stops it (a clean stop: the ledger outbox drains), and checks the hold
    /// works: the drop-in is loaded, and a start leaves fortd inactive on its condition.
    pub fn begin() -> Res<Self> {
        std::fs::create_dir_all(Path::new(HOLD).parent().ctx("hold dir")?).ctx("hold dir")?;
        std::fs::write(HOLD, HOLD_TEXT).ctx("hold")?;
        let guard = Self { done: false };
        stdout("systemctl", &["daemon-reload"])?;
        stdout("systemctl", &["stop", "fortd"])?;
        let paths = stdout("systemctl", &["show", "fortd", "-p", "DropInPaths"])?;
        ensure(
            paths.contains(HOLD),
            format!("the hold is not loaded: {paths}"),
        )?;
        // Many holds and restarts in a run can reach the unit's start limit (`StartLimitBurst`),
        // which leaves it `failed` instead of held (run 14, after `ops_009`): clear the counter
        // so the probe start below is judged by the hold's condition only.
        stdout("systemctl", &["reset-failed", "fortd"]).map(drop)?;
        let _ = crate::util::run("systemctl", &["start", "fortd"]);
        let show = super::show("fortd", &["ActiveState", "ConditionResult"])?;
        let held = show.get("ActiveState").map(String::as_str) == Some("inactive")
            && show.get("ConditionResult").map(String::as_str) == Some("no");
        ensure(held, format!("fortd is not held down: {show:?}"))?;
        Ok(guard)
    }

    /// Releases the hold and waits for fortd to be active.
    pub fn end(mut self) -> Res<()> {
        self.done = true;
        release()?;
        super::wait_active("fortd", Duration::from_mins(2))
    }
}

impl Drop for FortdHold {
    fn drop(&mut self) {
        if !self.done {
            let _ = release();
        }
    }
}

/// Crashes fortd (`SIGKILL` to its main process: signalling the whole unit also tries its
/// auxiliary processes, and systemd answered `Invalid argument` to that on the first live run),
/// waits for systemd to bring it back (`Restart=always`, `RestartSec=2s`), then clears the start-limit counter (`StartLimitBurst=10` in 300 s).
pub fn fortd_kill() -> Res<()> {
    stdout(
        "systemctl",
        &["kill", "--kill-whom=main", "-s", "KILL", "fortd"],
    )?;
    std::thread::sleep(Duration::from_millis(500));
    super::wait_active("fortd", Duration::from_mins(1))?;
    // Back: now the start-limit counter can be cleared without touching a pending restart.
    stdout("systemctl", &["reset-failed", "fortd"]).map(drop)
}
