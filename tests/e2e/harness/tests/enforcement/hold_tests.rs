//! fortd's crash for a fortd-down window is abrupt (ICP-006, ENF-020).

use crate::hold::{HOLD_CONF, KILL, abrupt_loss};

/// `systemctl show fortd -p ExecMainCode -p ExecMainStatus -p ActiveState`.
fn show(code: u8, status: u8, state: &str) -> String {
    format!("ExecMainCode={code}\nExecMainStatus={status}\nActiveState={state}\n")
}

#[test]
fn the_crash_is_a_sigkill_and_only_a_sigkill_counts() {
    // contract: ICP-006 (the fortd-down window follows an abrupt loss, not a graceful stop)
    assert!(KILL.contains(&"--signal=SIGKILL"), "{KILL:?}");
    assert_eq!(KILL.first(), Some(&"kill"));
    assert_eq!(KILL.last(), Some(&"fortd"));
    // Only fortd's main process: the default `all` makes systemd 255 fail on fortd's exiting
    // threads (SPA-648), and `abrupt_loss` only judges the main process anyway.
    assert!(KILL.contains(&"--kill-whom=main"), "{KILL:?}");
    let whom = KILL
        .iter()
        .filter(|a| a.starts_with("--kill-whom="))
        .count();
    assert_eq!(whom, 1, "{KILL:?}");
    // Killed by signal 9 (CLD_KILLED, status 9): the abrupt loss the window needs.
    assert!(abrupt_loss(&show(2, 9, "failed")).is_ok());
    // A graceful shutdown (exited 0) and a SIGTERM death are not.
    assert!(abrupt_loss(&show(1, 0, "inactive")).is_err());
    assert!(abrupt_loss(&show(2, 15, "failed")).is_err());
    // Output without the fields is no evidence either.
    assert!(abrupt_loss("ActiveState=failed\n").is_err());
}

#[test]
fn the_hold_refuses_starts_and_the_crash_restart() {
    // contract: ICP-006 (nothing brings fortd back during the window, its own `Restart=` included)
    let lines: Vec<&str> = HOLD_CONF.lines().collect();
    assert_eq!(
        lines,
        [
            "[Unit]",
            "ConditionPathExists=/run/fort-e2e-never",
            "[Service]",
            // Without it, `Restart=always` restarts the SIGKILLed fortd 2 s later: systemd does not
            // check the condition again for a unit already in its restart back-off (SPA-648).
            "Restart=no",
        ]
    );
}
