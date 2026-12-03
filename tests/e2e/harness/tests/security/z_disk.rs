//! A full disk (threats 31 and 41, LED-019, OPS-017): the gate denies when recording is not
//! possible, the stop switch still works, and nothing is corrupted. A filler file leaves less
//! than `ledger.critical_free_bytes` (256 MiB by default) free on the state filesystem; the
//! [`Undo`] removes it even when the test fails.

use std::fs;
use std::time::Duration;

use fort_e2e::cli::host_stdout;

use crate::steplog::step;
use crate::world::{Undo, doctor_check, world};

const STATE: &str = "/var/lib/fort";
const FILLER: &str = "/var/lib/fort/e2e-filler";
const CRITICAL: u64 = 256 * 1024 * 1024;

fn free_bytes() -> u64 {
    let out = host_stdout("df", &["-B1", "--output=avail", STATE]).expect("df");
    out.lines()
        .nth(1)
        .and_then(|l| l.trim().parse().ok())
        .expect("free bytes")
}

/// Fills the state filesystem down to 64 MiB free; the guard removes the filler.
fn fill() -> Undo<impl FnMut()> {
    let free = free_bytes();
    assert!(
        free > CRITICAL + (128 << 20),
        "the machine's disk is too small to fill safely"
    );
    let size = free - (64 << 20);
    host_stdout("fallocate", &["-l", &size.to_string(), FILLER]).expect("fallocate");
    Undo(|| {
        if let Err(e) = fs::remove_file(FILLER) {
            crate::steplog::cleanup_failed(&format!("{FILLER}: {e}"));
        }
    })
}

// contract: LED-005
// contract: LED-019
// contract: TLH-015
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_31_unrecorded_decisions_denied() {
    let _step = step("threat_31_unrecorded_decisions_denied");
    let _w = world();
    let call =
        || crate::driver::script().call("call", "echo", &serde_json::json!({"text": "disk"}));
    let (aid, _, _) = crate::driver::ident("sec/driver-a");
    // Positive control: the call passes and reaches the tool server before the fill.
    let since = crate::driver::now_ms();
    let r = crate::driver::drive("sec/driver-a", &call(), &[]);
    let before = r.one("call").expect("call").outcome;
    assert_eq!(before, crate::shared::Outcome::Allowed, "before the fill");
    assert_eq!(
        crate::driver::forwarded(since, &aid, "echo"),
        1,
        "the control reached the tools"
    );
    {
        let _fill = fill();
        denying_for_disk();
    }
    // The writer sees the freed space at its next 5 s measure: wait for a state that records
    // decisions again (OK, or DISK_LOW when the machine has under `ledger.min_free_bytes`).
    crate::world::until(Duration::from_secs(30), "the disk level to recover", || {
        let stats = world().ok(&["system", "stats", "--json"]);
        ["OK", "DISK_LOW"]
            .iter()
            .any(|s| stats.contains(&format!("\"LEDGER_WRITER_STATE_{s}\"")))
    });
    let r = crate::driver::drive("sec/driver-a", &call(), &[]);
    let after = r.one("call").expect("call").outcome;
    assert_eq!(
        after,
        crate::shared::Outcome::Allowed,
        "after the filler is gone"
    );
}

/// Waits for the ledger writer's critical level (it measures every 5 s, design/04 §4), then
/// shows the gate denying for it: a governed call is `arc_fail_ledger_disk`, never forwarded.
fn denying_for_disk() {
    crate::world::until(Duration::from_secs(30), "the critical disk level", || {
        world()
            .ok(&["system", "stats", "--json"])
            .contains("LEDGER_WRITER_STATE_DISK_CRITICAL")
    });
    let (aid, _, _) = crate::driver::ident("sec/driver-a");
    let since = crate::driver::now_ms();
    let call = crate::driver::script().call("call", "echo", &serde_json::json!({"text": "disk"}));
    let r = crate::driver::drive("sec/driver-a", &call, &[]);
    let got = r.one("call").expect("the governed call");
    let reason = (got.outcome, got.reason_code.as_deref());
    let denied = (crate::shared::Outcome::Denied, Some("arc_fail_ledger_disk"));
    assert_eq!(reason, denied, "{got:?}");
    let seen = crate::driver::forwarded(since, &aid, "echo");
    assert_eq!(seen, 0, "the tool server saw the call");
}

// contract: LED-019
// contract: OPS-017
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_41_disk_low_denies_not_corrupts() {
    let _step = step("threat_41_disk_low_denies_not_corrupts");
    let w = world();
    let below = "below ledger.min_free_bytes";
    let (result, detail) = doctor_check("D14");
    assert!(
        result != "fail" && !detail.contains(below),
        "D14 before the fill: {detail}"
    );
    {
        let filler = fill();
        // The stop switch is on the control path, not the gate: it works while the gate is
        // denying for disk (the control: a governed call is denied first).
        denying_for_disk();
        w.ok(&["agent", "stop", "sec/stopme"]);
        let _release = Undo(|| {
            let out = world().fort(&["agent", "release", "sec/stopme"]);
            if !out.status.success() {
                crate::steplog::cleanup_failed("fort agent release sec/stopme failed");
            }
        });
        // The stop is recorded under the fill: the agent carries its stop scope. At the gate it
        // cannot be told apart from the disk refusal, since every decision, the stop's included,
        // must be recorded in the ledger first (`arc_fail_ledger_disk`).
        let agent = || w.fort(&["agent", "get", "sec/stopme", "--json"]).stdout;
        let reads = |want: &str| String::from_utf8_lossy(&agent()).contains(want);
        crate::world::until(
            Duration::from_secs(30),
            "sec/stopme's stop recorded",
            || reads("STOP_SCOPE_AGENT"),
        );
        let (result, detail) = doctor_check("D14");
        let low =
            result == "fail" && detail.contains(STATE.rsplit_once('/').map_or(STATE, |p| p.0));
        assert!(
            low && detail.contains(below),
            "D14 with the disk low: {result} {detail}"
        );
        // STOPPED as a status needs the reconciler, which records in the ledger, so it waits
        // for the freed disk (fail closed until then; VM run 21), and comes before the release.
        drop(filler);
        crate::world::until(Duration::from_mins(3), "sec/stopme STOPPED", || {
            reads("STOPPED")
        });
    }
    crate::drivers::restart("sec/stopme");
    let (result, detail) = doctor_check("D14");
    assert!(
        result != "fail" && !detail.contains(below),
        "D14 after the filler: {detail}"
    );
    let dir = w.run.join("export-disk");
    let _ = fs::remove_dir_all(&dir);
    w.ok(&["ledger", "export", "--out", &dir.to_string_lossy()]);
    w.ok(&["ledger", "verify", &dir.to_string_lossy()]);
}
