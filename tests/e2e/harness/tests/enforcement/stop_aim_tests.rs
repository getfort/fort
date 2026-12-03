//! SPA-681: a missed ENF-024 stop cycle moves the next aim by where its attempt landed, from the
//! numbers release run 45590663026 recorded on an arm64 runner.

use crate::ledger::Ocsf;
use crate::steps::stop_aim::{
    Aim, Landed, OPEN_TO_INIT_MS, TEARDOWN_MS, UNSEEN_STEP_MS, error, landed, opening, shift,
};

fn event(time: u64, sandbox: &str, class_uid: u64, host: &str, message: &str) -> Ocsf {
    Ocsf {
        class_uid,
        sandbox: sandbox.to_owned(),
        host: host.to_owned(),
        message: message.to_owned(),
        time,
        ..Ocsf::default()
    }
}

#[test]
fn the_opening_is_the_first_relay_host_event_of_the_sandbox_since_the_start() {
    // contract: ENF-024
    let events = [
        // Before the attempt's start, another sandbox's, and other hosts' traffic: never.
        event(
            900,
            "cc",
            4001,
            "host.openshell.internal",
            "CONNECT_L7 allowed",
        ),
        event(
            1_050,
            "drv",
            4001,
            "host.openshell.internal",
            "CONNECT_L7 allowed",
        ),
        event(
            1_060,
            "cc",
            4002,
            "api.anthropic.com",
            "L7_REQUEST allow GET",
        ),
        event(
            1_075,
            "cc",
            4001,
            "host.openshell.internal",
            "CONNECT_L7 allowed",
        ),
        // A DNS mapping names the host only in its message.
        event(
            1_070,
            "cc",
            5019,
            "",
            "Policy DNS mapped host.openshell.internal resolved=…",
        ),
    ];
    assert_eq!(opening(&events, "cc", 1_000), Some(1_070));
    assert_eq!(opening(&events, "cc", 1_080), None);
    assert_eq!(opening(&events, "other", 0), None);
}

#[test]
fn a_late_attempt_moves_the_aim_later_and_an_early_one_earlier() {
    // contract: ENF-024
    // Cycle 3 of the arm64 run: predicted 17 ms before `stop_applied`, opened 70 ms after it.
    let (applied, predicted) = (10_000, 9_983);
    let late = error(landed(None, Some(10_070)), predicted, applied);
    assert_eq!(
        late,
        10_070 + i64::try_from(OPEN_TO_INIT_MS).unwrap() - 9_983
    );
    assert!(late > 100);
    // Cycle 1: the handshake came 33 ms before its prediction, and before the stop.
    assert_eq!(error(landed(Some(9_620), None), 9_653, 9_685), -33);
    // A handshake the gate saw wins over the opening.
    assert_eq!(landed(Some(5), Some(1)), Landed::Handshake(5));
}

#[test]
fn an_attempt_seen_nowhere_came_after_the_teardown() {
    // contract: ENF-024
    // Cycle 2: predicted 98 ms after the stop, and nothing arrived: it came after the teardown.
    let teardown = i64::try_from(TEARDOWN_MS).unwrap();
    assert_eq!(
        error(Landed::Unseen, 10_098, 10_000),
        UNSEEN_STEP_MS.max(teardown - 98)
    );
    // Cycle 0's stop applied long before the prediction: no information, a small step later.
    assert_eq!(error(Landed::Unseen, 10_438, 10_000), UNSEEN_STEP_MS);
}

#[test]
fn the_shift_is_the_median_of_the_misses_and_starts_at_zero() {
    // contract: ENF-024
    assert_eq!(shift(&[]), 0);
    assert_eq!(shift(&[40]), 40);
    assert_eq!(shift(&[-33, 120]), 43);
    assert_eq!(shift(&[-33, 120, 78]), 78);
}

#[test]
fn a_miss_keeps_its_correction_and_moves_the_lead_by_how_late_the_stop_applied() {
    // contract: ENF-024
    let mut aim = Aim::default();
    assert_eq!((aim.lead, aim.shift()), (200, 0));
    // Applied 60 ms later than aimed: the command goes out 60 ms earlier next time.
    aim.missed(120, (10_000, 10_060));
    assert_eq!((aim.lead, aim.shift()), (260, 120));
    // Applied earlier than aimed: a shorter lead, never under 100 ms.
    aim.missed(-30, (10_000, 9_700));
    assert_eq!((aim.lead, aim.shift()), (100, 45));
    // The plan moves by the shift; `predicted` stays where the calibrations put the handshake.
    let (begin, aimed, predicted) = aim.plan(50_000, &[8_600]).unwrap();
    assert_eq!(predicted, 58_600);
    assert_eq!(aimed, 58_600 + 45 - 40);
    assert_eq!(begin, aimed - 100);
}
