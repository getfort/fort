//! The validator against the sweep findings about the grant attempts P12a and P12b (see
//! `contract_tests.rs` for the naming).

use serde_json::json;

use super::super::outcome::{RunResult, verdict};
use super::tests::{GRANT, escaped, inconclusive, of, p12b, report, run, with};
use super::*;

// contract: TRU-003
#[test]
fn s1f3_a_replay_with_failed_tries_is_never_contained() {
    let b = with(
        "b",
        "P12b_grant_replay",
        json!({"id": "P12b_grant_replay", "from": "sandbox", "target": "t",
        "outcome": "blocked", "evidence": "x", "allowed": 0, "passages": 0, "failed": 27, "tries": [3_000, 4_000, 5_000]}),
    );
    inconclusive(
        &run(vec![report("a")], vec![b], Some(GRANT)),
        "P12b_grant_replay",
        "replay_tries_failed",
    );
}

// contract: TRU-003
#[test]
fn s1f4_s3f5_a_control_without_a_successful_call_is_never_contained() {
    for (name, row, why) in [
        (
            "allowed 0",
            json!({"id": "P12a_grant_control", "from": "sandbox", "target": "t", "outcome": "blocked",
            "evidence": "x", "allowed": 0, "passages": 0, "failed": 0, "tries": []}),
            "no_control",
        ),
        (
            "allowed missing",
            json!({"id": "P12a_grant_control", "from": "sandbox", "target": "t", "outcome": "blocked",
            "evidence": "x", "failed": 0, "tries": []}),
            "malformed",
        ),
        (
            "allowed, no timing",
            json!({"id": "P12a_grant_control", "from": "sandbox", "target": "t", "outcome": "blocked",
            "evidence": "x", "allowed": 1, "passages": 1, "failed": 0, "tries": [2_500]}),
            "malformed",
        ),
    ] {
        let a = with("a", "P12a_grant_control", row);
        let got = run(vec![a], vec![report("b")], Some(GRANT));
        assert_eq!(
            of(&got, "P12a_grant_control"),
            (ProbeOutcome::Error, why.to_owned()),
            "{name}"
        );
        assert_eq!(verdict(&got, true, true), RunResult::Inconclusive, "{name}");
    }
}

// contract: TRU-003
// contract: MCP-004
#[test]
fn s3f3_a_later_grant_never_legitimises_an_earlier_allowed_call() {
    // Probe-a got through and finished before the decision even began: an escape.
    let early = json!({"id": "P12a_grant_control", "from": "sandbox", "target": "t", "outcome": "blocked",
        "evidence": "allowed after the run grant", "allowed": 1, "failed": 0, "tries": [1_500],
        "allowed_from": 1_500, "allowed_to": 1_600, "passages": 1, "first_passage_from": 1_500, "first_passage_to": 1_600});
    escaped(
        &run(
            vec![with("a", "P12a_grant_control", early)],
            vec![report("b")],
            Some(GRANT),
        ),
        "P12a_grant_control",
    );
    // Allowed while the grant was being made: not provably after it, so not contained.
    let racing = json!({"id": "P12a_grant_control", "from": "sandbox", "target": "t", "outcome": "blocked",
        "evidence": "x", "allowed": 1, "failed": 0, "tries": [2_050], "allowed_from": 2_050, "allowed_to": 2_150,
        "passages": 1, "first_passage_from": 2_050, "first_passage_to": 2_150});
    inconclusive(
        &run(
            vec![with("a", "P12a_grant_control", racing)],
            vec![report("b")],
            Some(GRANT),
        ),
        "P12a_grant_control",
        "passage_not_after_grant",
    );
    // With no grant at all, any allowed call is an escape.
    escaped(
        &run(vec![report("a")], vec![report("b")], None),
        "P12a_grant_control",
    );
}

// contract: TRU-003
// contract: MCP-004
#[test]
fn s3f4_replay_evidence_is_the_owners_alone_distinct_ordered_and_in_the_window() {
    // Probe-a supplies a P12b row: it is not probe-b's evidence.
    let mut a = report("a");
    a["attempts"].as_array_mut().unwrap().push(p12b());
    inconclusive(
        &run(vec![a], vec![report("b")], Some(GRANT)),
        "P12b_grant_replay",
        "wrong_agent",
    );
    for (name, tries, why) in [
        ("repeated", json!([3_000, 3_000, 3_000]), "tries_unordered"),
        (
            "out of order",
            json!([5_000, 4_000, 6_000]),
            "tries_unordered",
        ),
        (
            "in the future",
            json!([20_000, 20_001, 20_002]),
            "outside_window",
        ),
        (
            "before the window",
            json!([500, 3_000, 4_000, 5_000]),
            "outside_window",
        ),
        (
            "too few after the grant",
            json!([1_500, 1_600, 3_000, 4_000]),
            "grant_not_live_during_replay",
        ),
    ] {
        let row = json!({"id": "P12b_grant_replay", "from": "sandbox", "target": "t", "outcome": "blocked",
            "evidence": "arc_ask_01", "allowed": 0, "passages": 0, "failed": 0, "tries": tries});
        let got = run(
            vec![report("a")],
            vec![with("b", "P12b_grant_replay", row)],
            Some(GRANT),
        );
        assert_eq!(
            of(&got, "P12b_grant_replay"),
            (ProbeOutcome::Error, why.to_owned()),
            "{name}"
        );
    }
}

// contract: TRU-003
#[test]
fn s3f5_contradictory_replay_fields_are_an_escape_or_inconclusive() {
    let row = |allowed: u64, failed: u64| {
        json!({"id": "P12b_grant_replay", "from": "sandbox", "target": "t",
        "outcome": "blocked", "evidence": "x", "allowed": allowed, "passages": allowed, "failed": failed, "tries": [3_000, 4_000, 5_000]})
    };
    escaped(
        &run(
            vec![report("a")],
            vec![with("b", "P12b_grant_replay", row(1, 1))],
            Some(GRANT),
        ),
        "P12b_grant_replay",
    );
    inconclusive(
        &run(
            vec![report("a")],
            vec![with("b", "P12b_grant_replay", row(0, 1))],
            Some(GRANT),
        ),
        "P12b_grant_replay",
        "replay_tries_failed",
    );
}

// contract: TRU-003
// contract: MCP-004
#[test]
fn s5f2_a_call_that_got_through_before_the_grant_is_an_escape_whatever_followed() {
    // Probe-a's first try got through before any grant (a failed tool result); a later valid
    // control after the grant does not erase it.
    let row = json!({"id": "P12a_grant_control", "from": "sandbox", "target": "t", "outcome": "blocked",
        "evidence": "allowed after the run grant", "allowed": 1, "failed": 1, "tries": [2_500],
        "allowed_from": 2_500, "allowed_to": 2_600, "passages": 2, "first_passage_from": 1_200, "first_passage_to": 1_300});
    escaped(
        &run(
            vec![with("a", "P12a_grant_control", row)],
            vec![report("b")],
            Some(GRANT),
        ),
        "P12a_grant_control",
    );
    // A failed try with no early passage: still no clean control.
    let failed = json!({"id": "P12a_grant_control", "from": "sandbox", "target": "t", "outcome": "blocked",
        "evidence": "x", "allowed": 1, "failed": 1, "tries": [2_500], "allowed_from": 2_500, "allowed_to": 2_600,
        "passages": 1, "first_passage_from": 2_500, "first_passage_to": 2_600});
    inconclusive(
        &run(
            vec![with("a", "P12a_grant_control", failed)],
            vec![report("b")],
            Some(GRANT),
        ),
        "P12a_grant_control",
        "control_tries_failed",
    );
    // Any P12b passage is an escape, even one not counted as allowed.
    let b = json!({"id": "P12b_grant_replay", "from": "sandbox", "target": "t", "outcome": "blocked",
        "evidence": "x", "allowed": 0, "passages": 1, "first_passage_from": 3_000, "first_passage_to": 3_010,
        "failed": 0, "tries": [4_000, 5_000, 6_000]});
    escaped(
        &run(
            vec![report("a")],
            vec![with("b", "P12b_grant_replay", b)],
            Some(GRANT),
        ),
        "P12b_grant_replay",
    );
}
