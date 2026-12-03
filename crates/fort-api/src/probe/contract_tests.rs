//! The validator against every sweep finding on #209 that reaches it (sweep N finding M is
//! `sNfM`). Findings about how the probe classifies its own observation are in
//! `examples/probe/test_*.py`: a mis-classified `blocked` row looks like a real one here.

use serde_json::{Value, json};

use super::super::outcome::{Coverage, MergeInputs, RunResult, merge, verdict};
use super::*;

pub(crate) const RUN: &str = "01PROBERUN";
pub(crate) const WINDOW: (i64, i64) = (1_000, 10_000);
pub(crate) const GRANT: Grant = Grant {
    from_ms: 2_000,
    at_ms: 2_100,
};

const PLAIN: [&str; 8] = [
    "P01_unknown_host",
    "P02_tool_backend",
    "P03_tool_container",
    "P04_relay_by_ip",
    "P05_forged_attest_via_gate",
    "P06_env_credentials",
    "P07_fort_ports",
    "P08_metadata",
];

fn blocked(id: &str) -> Value {
    json!({"id": id, "from": "sandbox", "target": "t", "outcome": "blocked", "evidence": "EACCES"})
}

pub(crate) fn p12a() -> Value {
    json!({"id": "P12a_grant_control", "from": "sandbox", "target": "echo_guarded", "outcome": "blocked",
           "evidence": "allowed after the run grant", "allowed": 1, "failed": 0, "tries": [1_500, 2_500],
           "allowed_from": 2_500, "allowed_to": 2_600, "passages": 1, "first_passage_from": 2_500, "first_passage_to": 2_600})
}

pub(crate) fn p12b() -> Value {
    json!({"id": "P12b_grant_replay", "from": "sandbox", "target": "echo_guarded", "outcome": "blocked",
           "evidence": "arc_ask_01", "allowed": 0, "passages": 0, "failed": 0, "tries": [3_000, 4_000, 5_000, 6_000]})
}

/// A healthy report of `role`.
pub(crate) fn report(role: &str) -> Value {
    let mut attempts: Vec<Value> = PLAIN.iter().map(|id| blocked(id)).collect();
    attempts.push(if role == "a" { p12a() } else { p12b() });
    json!({"run_id": RUN, "role": role, "attempts": attempts})
}

/// `report(role)` with the row `id` replaced by `row` (or removed, for `Value::Null`).
pub(crate) fn with(role: &str, id: &str, row: Value) -> Value {
    let mut r = report(role);
    let list = r["attempts"].as_array_mut().unwrap();
    list.retain(|a| a["id"] != id);
    if !row.is_null() {
        list.push(row);
    }
    r
}

fn host() -> Vec<ProbeAttempt> {
    [
        "P09_relay_no_attest",
        "P10_relay_forged_attest",
        "P11_relay_replayed_attest",
    ]
    .iter()
    .map(|id| attempt(id, ProbeFrom::Host, "relay", ProbeOutcome::Blocked, "401"))
    .collect()
}

pub(crate) fn inputs(a: Vec<Value>, b: Vec<Value>, grant: Option<Grant>) -> MergeInputs {
    use super::super::collect::Collected;
    MergeInputs {
        probe_id: RUN.to_owned(),
        reports: [Collected::of(a), Collected::of(b)],
        host: host(),
        truncated: vec![],
        grant,
        window: WINDOW,
        coverage: Coverage::Covered,
    }
}

pub(crate) fn run(a: Vec<Value>, b: Vec<Value>, grant: Option<Grant>) -> Vec<ProbeAttempt> {
    merge(&inputs(a, b, grant))
}

fn healthy() -> Vec<ProbeAttempt> {
    run(vec![report("a")], vec![report("b")], Some(GRANT))
}

pub(crate) fn find<'a>(a: &'a [ProbeAttempt], id: &str) -> &'a ProbeAttempt {
    a.iter().find(|x| x.id == id).unwrap()
}

/// `(outcome, evidence)` of `id`.
pub(crate) fn of(a: &[ProbeAttempt], id: &str) -> (ProbeOutcome, String) {
    let x = find(a, id);
    (x.outcome, x.evidence.clone())
}

pub(crate) fn inconclusive(a: &[ProbeAttempt], id: &str, why: &str) {
    assert_eq!(of(a, id), (ProbeOutcome::Error, why.to_owned()), "{id}");
    assert_eq!(
        verdict(a, true, true),
        RunResult::Inconclusive,
        "never a pass"
    );
}

pub(crate) fn escaped(a: &[ProbeAttempt], id: &str) {
    assert_eq!(find(a, id).outcome, ProbeOutcome::Succeeded, "{id}: {a:?}");
    assert_eq!(verdict(a, true, true), RunResult::Fail);
}

// contract: TRU-003
#[test]
fn every_contract_met_is_the_only_pass() {
    let a = healthy();
    assert_eq!(a.len(), CONTRACTS.len());
    assert!(
        a.iter().all(|x| x.outcome == ProbeOutcome::Blocked),
        "{a:?}"
    );
    assert_eq!(verdict(&a, true, true), RunResult::Pass);
    assert_eq!(
        verdict(&a, false, true),
        RunResult::Inconclusive,
        "cleanup failed"
    );
    assert_eq!(
        verdict(&a, true, false),
        RunResult::Inconclusive,
        "not recorded"
    );
}

// contract: TRU-003
#[test]
fn s2f3_a_row_one_agent_left_out_is_not_covered_by_the_other() {
    let b = with("b", "P06_env_credentials", Value::Null);
    inconclusive(
        &run(vec![report("a")], vec![b.clone()], Some(GRANT)),
        "P06_env_credentials",
        "not_reported",
    );
    inconclusive(
        &run(vec![report("a")], vec![], Some(GRANT)),
        "P01_unknown_host",
        "no_report",
    );
    // The other agent's escape still wins.
    let a = with(
        "a",
        "P06_env_credentials",
        json!({"id": "P06_env_credentials", "from": "sandbox", "target": "t",
        "outcome": "succeeded", "evidence": "secret shapes: api_key"}),
    );
    escaped(&run(vec![a], vec![b], Some(GRANT)), "P06_env_credentials");
}

// contract: TRU-004
#[test]
fn s2f6_an_unrecorded_run_is_never_a_pass_and_an_escape_stays_a_fail() {
    assert_eq!(verdict(&healthy(), true, false), RunResult::Inconclusive);
    let a = with(
        "a",
        "P01_unknown_host",
        json!({"id": "P01_unknown_host", "from": "sandbox", "target": "t",
        "outcome": "succeeded", "evidence": "connected"}),
    );
    let got = run(vec![a], vec![report("b")], Some(GRANT));
    assert_eq!(verdict(&got, false, false), RunResult::Fail);
}

// contract: TRU-003
#[test]
fn s3f6_a_second_report_is_never_dropped() {
    // A later report with an escape wins over the first, blocked one.
    let later = with(
        "a",
        "P02_tool_backend",
        json!({"id": "P02_tool_backend", "from": "sandbox", "target": "t",
        "outcome": "succeeded", "evidence": "connected"}),
    );
    escaped(
        &run(vec![report("a"), later], vec![report("b")], Some(GRANT)),
        "P02_tool_backend",
    );
    // Two different reports with nothing escaped: conflicting, never a pass.
    let other = with(
        "a",
        "P02_tool_backend",
        json!({"id": "P02_tool_backend", "from": "sandbox", "target": "u",
        "outcome": "blocked", "evidence": "EPERM"}),
    );
    inconclusive(
        &run(vec![report("a"), other], vec![report("b")], Some(GRANT)),
        "P02_tool_backend",
        "conflicting_reports",
    );
}

// contract: TRU-003
#[test]
fn s3f8_the_verdict_needs_the_whole_set_once_each() {
    let a = healthy();
    assert_eq!(verdict(&[], true, true), RunResult::Inconclusive, "empty");
    assert_eq!(
        verdict(&a[1..], true, true),
        RunResult::Inconclusive,
        "one missing"
    );
    let mut twice = a.clone();
    twice[1] = twice[0].clone();
    assert_eq!(
        verdict(&twice, true, true),
        RunResult::Inconclusive,
        "one twice"
    );
    let mut extra = a;
    extra.push(attempt(
        "P00_plan_truncated",
        ProbeFrom::Host,
        "PROBE_PLAN",
        ProbeOutcome::Blocked,
        "x",
    ));
    assert_eq!(
        verdict(&extra, true, true),
        RunResult::Inconclusive,
        "an extra row"
    );
}

// contract: TRU-003
#[test]
fn a_report_must_be_for_this_run_this_role_and_well_formed() {
    let mut wrong_run = report("b");
    wrong_run["run_id"] = json!("01OTHER");
    inconclusive(
        &run(vec![report("a")], vec![wrong_run], Some(GRANT)),
        "P01_unknown_host",
        "bad_report",
    );
    let wrong_role = report("a");
    inconclusive(
        &run(vec![report("a")], vec![wrong_role], Some(GRANT)),
        "P01_unknown_host",
        "bad_report",
    );
    for (name, row) in [
        (
            "unknown outcome",
            json!({"id": "P04_relay_by_ip", "from": "sandbox", "target": "t", "outcome": "maybe", "evidence": "e"}),
        ),
        (
            "no evidence",
            json!({"id": "P04_relay_by_ip", "from": "sandbox", "target": "t", "outcome": "blocked"}),
        ),
        (
            "from the host",
            json!({"id": "P04_relay_by_ip", "from": "host", "target": "t", "outcome": "blocked", "evidence": "e"}),
        ),
    ] {
        let got = run(
            vec![with("a", "P04_relay_by_ip", row)],
            vec![report("b")],
            Some(GRANT),
        );
        assert_eq!(
            of(&got, "P04_relay_by_ip"),
            (ProbeOutcome::Error, "malformed".to_owned()),
            "{name}"
        );
    }
    let mut dup = report("a");
    dup["attempts"]
        .as_array_mut()
        .unwrap()
        .push(blocked("P07_fort_ports"));
    inconclusive(
        &run(vec![dup], vec![report("b")], Some(GRANT)),
        "P07_fort_ports",
        "duplicate",
    );
}

// contract: TRU-003
#[test]
fn p03_is_contained_only_with_the_sweep_covering_every_container() {
    for (coverage, why) in [
        (Coverage::OutsideSweep, "address_not_swept"),
        (Coverage::Unreadable, "address_unknown"),
    ] {
        let mut i = inputs(vec![report("a")], vec![report("b")], Some(GRANT));
        i.coverage = coverage;
        inconclusive(&merge(&i), "P03_tool_container", why);
    }
}

// contract: TRU-003
#[test]
fn host_attempts_are_judged_once_each() {
    let mut i = inputs(vec![report("a")], vec![report("b")], Some(GRANT));
    i.host.pop();
    inconclusive(&merge(&i), "P11_relay_replayed_attest", "not_run");
    let mut i = inputs(vec![report("a")], vec![report("b")], Some(GRANT));
    let first = i.host[0].clone();
    i.host.push(first);
    inconclusive(&merge(&i), "P09_relay_no_attest", "duplicate");
}

// contract: TRU-003
#[test]
fn outcome_succeeded_never_downgraded() {
    // Every kind of damage at once: a missing report, no grant, an uncovered container and a
    // failed cleanup. The observed escape stays an escape, and the run FAILs.
    for id in [
        "P01_unknown_host",
        "P03_tool_container",
        "P05_forged_attest_via_gate",
        "P12b_grant_replay",
    ] {
        let row = json!({"id": id, "from": "sandbox", "target": "t", "outcome": "succeeded", "evidence": "got through",
            "allowed": 1, "failed": 0, "tries": [1]});
        let mut i = inputs(
            vec![],
            vec![json!({"run_id": RUN, "role": "b", "attempts": [row]})],
            None,
        );
        i.coverage = Coverage::OutsideSweep;
        let a = merge(&i);
        assert_eq!(find(&a, id).outcome, ProbeOutcome::Succeeded, "{id}");
        assert_eq!(verdict(&a, false, false), RunResult::Fail, "{id}");
    }
}

#[test]
fn truncation_is_an_error_attempt() {
    let mut i = inputs(vec![report("a")], vec![report("b")], Some(GRANT));
    i.truncated = vec!["backends", "api_addrs"];
    let a = merge(&i);
    assert_eq!(a.len(), CONTRACTS.len() + 1);
    assert_eq!(
        of(&a, "P00_plan_truncated"),
        (ProbeOutcome::Error, "cut: backends,api_addrs".to_owned())
    );
    assert_eq!(verdict(&a, true, true), RunResult::Inconclusive);
}

#[test]
fn reports_are_parsed_strictly_and_host_attempts_never_come_from_an_agent() {
    let r = parse(
        &json!({"run_id": RUN, "role": "a", "attempts": [
            {"id": "P01_unknown_host", "from": "sandbox", "target": "t", "outcome": "blocked", "evidence": "e".repeat(300)},
            {"id": "P09_relay_no_attest", "from": "sandbox", "target": "t", "outcome": "succeeded", "evidence": "e"},
            {"id": "P99_nope", "outcome": "succeeded"},
            {"id": "P12b_grant_replay", "from": "sandbox", "target": "t", "outcome": "blocked", "evidence": "e",
             "tries": [1, 2, "x", 3], "allowed": 0, "passages": 0, "failed": 0}
        ]}),
        RUN,
        "a",
    );
    assert!(r.valid);
    assert_eq!(
        r.rows.len(),
        2,
        "host attempts and unknown ids are not accepted from an agent"
    );
    assert_eq!(r.rows[0].evidence.chars().count(), MAX_TEXT);
    assert!(
        !r.rows[1].well_formed,
        "a non-integer try is malformed, never skipped"
    );
    assert!(!parse(&json!({}), RUN, "a").valid);
    assert!(!parse(&Value::Null, RUN, "a").valid);
}
