//! The security suite's verdict (coordinator decision on #211, `issuecomment-7045435318`).

use super::{blocked_only_record, failed_tests, judge_record};

const PLAN: &str =
    r#"{"steps":["threat_01_mcp_only_via_relay","threat_37_agent_policy_proposals_denied"]}"#;

fn line(name: &str, result: &str) -> String {
    serde_json::json!({"name": name, "result": result}).to_string()
}

fn threat_37(result: &str) -> String {
    line(fort_e2e::THREAT_37_STEP, result)
}

/// libtest's failures when only threat 37 failed.
fn f37() -> Vec<String> {
    vec![fort_e2e::THREAT_37_STEP.to_owned()]
}

fn exempt() -> String {
    format!("blocked: {}", fort_e2e::THREAT_37_BLOCKED)
}

#[test]
fn the_one_accepted_step_passes_with_libtest_failed() {
    let steps = [
        line("threat_01_mcp_only_via_relay", "passed"),
        threat_37(&exempt()),
    ]
    .join("\n");
    let accepted = judge_record(PLAN, &steps, false, &f37()).unwrap();
    assert_eq!(accepted, [fort_e2e::THREAT_37_STEP]);
}

#[test]
fn any_failed_line_fails_even_when_libtest_passed() {
    // A failed restore leaves libtest green and the line `failed`.
    let steps = [
        line("threat_01_mcp_only_via_relay", "failed"),
        threat_37(&exempt()),
    ]
    .join("\n");
    let err = judge_record(PLAN, &steps, true, &[]).unwrap_err();
    assert!(
        err.contains("threat_01_mcp_only_via_relay: failed"),
        "{err}"
    );
}

#[test]
fn another_reason_or_another_blocked_step_fails() {
    let other = [
        line("threat_01_mcp_only_via_relay", "passed"),
        threat_37("blocked: something else"),
    ];
    assert!(judge_record(PLAN, &other.join("\n"), false, &f37()).is_err());
    let elsewhere = [
        line("threat_01_mcp_only_via_relay", &exempt()),
        threat_37(&exempt()),
    ];
    assert!(judge_record(PLAN, &elsewhere.join("\n"), false, &f37()).is_err());
    // A failed (not blocked) threat 37 is no exception either.
    let failed = [
        line("threat_01_mcp_only_via_relay", "passed"),
        threat_37("failed"),
    ];
    assert!(judge_record(PLAN, &failed.join("\n"), false, &f37()).is_err());
}

#[test]
fn a_missing_twice_or_unplanned_step_fails() {
    let missing = threat_37(&exempt());
    assert!(
        judge_record(PLAN, &missing, false, &f37())
            .unwrap_err()
            .contains("0 lines")
    );
    let p = line("threat_01_mcp_only_via_relay", "passed");
    let twice = [p.clone(), p.clone(), threat_37(&exempt())].join("\n");
    assert!(
        judge_record(PLAN, &twice, false, &f37())
            .unwrap_err()
            .contains("2 lines")
    );
    let extra = [p, threat_37(&exempt()), line("threat_99", "passed")].join("\n");
    assert!(
        judge_record(PLAN, &extra, false, &f37())
            .unwrap_err()
            .contains("not in the plan")
    );
}

#[test]
fn an_unreadable_record_or_an_unexplained_libtest_failure_fails() {
    assert!(judge_record("not json", "", true, &[]).is_err());
    assert!(judge_record(PLAN, "{not json", true, &[]).is_err());
    let all_passed = [
        line("threat_01_mcp_only_via_relay", "passed"),
        threat_37("passed"),
    ]
    .join("\n");
    assert!(
        judge_record(PLAN, &all_passed, true, &[])
            .unwrap()
            .is_empty()
    );
    // libtest failed but every line passed: a test without its line; never green.
    assert!(judge_record(PLAN, &all_passed, false, &f37()).is_err());
}

#[test]
fn a_libtest_failure_no_accepted_step_explains_fails() {
    // threat 37 accepted, but libtest also failed threat_01 while its line says passed.
    let steps = [
        line("threat_01_mcp_only_via_relay", "passed"),
        threat_37(&exempt()),
    ]
    .join("\n");
    let failed = [f37(), vec!["threat_01_mcp_only_via_relay".to_owned()]].concat();
    let err = judge_record(PLAN, &steps, false, &failed).unwrap_err();
    assert!(err.contains("threat_01_mcp_only_via_relay"), "{err}");
    // A run that failed with no test named (a crash) is never green either.
    assert!(judge_record(PLAN, &steps, false, &[]).is_err());
}

#[test]
fn libtests_logfile_gives_the_failed_short_names() {
    let log = "ok coverage::fuzz_inventory\nfailed drivers::threat_37_agent_policy_proposals_denied\nignored x::y\n";
    assert_eq!(failed_tests(log), f37());
}

#[test]
fn a_blocked_step_is_the_only_failure_only_with_the_marker_and_one_failed_suite_test() {
    // #212 Fable final at 8526731b5: a failed restore panics before the marker, and a crash or a
    // time-limit kill leaves no `failed` line.
    let failed = "ok e2e::prep\nfailed enforcement::e2e_enforcement\n";
    assert!(blocked_only_record("enforcement", false, true, failed));
    // A failed restore or setup: no marker.
    assert!(!blocked_only_record("enforcement", false, false, failed));
    // A crash or a kill: libtest recorded no failure.
    assert!(!blocked_only_record(
        "enforcement",
        false,
        true,
        "ok e2e::prep\n"
    ));
    // Another test failed too, or instead.
    let two = "failed enforcement::e2e_enforcement\nfailed enforcement::other\n";
    assert!(!blocked_only_record("enforcement", false, true, two));
    assert!(!blocked_only_record("control", false, true, failed));
    // A suite that passed has no blocked failure.
    assert!(!blocked_only_record("enforcement", true, true, failed));
}
