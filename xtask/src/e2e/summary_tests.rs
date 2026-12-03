//! `complete` in `summary.json` (contract: ARC-006, the run's evidence is whole or says it isn't).

use super::{Facts, PLANNED, complete, json, write_initial};

fn parsed(done: &[&str], passed: bool) -> serde_json::Value {
    let facts = Facts {
        suite: "smoke",
        passed,
        finish_clean: passed,
        blocked_only: false,
        done,
        accepted: &[],
        rewritten: &[],
        connections: 0,
        names: 0,
        fixed_answers: 2,
    };
    serde_json::from_str(&json(&facts)).unwrap()
}

#[test]
fn a_run_that_reached_its_end_is_complete() {
    let s = parsed(&PLANNED, true);
    assert_eq!(s["complete"], true);
    assert_eq!(s["passed"], true);
    assert_eq!(s["steps"].as_array().unwrap().len(), PLANNED.len());
    assert_eq!(s["fixed_answers"], 2);
    // A suite that failed after every step ran is a complete run that did not pass.
    let failed = parsed(&PLANNED, false);
    assert_eq!(
        (failed["complete"].clone(), failed["passed"].clone()),
        (true.into(), false.into())
    );
}

#[test]
fn an_abort_a_timeout_or_an_early_exit_is_not_complete() {
    // Every prefix of the planned steps: the run stopped there.
    for upto in 0..PLANNED.len() {
        let done = &PLANNED[..upto];
        assert!(!complete(done), "{done:?}");
        let s = parsed(done, true);
        assert_eq!(s["complete"], false, "{done:?}");
        assert_eq!(s["passed"], false, "an incomplete run never passes");
    }
    // A missing middle step, a repeat and a wrong order are not complete either.
    let mut skipped = PLANNED.to_vec();
    skipped.remove(3);
    assert!(!complete(&skipped));
    let mut repeated = PLANNED.to_vec();
    repeated.push("verdict");
    assert!(!complete(&repeated));
    let mut swapped = PLANNED.to_vec();
    swapped.swap(0, 1);
    assert!(!complete(&swapped));
}

#[test]
fn a_run_killed_from_outside_leaves_an_incomplete_summary() {
    let dir = std::env::temp_dir().join(format!("fort-e2e-summary-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    write_initial(&dir, "smoke");
    let s: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("summary.json")).unwrap()).unwrap();
    assert_eq!(
        (s["complete"].clone(), s["passed"].clone()),
        (false.into(), false.into())
    );
    assert_eq!(s["suite"], "smoke");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn the_finish_steps_result_is_kept_apart_from_the_suites() {
    // #212 Fable final at ab8415dac: an exit 1 from a blocked step and one from the finish step
    // both leave `passed: false`; `finish_clean` tells them apart.
    let facts = |finish_clean, done: &[&str]| {
        let f = Facts {
            suite: "enforcement",
            passed: false,
            finish_clean,
            blocked_only: finish_clean,
            done,
            accepted: &[],
            rewritten: &[],
            connections: 0,
            names: 0,
            fixed_answers: 0,
        };
        serde_json::from_str::<serde_json::Value>(&json(&f)).unwrap()
    };
    let suite_failed = facts(true, &PLANNED);
    assert_eq!(
        (
            suite_failed["passed"].clone(),
            suite_failed["finish_clean"].clone()
        ),
        (false.into(), true.into())
    );
    assert_eq!(suite_failed["blocked_only"], true);
    assert_eq!(facts(false, &PLANNED)["finish_clean"], false);
    // An incomplete run never reports a clean finish, nor a blocked step as its only failure.
    let incomplete = facts(true, &PLANNED[..3]);
    assert_eq!(
        (
            incomplete["finish_clean"].clone(),
            incomplete["blocked_only"].clone()
        ),
        (false.into(), false.into())
    );
}
