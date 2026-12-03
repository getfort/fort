//! `settle::unsettled`: what keeps a `ListSandboxes` answer from being settled;
//! `settle::next_token`: the listing's paging always ends; `settle::sweep_ok`: when the
//! gateway's sweep line is required; `settle::poll`: the deadline is checked before an answer counts.

use serde_json::{Value, json};

use std::cell::Cell;
use std::time::{Duration, Instant};

use crate::settle::{Since, cleanup_restarts, next_token, poll, sweep_ok, unsettled};

fn sbx(name: &str, phase: &str, pending: bool) -> Value {
    json!({"metadata": {"name": name},
           "status": {"phase": phase, "provisioning": {"driverOperationPending": pending}}})
}

fn names(n: &[&str]) -> Vec<String> {
    n.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn every_agent_sandbox_ready_and_none_pending_is_settled() {
    let page = json!({"sandboxes": [
        sbx("a1", "SANDBOX_PHASE_READY", false),
        {"metadata": {"name": "a2"}, "status": {"phase": "SANDBOX_PHASE_READY"}},
    ]});
    assert!(unsettled(&page, &names(&["a1", "a2"])).is_empty());
}

#[test]
fn a_pending_claim_is_unsettled_even_on_a_ready_or_unlisted_sandbox() {
    let page = json!({"sandboxes": [
        sbx("a1", "SANDBOX_PHASE_READY", true),
        sbx("other", "SANDBOX_PHASE_PROVISIONING", true),
    ]});
    assert_eq!(
        unsettled(&page, &names(&["a1"])),
        vec!["a1 pending".to_owned(), "other pending".to_owned()]
    );
}

#[test]
fn an_agent_sandbox_not_ready_or_absent_is_unsettled() {
    // Between two starts of the sweep no claim is set: the phase still shows it.
    let page = json!({"sandboxes": [
        sbx("a1", "SANDBOX_PHASE_PROVISIONING", false),
        {"metadata": {"name": "a2"}, "status": {}},
    ]});
    assert_eq!(
        unsettled(&page, &names(&["a1", "a2", "a3"])),
        vec![
            "a1 SANDBOX_PHASE_PROVISIONING".to_owned(),
            "a2 no phase".to_owned(),
            "a3 absent".to_owned(),
        ]
    );
}

#[test]
fn an_empty_answer_leaves_every_agent_absent() {
    assert_eq!(
        unsettled(&json!({}), &names(&["a1"])),
        vec!["a1 absent".to_owned()]
    );
    assert!(unsettled(&json!({"sandboxes": []}), &[]).is_empty());
}

#[test]
fn paging_ends_on_an_empty_token_and_fails_on_a_repeated_one() {
    let mut seen = Vec::new();
    assert_eq!(next_token(&json!({}), &mut seen).unwrap(), None);
    let page = json!({"nextPageToken": "t1"});
    assert_eq!(next_token(&page, &mut seen).unwrap(), Some("t1".to_owned()));
    assert!(
        next_token(&page, &mut seen).is_err(),
        "t1 again never loops"
    );
}

#[test]
fn paging_fails_past_its_page_cap() {
    let mut seen = Vec::new();
    for n in 0..50 {
        let page = json!({"nextPageToken": format!("t{n}")});
        assert!(next_token(&page, &mut seen).unwrap().is_some());
    }
    assert!(next_token(&json!({"nextPageToken": "t50"}), &mut seen).is_err());
}

#[test]
fn a_wait_after_the_install_needs_no_sweep_line() {
    // The install's gateway started before any sandbox existed and never logs one.
    assert!(sweep_ok(Since::Install, None));
    assert!(sweep_ok(Since::Install, Some(false)));
}

#[test]
fn a_wait_after_a_restart_needs_the_new_process_sweep_line() {
    assert!(sweep_ok(Since::Restart, Some(true)));
    // Its invocation has no line yet: the sample does not count, so the wait keeps waiting.
    assert!(!sweep_ok(Since::Restart, Some(false)));
    assert!(!sweep_ok(Since::Restart, None));
}

const GAP: Duration = Duration::from_millis(1);

#[test]
fn a_good_answer_that_comes_after_the_deadline_fails_the_wait() {
    let deadline = Instant::now() + Duration::from_millis(30);
    let late = || {
        std::thread::sleep(Duration::from_millis(60));
        Ok(())
    };
    let err = poll(deadline, "late", 1, GAP, late).unwrap_err();
    assert!(err.contains("timed out"), "{err}");
}

#[test]
fn the_last_sample_of_a_streak_that_comes_late_fails_the_wait() {
    let deadline = Instant::now() + Duration::from_millis(200);
    let n = Cell::new(0);
    let probe = || {
        n.set(n.get() + 1);
        if n.get() == 3 {
            std::thread::sleep(Duration::from_millis(300));
        }
        Ok(())
    };
    let err = poll(deadline, "streak", 3, GAP, probe).unwrap_err();
    assert!(err.contains("2 of 3"), "{err}");
}

#[test]
fn a_bad_sample_starts_the_streak_again() {
    let deadline = Instant::now() + Duration::from_secs(10);
    let n = Cell::new(0);
    let probe = || {
        n.set(n.get() + 1);
        if n.get() == 3 {
            Err("pending".to_owned())
        } else {
            Ok(())
        }
    };
    poll(deadline, "streak", 3, GAP, probe).unwrap();
    assert_eq!(n.get(), 6, "ok, ok, bad, then three good in a row");
}

#[test]
fn a_wait_that_never_settles_fails_with_the_last_answer() {
    let deadline = Instant::now() + Duration::from_millis(20);
    let err = poll(deadline, "never", 3, GAP, || Err("a1 pending".to_owned())).unwrap_err();
    assert!(
        err.contains("timed out") && err.contains("a1 pending"),
        "{err}"
    );
}

#[test]
fn cleanup_restarts_once_only_a_settled_gateway_whose_files_changed() {
    assert!(
        cleanup_restarts(true, true),
        "settled, files changed: one restart"
    );
    assert!(!cleanup_restarts(true, false), "unsettled: no restart");
    assert!(
        !cleanup_restarts(false, true),
        "nothing changed: no restart"
    );
    assert!(!cleanup_restarts(false, false));
}
