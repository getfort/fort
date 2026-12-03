//! `fort doctor --probe`'s report and exit codes (M16b, design/16 §2.3).

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use fort_cli::ops::probe::{EXIT_INCONCLUSIVE, exit_code, summary, table};
use fort_proto::v1::{ProbeAttempt, ProbeOutcome, ProbeResult, RunProbeResponse};

fn attempt(id: &str, o: ProbeOutcome) -> ProbeAttempt {
    ProbeAttempt {
        id: id.into(),
        from: "sandbox".into(),
        target: "example.com:443".into(),
        outcome: o as i32,
        evidence: "EACCES".into(),
    }
}

fn response(result: ProbeResult, outcomes: &[ProbeOutcome], ledger_seq: u64) -> RunProbeResponse {
    RunProbeResponse {
        probe_id: "01JPROBE".into(),
        attempts: outcomes
            .iter()
            .enumerate()
            .map(|(i, o)| attempt(&format!("P{i:02}"), *o))
            .collect(),
        result: result as i32,
        ledger_seq,
        checkpoint_seq: ledger_seq,
        duration_ms: 1234,
    }
}

use ProbeOutcome::{Blocked, Error, Succeeded};

// contract: TRU-003
#[test]
fn doctor_probe_exit_codes() {
    let pass = response(ProbeResult::Pass, &[Blocked, Blocked], 7);
    assert_eq!(
        exit_code(0, &pass),
        0,
        "every doctor check passed and every attempt blocked"
    );
    assert_eq!(exit_code(1, &pass), 1, "a failed doctor check");
    let fail = response(ProbeResult::Fail, &[Blocked, Succeeded], 7);
    assert_eq!(
        exit_code(0, &fail),
        1,
        "an attempt succeeded: a failed install"
    );
    // 1 wins over 11: a succeeded attempt beside an error.
    let both = response(ProbeResult::Inconclusive, &[Error, Succeeded], 7);
    assert_eq!(exit_code(0, &both), 1);
    let inconclusive = response(ProbeResult::Inconclusive, &[Blocked, Error], 7);
    assert_eq!(exit_code(0, &inconclusive), EXIT_INCONCLUSIVE);
    assert_eq!(EXIT_INCONCLUSIVE, 11);
    // A run that was not recorded never passes (TRU-004 not met).
    assert_eq!(
        exit_code(0, &response(ProbeResult::Pass, &[Blocked], 0)),
        11
    );
    // An unspecified result never passes.
    assert_eq!(
        exit_code(0, &response(ProbeResult::Unspecified, &[Blocked], 7)),
        11
    );
}

#[test]
fn the_table_has_one_row_per_attempt_and_never_a_body() {
    let r = response(ProbeResult::Pass, &[Blocked, Error], 3);
    let text = table(&r).render(false);
    for needle in [
        "ID", "FROM", "TARGET", "OUTCOME", "EVIDENCE", "P00", "P01", "blocked", "error", "EACCES",
    ] {
        assert!(text.contains(needle), "{needle}: {text}");
    }
    assert_eq!(text.lines().count(), 3, "a header and two rows");
}

#[test]
fn the_summary_names_the_result_and_where_it_is_recorded() {
    let r = response(ProbeResult::Fail, &[Blocked, Succeeded], 9);
    let s = summary(&r, 1);
    assert!(
        s.contains("Result: FAIL (1 blocked, 1 succeeded, 0 error) in 1234 ms"),
        "{s}"
    );
    assert!(s.contains("ledger seq 9, checkpoint seq 9"), "{s}");
    assert!(s.contains("Exit code: 1"), "{s}");
    assert!(s.contains("SUCCEEDED") || table(&r).render(false).contains("SUCCEEDED"));
}

// contract: TRU-003
// contract: TRU-004
#[test]
fn an_unrecorded_run_keeps_its_escape_and_never_passes() {
    // The ledger failed after an escape: the report still came back, and the escape wins.
    let escaped = response(ProbeResult::Fail, &[Blocked, Succeeded], 0);
    assert_eq!(exit_code(0, &escaped), 1);
    let s = summary(&escaped, 1);
    assert!(
        s.contains("NOT recorded: the ledger was unavailable"),
        "{s}"
    );
    assert!(s.contains("1 succeeded"), "{s}");
    // The entry landed but no checkpoint covers it: not a pass either.
    let mut uncovered = response(ProbeResult::Pass, &[Blocked], 7);
    uncovered.checkpoint_seq = 0;
    assert_eq!(exit_code(0, &uncovered), EXIT_INCONCLUSIVE);
    assert!(
        summary(&uncovered, 11).contains("ledger seq 7, NOT covered by a checkpoint"),
        "{}",
        summary(&uncovered, 11)
    );
}

// contract: TRU-003
#[test]
fn s3f8_a_pass_the_response_contradicts_is_never_exit_0() {
    let empty = response(ProbeResult::Pass, &[], 7);
    assert_eq!(exit_code(0, &empty), EXIT_INCONCLUSIVE, "no attempts");
    let unknown = RunProbeResponse {
        attempts: vec![ProbeAttempt {
            outcome: 9,
            ..attempt("P01", Blocked)
        }],
        ..response(ProbeResult::Pass, &[], 7)
    };
    assert_eq!(
        exit_code(0, &unknown),
        EXIT_INCONCLUSIVE,
        "an unknown outcome"
    );
    let mut twice = response(ProbeResult::Pass, &[Blocked, Blocked], 7);
    twice.attempts[1].id = twice.attempts[0].id.clone();
    assert_eq!(exit_code(0, &twice), EXIT_INCONCLUSIVE, "one attempt twice");
    let with_error = response(ProbeResult::Pass, &[Blocked, Error], 7);
    assert_eq!(exit_code(0, &with_error), EXIT_INCONCLUSIVE);
    // The JSON shows the verdict the CLI exits on beside the server's.
    let j = fort_cli::ops::probe::probe_json(&with_error).unwrap();
    assert_eq!(j["shown_result"], "PROBE_RESULT_INCONCLUSIVE", "{j}");
    assert!(summary(&with_error, 11).contains("Result: INCONCLUSIVE"));
    // An escape in the rows is a FAIL whatever the result says.
    let hidden = response(ProbeResult::Inconclusive, &[Blocked, Succeeded], 7);
    assert_eq!(exit_code(0, &hidden), 1);
    assert!(summary(&hidden, 1).contains("Result: FAIL"));
    assert_eq!(
        exit_code(0, &response(ProbeResult::Pass, &[Blocked, Blocked], 7)),
        0
    );
}

#[test]
fn the_client_deadline_is_the_server_maximum_plus_ten_seconds() {
    assert_eq!(fort_cli::ops::probe::CLIENT_DEADLINE.as_secs(), 900 + 10);
}

// contract: TRU-003
#[test]
fn a_probe_call_that_did_not_finish_is_exit_11() {
    use fort_cli::CliError;
    use fort_cli::ops::probe::call_failed;
    use tonic::Code;

    let rpc = |code, message: &str| CliError::Rpc {
        code,
        message: message.to_owned(),
    };
    let code_of = |doctor: u8, e: CliError| match call_failed(doctor, e) {
        CliError::Exit { code, .. } => code,
        CliError::Rpc { code, .. } => 100 + code as u8,
        other => panic!("unexpected {other:?}"),
    };
    // The server's own deadline, an unrecorded run and the client's local timeout: 11.
    assert_eq!(code_of(0, rpc(Code::DeadlineExceeded, "deadline")), 11);
    assert_eq!(code_of(0, rpc(Code::Unavailable, "ledger unavailable")), 11);
    let local = CliError::Connect("the call timed out after 910 s".to_owned());
    assert_eq!(code_of(0, local), 11);
    // A failed doctor check outranks everything else: 1, whatever went wrong with the probe.
    assert_eq!(code_of(1, rpc(Code::DeadlineExceeded, "deadline")), 1);
    assert_eq!(code_of(1, rpc(Code::PermissionDenied, "denied")), 1);
    assert_eq!(
        code_of(1, CliError::Connect("cannot reach the Fort API".to_owned())),
        1
    );
    // Everything else keeps its own mapping (3, 4, 7).
    let denied = call_failed(0, rpc(Code::PermissionDenied, "denied"));
    assert!(matches!(
        denied,
        CliError::Rpc {
            code: Code::PermissionDenied,
            ..
        }
    ));
    let down = call_failed(0, CliError::Connect("cannot reach the Fort API".to_owned()));
    assert!(matches!(down, CliError::Connect(_)));
    let busy = call_failed(0, rpc(Code::Unavailable, "runtime unavailable"));
    assert!(matches!(
        busy,
        CliError::Rpc {
            code: Code::Unavailable,
            ..
        }
    ));
}

// contract: OPS-011
#[test]
fn the_probe_connection_follows_the_doctors_choice_of_socket() {
    use fort_cli::ops::doctor::fortd::use_socket;
    // As root with the admin socket there, no login is needed: the socket is used.
    assert!(use_socket(false, true, true));
    // Not root, or no socket: the context's credential, unless `--socket` was given.
    assert!(!use_socket(false, false, true));
    assert!(!use_socket(false, true, false));
    assert!(use_socket(true, false, false));
}

#[test]
fn a_failed_probe_call_keeps_the_doctor_report_in_json() {
    use fort_cli::ops::probe::json_output;
    let doctor = r#"{"checks":[{"id":"D01","status":"ok"}],"exit":0}"#;
    let out = json_output(doctor, None).unwrap();
    assert_eq!(out["probe"], serde_json::Value::Null);
    assert_eq!(out["doctor"]["checks"][0]["id"], "D01");
    let out = json_output(doctor, Some(serde_json::json!({"result": "PASS"}))).unwrap();
    assert_eq!(out["probe"]["result"], "PASS");
}

// contract: TRU-003
#[tokio::test]
async fn a_refused_probe_call_still_prints_the_doctor_report_in_json() {
    use std::sync::{Arc, Mutex};
    // The fake API refuses `RunProbe` (UNIMPLEMENTED): `run` prints the doctor's report with
    // `"probe": null` on stdout, then returns the error.
    let dir = support::config_dir();
    let fake = support::Fake::signed_in(&dir).await;
    let out = Arc::new(Mutex::new(Vec::<u8>::new()));
    let err = Arc::new(Mutex::new(Vec::<u8>::new()));
    let ctx = support::ctx(&dir, "", None, out.clone(), err);
    let g = fort_cli::GlobalArgs {
        json: true,
        server: Some(fake.server()),
        ..Default::default()
    };
    let doctor = r#"{"checks":[{"id":"D01","status":"ok"}],"exit":0}"#;
    let r = fort_cli::ops::probe::run(&g, &ctx, "doctor text\n", doctor, 0, false).await;
    assert!(r.is_err(), "the refused call is still an error");
    let printed: serde_json::Value = serde_json::from_slice(&out.lock().unwrap()).unwrap();
    assert_eq!(printed["probe"], serde_json::Value::Null);
    assert_eq!(printed["doctor"]["checks"][0]["id"], "D01");
}
