//! `fort doctor`'s fortd checks (M15d, design/11 §3.6): D06 gateway health, D15 the ledger
//! (owner decision Q6: fortd's read-only `VerifyRange`) and D20 extension auth.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

#[path = "common/doctor.rs"]
mod doctor_host;

use doctor_host::{
    FakeDoctorApi, Installed, check, exit, healthy_metrics, no_match, ok, render_metrics,
};
use fort_cli::CliError;
use fort_cli::ops::doctor::fortd::{
    JOURNAL_ARGS, JOURNAL_GREP, METRICS_ARGS, TOKEN_EXPIRED, TOKEN_UNAVAILABLE,
};
use fort_cli::ops::doctor::{DoctorApi, Level, Report};
use fort_cli::ops::sys::{Sys as _, bin};
use fort_core::ledger::ts;
use fort_core::time::TimestampMs;
use fort_proto::v1::{
    Finding, GetRuntimeInfoResponse, LedgerEntry, QueryLedgerResponse, RuntimeExtension,
    StreamSummary, VerifyReport,
};
use tonic::Code;

/// The healthy metrics page of `host`'s clock.
fn healthy_text(host: &Installed) -> String {
    render_metrics(&healthy_metrics(host.now()))
}

/// An install whose metrics endpoint answers as a healthy fortd.
fn installed() -> Installed {
    let host = Installed::new();
    host.answer(bin::CURL, &METRICS_ARGS, ok(&healthy_text(&host)));
    host
}

/// A run over a store with the rollback flag clear (D15 reads it first, SEC-007).
fn run(host: &Installed, api: &FakeDoctorApi) -> Report {
    let (_, store) = doctor_host::fake_store();
    host.doctor(Ok(api as &dyn DoctorApi), Ok(&store), false)
}

fn ago(host: &Installed, ms: i64) -> String {
    ts::format(TimestampMs::from_millis(host.now().as_millis() - ms)).unwrap()
}

#[test]
fn doctor_d06_gateway() {
    let host = installed();
    let api = FakeDoctorApi::default();
    let d06 = check(&run(&host, &api), "D06");
    assert_eq!(d06.result, Level::Ok, "{d06:?}");

    // A missing extension fails, naming it.
    *api.runtime_info.lock().unwrap() = Ok(GetRuntimeInfoResponse {
        connected: true,
        governed: true,
        extensions: ["fort-mcp", "fort"]
            .iter()
            .map(|n| RuntimeExtension {
                configured_name: (*n).to_owned(),
                ..RuntimeExtension::default()
            })
            .collect(),
        ..GetRuntimeInfoResponse::default()
    });
    let d06 = check(&run(&host, &api), "D06");
    assert_eq!(d06.result, Level::Fail, "{d06:?}");
    assert!(d06.detail.contains("fort-audit"), "{d06:?}");

    // `/readyz` answering 503 fails before fortd is asked.
    host.fake.host(|h| h.readyz = false);
    let d06 = check(&run(&host, &FakeDoctorApi::default()), "D06");
    assert_eq!(d06.result, Level::Fail, "{d06:?}");
    assert!(d06.detail.contains("503"), "{d06:?}");
}

#[test]
fn doctor_d15_ledger() {
    let host = installed();
    let api = FakeDoctorApi::default();
    let d15 = check(&run(&host, &api), "D15");
    assert_eq!(d15.result, Level::Ok, "{d15:?}");
    assert!(d15.detail.contains("fort ledger export"), "{d15:?}");
    assert!(api.calls.lock().unwrap().contains(&"verify_range"));

    // Entries more than 120 s old with no checkpoint over them warn.
    *api.streams.lock().unwrap() = Ok(vec![StreamSummary {
        stream_id: "agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9C".into(),
        first_seq: 1,
        last_seq: 5,
        last_checkpoint_seq: 2,
        last_ts: ago(&host, 300_000),
        ..StreamSummary::default()
    }]);
    let d15 = check(&run(&host, &api), "D15");
    assert_eq!(d15.result, Level::Warn, "{d15:?}");
    assert!(d15.detail.contains("unsealed"), "{d15:?}");

    // A recent `loss` entry warns.
    *api.streams.lock().unwrap() = Ok(vec![]);
    *api.query.lock().unwrap() = Ok(QueryLedgerResponse {
        entries: vec![LedgerEntry {
            stream_id: "system".into(),
            seq: 9,
            ts: ago(&host, 60_000),
            kind: "loss".into(),
            ..LedgerEntry::default()
        }],
        ..QueryLedgerResponse::default()
    });
    let d15 = check(&run(&host, &api), "D15");
    assert_eq!(d15.result, Level::Warn, "{d15:?}");
    assert!(d15.detail.contains("loss"), "{d15:?}");

    // An invalid report fails.
    *api.verify.lock().unwrap() = Ok(VerifyReport {
        valid: false,
        findings: vec![Finding {
            code: "chain_break".into(),
            severity: "error".into(),
            stream_id: "system".into(),
            seq: 7,
            detail: "prev_hash mismatch".into(),
        }],
        ..VerifyReport::default()
    });
    let d15 = check(&run(&host, &api), "D15");
    assert_eq!(d15.result, Level::Fail, "{d15:?}");
    assert!(d15.detail.contains("chain_break"), "{d15:?}");

    // A fortd without `VerifyRange` (before M06g) fails, saying so.
    *api.verify.lock().unwrap() = Err(CliError::Rpc {
        code: Code::Unimplemented,
        message: "not implemented".into(),
    });
    let d15 = check(&run(&host, &api), "D15");
    assert_eq!(d15.result, Level::Fail, "{d15:?}");
    assert!(d15.detail.contains("UNIMPLEMENTED"), "{d15:?}");
}

/// design/04 §3.10's severities: only `error` (or an unknown one) fails D15.
#[test]
fn doctor_d15_verify_severities() {
    let host = installed();
    let api = FakeDoctorApi::default();
    // A valid report's warn and info findings (design/04 §3.10) warn, never fail.
    let finding = |code: &str, severity: &str| Finding {
        code: code.into(),
        severity: severity.into(),
        stream_id: "system".into(),
        ..Finding::default()
    };
    *api.verify.lock().unwrap() = Ok(VerifyReport {
        valid: true,
        findings: vec![
            finding("uncovered_tail", "warn"),
            finding("loss_recorded", "info"),
        ],
        ..VerifyReport::default()
    });
    let d15 = check(&run(&host, &api), "D15");
    assert_eq!(d15.result, Level::Warn, "{d15:?}");
    assert!(d15.detail.contains("uncovered_tail"), "{d15:?}");

    // An error finding fails, even in a report marked valid; so does an unknown severity.
    *api.verify.lock().unwrap() = Ok(VerifyReport {
        valid: true,
        findings: vec![finding("seq_gap", "error"), finding("new_code", "fatal")],
        ..VerifyReport::default()
    });
    let d15 = check(&run(&host, &api), "D15");
    assert_eq!(d15.result, Level::Fail, "{d15:?}");
    assert!(d15.detail.contains("seq_gap, new_code"), "{d15:?}");
}

/// D06 fails on an ungoverned runtime (RTM-007) and on an active global policy.
#[test]
fn doctor_d06_runtime_flags() {
    let host = installed();
    let api = FakeDoctorApi::default();
    assert_eq!(check(&run(&host, &api), "D06").result, Level::Ok);
    api.runtime_info.lock().unwrap().as_mut().unwrap().governed = false;
    let d06 = check(&run(&host, &api), "D06");
    assert_eq!(d06.result, Level::Fail, "{d06:?}");
    assert!(d06.detail.contains("not governed"), "{d06:?}");
    {
        let mut guard = api.runtime_info.lock().unwrap();
        let info = guard.as_mut().unwrap();
        info.governed = true;
        info.global_policy_active = true;
    }
    let d06 = check(&run(&host, &api), "D06");
    assert_eq!(d06.result, Level::Fail, "{d06:?}");
    assert!(d06.detail.contains("global policy"), "{d06:?}");
}

/// D20's journal read filters in journalctl, before the line limit, so ordinary output can
/// never push a match out; "no match" (exit 1, nothing printed) is clean, any other failure
/// fails.
#[test]
fn doctor_d20_journal_filter() {
    assert_eq!(JOURNAL_GREP, format!("{TOKEN_EXPIRED}|{TOKEN_UNAVAILABLE}"));
    let grep = JOURNAL_ARGS.iter().position(|a| *a == "--grep").unwrap();
    let lines = JOURNAL_ARGS.iter().position(|a| *a == "--lines").unwrap();
    assert_eq!(JOURNAL_ARGS.get(grep + 1), Some(&JOURNAL_GREP));
    assert!(grep < lines, "the filter is given with the limit");

    let host = installed();
    let api = FakeDoctorApi::default();
    host.answer(bin::JOURNALCTL, &JOURNAL_ARGS, no_match());
    assert_eq!(check(&run(&host, &api), "D20").result, Level::Ok);
    host.answer(bin::JOURNALCTL, &JOURNAL_ARGS, exit(1, "partial output"));
    assert_eq!(check(&run(&host, &api), "D20").result, Level::Fail);
    // journalctl exits 1 for every failure, and says why on stderr with nothing on stdout: that
    // is an unreadable journal, never a clean one (SPA-618).
    host.answer(bin::JOURNALCTL, &JOURNAL_ARGS, exit(1, ""));
    let d20 = check(&run(&host, &api), "D20");
    assert_eq!(d20.result, Level::Fail, "{d20:?}");
    assert!(
        d20.detail.contains("cannot read the gateway journal"),
        "{d20:?}"
    );
    host.answer(bin::JOURNALCTL, &JOURNAL_ARGS, exit(2, ""));
    assert_eq!(check(&run(&host, &api), "D20").result, Level::Fail);
}

/// D15 verifies the last 1,000 `system` entries, starting no earlier than the first one
/// retention kept.
#[test]
fn doctor_d15_verify_range_start() {
    let host = installed();
    let api = FakeDoctorApi::default();
    let system = |first_seq, last_seq| StreamSummary {
        stream_id: "system".into(),
        first_seq,
        last_seq,
        ..StreamSummary::default()
    };
    for ((first, last), from) in [((4_900, 5_000), 4_900), ((1, 5_000), 4_001), ((1, 5), 1)] {
        *api.streams.lock().unwrap() = Ok(vec![system(first, last)]);
        api.verified.lock().unwrap().clear();
        let _ = run(&host, &api);
        assert_eq!(
            *api.verified.lock().unwrap(),
            [("system".to_owned(), from, 0)],
            "first {first}, last {last}"
        );
    }
}

#[test]
fn doctor_d20_extension_auth() {
    let host = installed();
    let api = FakeDoctorApi::default();
    let d20 = check(&run(&host, &api), "D20");
    assert_eq!(d20.result, Level::Ok, "{d20:?}");

    // The journal strings in the last hour warn, and the lines are not printed.
    let line = format!("2026-11-03T10:00:00Z gateway: {TOKEN_EXPIRED} (kid abc)\n");
    host.answer(bin::JOURNALCTL, &JOURNAL_ARGS, ok(&line));
    let d20 = check(&run(&host, &api), "D20");
    assert_eq!(d20.result, Level::Warn, "{d20:?}");
    assert!(!d20.detail.contains("kid abc"), "{d20:?}");

    // No fort_degraded line at all is an unknown state: warn, never ok.
    host.answer(bin::JOURNALCTL, &JOURNAL_ARGS, no_match());
    host.answer(
        bin::CURL,
        &METRICS_ARGS,
        ok("# TYPE fort_up gauge\nfort_up 1\n"),
    );
    let d20 = check(&run(&host, &api), "D20");
    assert_eq!(d20.result, Level::Warn, "{d20:?}");
    assert!(d20.detail.contains("does not report"), "{d20:?}");

    // fortd reporting degraded fails.
    host.answer(
        bin::CURL,
        &METRICS_ARGS,
        ok("fort_degraded{reason=\"gateway_extension_auth\"} 1\n"),
    );
    let d20 = check(&run(&host, &api), "D20");
    assert_eq!(d20.result, Level::Fail, "{d20:?}");

    // A kid that does not derive from signing.pem fails.
    host.answer(bin::CURL, &METRICS_ARGS, ok(&healthy_text(&host)));
    host.answer(bin::JOURNALCTL, &JOURNAL_ARGS, ok(""));
    let kid = host.root.0.path("/etc/openshell/jwt/kid");
    std::fs::write(&kid, "0000000000000000\n").unwrap();
    let d20 = check(&run(&host, &api), "D20");
    assert_eq!(d20.result, Level::Fail, "{d20:?}");
    assert!(d20.detail.contains("does not match"), "{d20:?}");

    // Not root: the journal and key parts are skipped, the metric still counts.
    host.as_uid(1000);
    let before = host.cmds().len();
    let d20 = check(&run(&host, &api), "D20");
    assert_eq!(d20.result, Level::Ok, "{d20:?}");
    assert!(d20.detail.contains("need root"), "{d20:?}");
    assert!(
        !host.cmds()[before..]
            .iter()
            .any(|c| c.program == bin::JOURNALCTL),
        "the journal is read only as root"
    );

    // An unreadable metrics endpoint fails (fail closed).
    host.fail(
        bin::CURL,
        &METRICS_ARGS,
        fort_cli::ops::sys::SysError::BadOutput { program: bin::CURL },
    );
    let d20 = check(&run(&host, &api), "D20");
    assert_eq!(d20.result, Level::Fail, "{d20:?}");
}

#[test]
fn doctor_fortd_unavailable() {
    let host = installed();
    // The rollback flag is clear, so D15 reaches the API (SEC-007 reads the flag first).
    let (_, store) = doctor_host::fake_store();
    for uid in [0, 1000] {
        host.as_uid(uid);
        let report = host.doctor(Err("fortd is not reachable".into()), Ok(&store), false);
        for id in ["D06", "D15"] {
            let c = check(&report, id);
            assert_eq!(c.result, Level::Fail, "uid {uid}: {c:?}");
            assert!(c.detail.contains("not reachable"), "{c:?}");
        }
    }
}
