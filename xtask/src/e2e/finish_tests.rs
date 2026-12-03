//! The finish step of an in-place run (SPA-548): what a stalled command does to the verdict,
//! and source checks that keep every command in the step bounded.

use std::io;
use std::os::unix::process::ExitStatusExt;
use std::process::{ExitStatus, Output};
use std::time::Duration;

use fort_e2e::guardlog::Seen;

use super::teardown::Step;
use super::{Run, artefact_failure, combine, egress_with};
use crate::e2e::artefacts;

fn stall_step(step: &Step) -> io::Result<Output> {
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        format!(
            "`{}` ran past {}s and was stopped",
            step.hand,
            step.limit.as_secs()
        ),
    ))
}

#[allow(clippy::unnecessary_wraps)] // the shape of a runner's answer
fn answer(code: i32, stdout: &str) -> io::Result<Output> {
    Ok(Output {
        status: ExitStatus::from_raw(code << 8),
        stdout: stdout.as_bytes().to_vec(),
        stderr: b"docker said no".to_vec(),
    })
}

#[test]
fn the_network_audit_stalling_is_a_failure_not_a_clean_audit() {
    // contract: ENF-011
    // The audit's command stalls: a failure, never "no bad network".
    let failure = Run::network_failure_with(&stall_step).unwrap().to_string();
    assert!(
        failure.contains("could not run") && failure.contains("ran past 60s"),
        "{failure}"
    );
    // The same audit, answering, is clean or not by what it says.
    let ok = r#"[{"Name":"bridge","Driver":"bridge"}]"#;
    assert!(Run::network_failure_with(&|_| answer(0, ok)).is_none());
    let bad = r#"[{"Name":"mv","Driver":"macvlan"}]"#;
    assert!(
        Run::network_failure_with(&|_| answer(0, bad))
            .unwrap()
            .to_string()
            .contains("mv (macvlan)")
    );
    // No output, or a failing command, is a failure too (fail closed).
    assert!(Run::network_failure_with(&|_| answer(0, "")).is_some());
    let failed = Run::network_failure_with(&|_| answer(1, "[]"))
        .unwrap()
        .to_string();
    assert!(failed.contains("docker said no"), "{failed}");
}

#[test]
fn finish_reads_the_egress_evidence_once() {
    use std::cell::Cell;
    let reads = Cell::new(0);
    let dir = std::path::Path::new("/r/run1");
    let clean = egress_with(dir, &|| {
        reads.set(reads.get() + 1);
        Ok(Seen::default())
    });
    assert_eq!(reads.get(), 1);
    assert!(clean.failure.is_none() && clean.readable);
    // Unreadable evidence fails the run and leaves it incomplete.
    let unreadable = egress_with(dir, &|| Err("the kernel log is unreadable".to_owned()));
    assert!(!unreadable.readable);
    assert!(
        unreadable
            .failure
            .unwrap()
            .to_string()
            .contains("no evidence")
    );
    // The finish step calls the real reader in one place only.
    let finish = body_of(include_str!("run.rs"), "    fn finish(");
    assert_eq!(finish.matches("selftest::read").count(), 1, "{finish}");
}

#[test]
fn a_stalled_ledger_export_fails_the_run() {
    // contract: ENF-011
    let dir = std::env::temp_dir().join(format!("finish-ledger-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let all = artefacts::commands("/opt/fort/fort", &dir);
    // Only the guarded call (the ledger export) stalls; the evidence is otherwise collected.
    let notes = artefacts::collect_with(&dir, &all, &|_, guarded, _| {
        if guarded {
            Err(io::Error::new(io::ErrorKind::TimedOut, "ran past 5m"))
        } else {
            answer(0, "evidence")
        }
    });
    assert!(notes.contains("ledger-export.log: stalled"), "{notes}");
    assert!(artefact_failure(&notes).is_some());
    assert!(dir.join("journal.txt").exists() && dir.join("nft-ruleset.txt").exists());
    // A clean collection does not fail the run.
    let clean = artefacts::collect_with(&dir, &all, &|_, _, _| answer(0, "x"));
    assert!(artefact_failure(&clean).is_none(), "{clean}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn every_artefact_has_a_limit_and_the_limits_add_up() {
    let all = artefacts::commands("/opt/fort/fort", std::path::Path::new("/r/run1"));
    let limits: Vec<u64> = all.iter().map(|a| a.3.as_secs()).collect();
    assert_eq!(limits, [120, 60, 300, 60, 60, 30, 30]);
    assert!(all.iter().all(|a| a.3 > Duration::ZERO));
}

/// The text of the function that starts at the line beginning with `signature`, up to the
/// closing brace at the same indentation.
fn body_of<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source
        .lines()
        .scan(0, |at, l| {
            let from = *at;
            *at += l.len() + 1;
            Some((from, l))
        })
        .find(|(_, l)| l.starts_with(signature))
        .map_or_else(|| panic!("no function `{signature}`"), |(from, _)| from);
    let indent = signature.len() - signature.trim_start().len();
    let close = format!("\n{}}}\n", " ".repeat(indent));
    let rest = source.get(start..).unwrap();
    let end = rest
        .find(&close)
        .unwrap_or_else(|| panic!("`{signature}` has no end"));
    rest.get(..end).unwrap()
}

const SELFTEST: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../tests/e2e/harness/src/selftest.rs"
));

/// Every function of the finish step: its file, the file's text and the line that opens it.
fn finish_functions() -> Vec<(&'static str, &'static str, &'static str)> {
    vec![
        (
            "run.rs",
            include_str!("run.rs"),
            "    fn network_failure_with(",
        ),
        ("run.rs", include_str!("run.rs"), "    fn finish("),
        ("run.rs", include_str!("run.rs"), "    fn conclude("),
        ("run.rs", include_str!("run.rs"), "fn egress_with("),
        ("run.rs", include_str!("run.rs"), "fn stop_fort("),
        (
            "artefacts.rs",
            include_str!("artefacts.rs"),
            "pub fn collect(",
        ),
        (
            "artefacts.rs",
            include_str!("artefacts.rs"),
            "pub fn collect_with(",
        ),
        ("guard.rs", include_str!("guard.rs"), "pub fn remove_with("),
        ("guard.rs", include_str!("guard.rs"), "pub fn remove("),
        (
            "guard.rs",
            include_str!("guard.rs"),
            "pub fn table_still_present(",
        ),
        (
            "isolate.rs",
            include_str!("isolate.rs"),
            "pub fn restore_with(",
        ),
        ("isolate.rs", include_str!("isolate.rs"), "pub fn restore("),
        ("netns.rs", include_str!("netns.rs"), "pub fn remove_with("),
        ("netns.rs", include_str!("netns.rs"), "pub fn remove("),
        (
            "teardown.rs",
            include_str!("teardown.rs"),
            "pub fn teardown_all(",
        ),
        (
            "teardown.rs",
            include_str!("teardown.rs"),
            "pub fn run_steps(",
        ),
        ("selftest.rs", SELFTEST, "pub fn read_with("),
    ]
}

#[test]
fn no_finish_command_is_left_unbounded() {
    // contract: ENF-011
    // The unbounded names: a new call of one of them in the finish step fails the build.
    const UNBOUNDED: &[&str] = &[
        ".output(",
        ".status(",
        ".spawn(",
        "cmd::output(",
        "cmd::stdout(",
        "cmd::status(",
        "cli.run(",
        ".fort(",
        "host(",
        "host_stdout(",
    ];
    let checked = finish_functions();
    for (file, source, signature) in checked {
        let body = body_of(source, signature);
        for name in UNBOUNDED {
            assert!(
                !body.contains(name),
                "{file} `{}` calls `{name}`",
                signature.trim()
            );
        }
    }
}

#[test]
fn finish_still_runs_the_stall_handling() {
    // contract: ENF-011
    let run = include_str!("run.rs");
    let finish = body_of(run, "    fn finish(");
    for needed in [
        "network_failure_with",
        "artefacts::collect",
        "stop_fort",
        "self.conclude",
    ] {
        assert!(finish.contains(needed), "finish no longer calls `{needed}`");
    }
    // The teardown, its stalls and then the summary, in that order.
    let conclude = body_of(run, "    fn conclude(");
    let at = |needle: &str| {
        conclude
            .find(needle)
            .unwrap_or_else(|| panic!("conclude no longer calls `{needle}`"))
    };
    assert!(
        at("teardown::teardown_all") < at("teardown::record_stalls")
            && at("teardown::record_stalls") < at("summary::json"),
        "summary.json must be written after the stalls are in the failure"
    );
    let all = body_of(include_str!("teardown.rs"), "pub fn teardown_all(");
    for needed in [
        "sweep_steps",
        "guard::remove_with",
        "isolate::restore_with",
        "netns::remove_with",
        "guard::table_still_present",
    ] {
        assert!(
            all.contains(needed),
            "teardown_all no longer calls `{needed}`"
        );
    }
    // The watcher is registered before anything starts, so a signal during setup is seen.
    let start = body_of(run, "pub fn in_place(");
    let (cancel, setup) = (start.find("limit::cancel()?"), start.find("run_dir("));
    assert!(cancel.is_some() && cancel < setup, "{start}");
}

#[test]
fn the_finish_commands_never_share_a_unit_name() {
    // contract: ENF-011
    // Both finish `Cli`s used to start at `fort-e2e-cli-1`: a stalled export held the name
    // `fort down` needed. Each has its own base, and the real runners use them.
    use crate::e2e::run::DOWN_UNIT_BASE;
    const {
        assert!(artefacts::UNIT_BASE > 0 && DOWN_UNIT_BASE > 0);
        assert!(
            DOWN_UNIT_BASE >= artefacts::UNIT_BASE + 1000,
            "the ranges overlap"
        );
    }
    let real = body_of(include_str!("artefacts.rs"), "pub fn real()");
    assert!(real.contains("Cli::starting_at(UNIT_BASE)"), "{real}");
    let down = body_of(include_str!("run.rs"), "fn stop_fort(");
    assert!(down.contains("Cli::starting_at(DOWN_UNIT_BASE)"), "{down}");
}

#[test]
fn a_failed_suite_and_a_stalled_teardown_both_reach_the_error() {
    // contract: ENF-011
    // The suite failed, and then the teardown stalled and the guard is still up: the run's
    // error says both, so "remove it by hand" is not lost behind the suite's failure.
    let suite = Err(crate::report::XtaskError::E2e(
        "suite `smoke` failed".into(),
    ));
    let mut failure = None;
    let stalls = vec![
        "the guard is still up: table inet fort_e2e exists; by hand: nft delete table inet fort_e2e"
            .to_owned(),
    ];
    crate::e2e::teardown::record_stalls(&mut failure, &stalls);
    let text = combine(suite, failure.map_or(Ok(()), Err))
        .unwrap_err()
        .to_string();
    assert!(text.contains("suite `smoke` failed"), "{text}");
    assert!(
        text.contains("the guard is still up") && text.contains("by hand"),
        "{text}"
    );
    // One side alone, and neither.
    assert!(combine(Ok(()), Ok(())).is_ok());
    let only = combine(Err(crate::report::XtaskError::E2e("x".into())), Ok(()));
    assert!(only.unwrap_err().to_string().contains('x'));
}

#[test]
fn a_stalled_containers_artefact_fails_the_run() {
    // contract: ENF-011
    let dir = std::env::temp_dir().join(format!("finish-containers-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let all = artefacts::commands("/opt/fort/fort", &dir);
    // Only `containers.json` stalls; the others are collected.
    let notes = artefacts::collect_with(&dir, &all, &|argv, _, _| {
        if argv.join(" ").contains("docker ps") {
            Err(io::Error::new(io::ErrorKind::TimedOut, "ran past 1m"))
        } else {
            answer(0, "evidence")
        }
    });
    let failure = artefact_failure(&notes).expect("a stalled artefact must fail the run");
    assert!(failure.to_string().contains("containers.json"), "{failure}");
    assert!(dir.join("listeners.txt").exists());
    // A command that only exited non-zero is noted, not a failure.
    let quick = artefacts::collect_with(&dir, &all, &|argv, _, _| {
        answer(i32::from(argv.join(" ").contains("docker ps")), "")
    });
    assert!(quick.contains("containers.json: exit"), "{quick}");
    assert!(artefact_failure(&quick).is_none(), "{quick}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_stalled_teardown_after_a_passing_suite_saves_passed_false() {
    // contract: ENF-011
    use crate::e2e::{Opts, summary};
    let dir = std::env::temp_dir().join(format!("finish-summary-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let opts = Opts {
        suite: "smoke".into(),
        keep: false,
    };
    let saved = |stall: bool| {
        let mut run = Run {
            root: std::path::Path::new("/r"),
            opts: &opts,
            dir: dir.clone(),
            stubs: Vec::new(),
            staged: None,
            done: summary::PLANNED.to_vec(),
            accepted: Vec::new(),
            blocked_only: false,
        };
        let runner = |s: &Step| {
            if stall && s.hand.starts_with("nft delete") {
                stall_step(s)
            } else if s.hand.starts_with("nft list table") {
                // The table is gone: what nft says, naming it.
                Ok(Output {
                    status: ExitStatus::from_raw(1 << 8),
                    stdout: Vec::new(),
                    stderr: b"Error: No such file or directory\nlist table inet fort_e2e\n"
                        .to_vec(),
                })
            } else {
                answer(1, "")
            }
        };
        let got = run.conclude(true, None, ((0, 0), &[]), (&dir, &runner));
        let json: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("summary.json")).unwrap())
                .unwrap();
        (got.is_ok(), json["passed"].as_bool().unwrap())
    };
    assert_eq!(saved(false), (true, true), "a clean teardown keeps passed");
    assert_eq!(saved(true), (false, false), "a stalled teardown must not");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn finish_leaves_the_escape_record_for_the_release_gate() {
    // contract: TRU-003
    // The finish step's run-folder cleanups, on a security run that staged the escape binary.
    let dir = std::env::temp_dir().join(format!("finish-escape-record-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let escape = crate::e2e::escape::STAGED_NAME;
    std::fs::write(dir.join(escape), "escape fortd").unwrap();
    let sha = crate::release::sums::sha256_hex(b"escape fortd");
    let record = crate::e2e::escape::RECORD;
    std::fs::write(dir.join(record), format!("{sha}\n")).unwrap();
    crate::e2e::modelca::cleanup(&dir);
    crate::e2e::escape::remove_private_inputs(&dir);
    // The binary is gone; its record stays, readable by the release gate.
    assert!(!dir.join(escape).exists());
    let staged = crate::e2e::escape::staged_sha256(&dir).unwrap();
    assert_eq!(staged, Some(sha));
    // Those two are the only run-folder cleanups the finish step makes, and neither, nor
    // anything else in `run.rs`, names the record.
    let finish = body_of(include_str!("run.rs"), "    fn finish(");
    assert_eq!(finish.matches("::cleanup(").count(), 1, "{finish}");
    assert_eq!(finish.matches("remove_private_inputs(").count(), 1);
    assert!(!finish.contains("remove_file") && !finish.contains("remove_dir"));
    assert!(!include_str!("run.rs").contains("RECORD"));
    let _ = std::fs::remove_dir_all(&dir);
}
