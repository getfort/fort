//! The finish step's teardown as data (SPA-548), over a fake runner: no test runs `nft`,
//! `systemctl` or `ip`, and none touches `/run/systemd` or `/etc/systemd`.

use std::cell::RefCell;
use std::io;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::{Step, limit, record_stalls, run_steps, sweep_steps, teardown_all};
use crate::e2e::{guard, isolate, netns};
use crate::report::XtaskError;

/// Records every step and stalls the ones whose command line contains a marker. Everything
/// else exits 1 (nothing to remove: normal), except `nft list table`, which exits 0 while the
/// table is `present`.
struct Fake {
    seen: RefCell<Vec<String>>,
    stalls: Vec<&'static str>,
    present: bool,
}

impl Fake {
    fn new(stalls: &[&'static str]) -> Self {
        Self {
            seen: RefCell::new(Vec::new()),
            stalls: stalls.to_vec(),
            present: false,
        }
    }

    fn run(&self, step: &Step) -> io::Result<Output> {
        self.seen.borrow_mut().push(step.hand.clone());
        if self.stalls.iter().any(|s| step.hand.contains(s)) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                format!(
                    "`{}` ran past {}s and was stopped",
                    step.hand,
                    step.limit.as_secs()
                ),
            ));
        }
        let code = i32::from(!(self.present && step.hand.starts_with("nft list table")));
        Ok(Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: Vec::new(),
            // What nft says about a table that is not there.
            stderr: if step.hand.starts_with("nft list table") {
                b"Error: No such file or directory\nlist table inet fort_e2e\n".to_vec()
            } else {
                b"nothing to do".to_vec()
            },
        })
    }

    fn seen(&self) -> Vec<String> {
        self.seen.borrow().clone()
    }
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("teardown-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn run_steps_runs_every_step_and_reports_each_stall() {
    // contract: ENF-011
    let steps = [
        Step::new(&["tool-a", "x"], 5),
        Step::new(&["tool-b"], 5),
        Step::new(&["tool-c"], 5),
    ];
    let fake = Fake::new(&["tool-a"]);
    let stalls = run_steps(&steps, &|s| fake.run(s));
    // The later steps ran although the first stalled; the stall carries its hand command; a
    // non-zero exit (tool-b, tool-c) is ignored.
    assert_eq!(fake.seen(), ["tool-a x", "tool-b", "tool-c"]);
    assert_eq!(stalls.len(), 1, "{stalls:?}");
    assert!(stalls[0].contains("tool-a x") && stalls[0].ends_with("by hand: tool-a x"));
    // A step that cannot be started is ignored too (nft is missing: nothing to remove).
    let missing = run_steps(&steps, &|_| Err(io::Error::from(io::ErrorKind::NotFound)));
    assert!(missing.is_empty());
    // Every one stalling is every one reported.
    assert_eq!(run_steps(&steps, &|s| Fake::new(&["tool"]).run(s)).len(), 3);
}

#[test]
fn record_stalls_sets_the_failure_and_keeps_an_earlier_one() {
    // contract: ENF-011
    let mut none: Option<XtaskError> = None;
    record_stalls(&mut none, &[]);
    assert!(none.is_none(), "no stall, no failure");
    record_stalls(
        &mut none,
        &["nft delete table: stalled".into(), "second".into()],
    );
    let text = none.as_ref().unwrap().to_string();
    assert!(
        text.contains("teardown stalled") && text.contains("nft delete table"),
        "{text}"
    );
    // Every stall is named, not only the first.
    assert!(text.contains("(2)") && text.contains("second"), "{text}");
    // An earlier failure stays first, and the stall lines are still in the error.
    let mut earlier = Some(XtaskError::E2e("suite failed".into()));
    record_stalls(&mut earlier, &["the guard is still up".into()]);
    let text = earlier.unwrap().to_string();
    assert!(
        text.contains("suite failed") && text.contains("the guard is still up"),
        "{text}"
    );
    assert!(text.find("suite failed") < text.find("the guard"), "{text}");
}

#[test]
fn guard_remove_reports_a_stall() {
    // contract: ENF-011
    let steps = guard::remove_steps();
    assert_eq!(steps.len(), 1);
    assert_eq!(
        steps[0].argv,
        ["nft", "delete", "table", "inet", "fort_e2e"]
    );
    assert_eq!(steps[0].limit, Duration::from_secs(30));
    let fake = Fake::new(&["nft delete"]);
    let stalls = guard::remove_with(&|s| fake.run(s));
    assert_eq!(stalls.len(), 1);
    assert!(
        stalls[0].contains("by hand: nft delete table inet fort_e2e"),
        "{stalls:?}"
    );
    assert!(guard::remove_with(&|s| Fake::new(&[]).run(s)).is_empty());
}

#[test]
fn isolate_restore_reports_a_stall() {
    // contract: ENF-011
    let steps = isolate::restore_steps();
    let lines: Vec<(String, u64)> = steps
        .iter()
        .map(|s| (s.hand.clone(), s.limit.as_secs()))
        .collect();
    assert_eq!(
        lines,
        [
            ("systemctl daemon-reload".to_owned(), 60),
            (
                "systemctl restart containerd.service docker.service".to_owned(),
                180
            ),
        ]
    );
    // The drop-ins are in a temporary directory, never in /run/systemd.
    let dir = scratch("restore");
    let unit = guard::UNITS[0];
    let dropin = dir.join(format!("{unit}.d/fort-e2e.conf"));
    std::fs::create_dir_all(dropin.parent().unwrap()).unwrap();
    std::fs::write(&dropin, "[Service]\n").unwrap();
    let fake = Fake::new(&["daemon-reload"]);
    let stalls = isolate::restore_with(&dir, &|s| fake.run(s));
    assert!(!dropin.exists(), "the drop-in was not removed");
    assert_eq!(
        fake.seen().len(),
        2,
        "the restart still ran after the reload stalled"
    );
    assert_eq!(stalls.len(), 1);
    assert!(
        stalls[0].contains("by hand: systemctl daemon-reload"),
        "{stalls:?}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn netns_remove_reports_a_stall() {
    // contract: ENF-011
    let steps = netns::remove_steps();
    let hands: Vec<String> = steps.iter().map(|s| s.hand.clone()).collect();
    assert_eq!(hands.len(), 6);
    assert!(
        hands[..3]
            .iter()
            .all(|h| h.starts_with("iptables -D DOCKER-USER "))
    );
    assert_eq!(
        &hands[3..],
        [
            "ip netns del fort-e2e-dns",
            "ip link del fe2e-h",
            "ip link del fe2e-fake"
        ]
    );
    assert!(steps.iter().all(|s| s.limit == Duration::from_secs(30)));
    let fake = Fake::new(&["ip netns del"]);
    let stalls = netns::remove_with(&|s| fake.run(s));
    assert_eq!(fake.seen().len(), 6, "every step ran");
    assert_eq!(stalls.len(), 1);
    assert!(
        stalls[0].contains("by hand: ip netns del fort-e2e-dns"),
        "{stalls:?}"
    );
}

#[test]
fn teardown_all_runs_every_part_when_the_first_stalls() {
    // contract: ENF-011
    let dir = scratch("all");
    let fake = Fake::new(&["systemctl kill"]);
    let stalls = teardown_all(&dir, &|s| fake.run(s));
    let seen = fake.seen();
    // The sweep of guarded calls first, the guard, the isolation, the namespace, and the
    // check that the table is gone, last.
    assert!(
        seen[0].starts_with("systemctl kill --signal=KILL fort-e2e-cli-*.service"),
        "{seen:?}"
    );
    let at = |needle: &str| seen.iter().position(|l| l.starts_with(needle)).unwrap();
    assert!(at("nft delete table") < at("systemctl daemon-reload"));
    assert!(at("systemctl restart") < at("iptables -D"));
    assert!(at("ip link del fe2e-fake") < at("nft list table"));
    assert_eq!(seen.len(), 1 + 1 + 2 + 6 + 1, "{seen:?}");
    assert_eq!(stalls.len(), 1, "{stalls:?}");
    assert_eq!(sweep_steps()[0].limit, Duration::from_secs(30));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_guard_table_that_is_still_there_fails_the_run() {
    // contract: ENF-011
    let dir = scratch("present");
    let mut fake = Fake::new(&[]);
    fake.present = true;
    let stalls = teardown_all(&dir, &|s| fake.run(s));
    assert_eq!(stalls.len(), 1, "{stalls:?}");
    assert!(stalls[0].contains("the guard is still up"), "{stalls:?}");
    let mut failure = None;
    record_stalls(&mut failure, &stalls);
    assert!(
        failure.is_some(),
        "a guard that is still up must fail the run"
    );
    // The table gone: nothing to report. A check that stalls cannot say, so it is reported.
    assert!(teardown_all(&dir, &|s| Fake::new(&[]).run(s)).is_empty());
    let stalled = guard::table_still_present(&|s| Fake::new(&["nft list"]).run(s));
    assert!(
        stalled
            .unwrap()
            .contains("by hand: nft list table inet fort_e2e")
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn leftover_state_that_cannot_be_removed_stops_setup() {
    // contract: ENF-011
    assert!(super::stalls_to_error(&[]).is_ok());
    let e = super::stalls_to_error(&["nft delete table: stalled".to_owned()]).unwrap_err();
    assert!(e.to_string().contains("could not be removed"), "{e}");
}

/// The program the second-signal test signals: it registers the process-wide watcher, runs one
/// bounded step that never ends (as a stalled `docker` would), and says so on stdout when its
/// `Cancel` is hit. Ignored, so a normal run skips it; the test below starts it.
#[test]
#[ignore = "started by the_second_signal_kills_the_running_finish_command"]
fn finish_signal_helper() {
    let cancel = limit::cancel().unwrap();
    let pidfile = std::env::var("FORT_TEST_PIDFILE").unwrap();
    std::thread::spawn(move || {
        while !cancel.hit() {
            std::thread::sleep(Duration::from_millis(20));
        }
        println!("hit");
    });
    println!("ready");
    let step = Step {
        argv: ["sh", "-c", &format!("echo $$ > {pidfile}; sleep 60")]
            .map(str::to_owned)
            .to_vec(),
        limit: Duration::from_mins(5),
        hand: "sleep 60".to_owned(),
    };
    let _ = super::real()(&step);
    println!("returned");
}

/// Waits up to 10 s for `line` on the helper's stdout.
fn wait_for(lines: &mpsc::Receiver<String>, line: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(got) = lines.recv_timeout(Duration::from_millis(100))
            && got.contains(line)
        {
            return;
        }
    }
    panic!("the helper never printed `{line}`");
}

fn group_gone(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        let alive = Command::new("kill")
            .args(["-0", "--", &format!("-{pid}")])
            .output()
            .unwrap()
            .status
            .success();
        if !alive {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn the_second_signal_kills_the_running_finish_command() {
    // contract: ENF-011
    use std::io::BufRead;
    let pidfile = scratch("second").join("pid");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "e2e::teardown::tests::finish_signal_helper",
            "--nocapture",
        ])
        .env("FORT_TEST_PIDFILE", &pidfile)
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let (send, lines) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            let _ = send.send(line);
        }
    });
    wait_for(&lines, "ready");
    let deadline = Instant::now() + Duration::from_secs(10);
    while !pidfile.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let sleeper: u32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let pid = child.id().to_string();
    let signal = || {
        let _ = Command::new("kill").args(["-INT", &pid]).status();
    };
    // The first signal is noted and changes nothing: the step is bounded and teardown must run.
    signal();
    wait_for(&lines, "hit");
    std::thread::sleep(Duration::from_millis(300));
    assert!(child.try_wait().unwrap().is_none(), "one signal ended it");
    signal();
    let deadline = Instant::now() + Duration::from_secs(10);
    let code = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status.code();
        }
        assert!(
            Instant::now() < deadline,
            "the second signal did not end the helper"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(code, Some(130));
    assert!(group_gone(sleeper), "the running command was left behind");
    let _ = std::fs::remove_dir_all(Path::new(&pidfile).parent().unwrap());
}

#[test]
fn teardown_all_reports_a_stall_from_every_part() {
    // contract: ENF-011
    // One part at a time stalls: the sweep, the guard, the isolation, the namespace, the
    // table check. Each comes back through `teardown_all` (a part whose result were dropped
    // there would not).
    let dir = scratch("each-part");
    for marker in [
        "systemctl kill",
        "nft delete table",
        "systemctl daemon-reload",
        "systemctl restart",
        "iptables -D",
        "ip netns del",
        "ip link del fe2e-fake",
        "nft list table",
    ] {
        let fake = Fake::new(&[marker]);
        let stalls = teardown_all(&dir, &|s| fake.run(s));
        assert!(
            stalls.iter().any(|s| s.contains(marker)),
            "a stall of `{marker}` was lost: {stalls:?}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn a_table_check_that_cannot_run_is_unknown_state_and_fails() {
    // contract: ENF-011
    let line = guard::table_still_present(&|_| Err(io::Error::from(io::ErrorKind::NotFound)));
    let line = line.expect("an unrunnable check must not look like a gone guard");
    assert!(line.contains("guard state unknown"), "{line}");
    let mut failure = None;
    record_stalls(&mut failure, &[line]);
    assert!(failure.is_some());
}

/// What `nft list table` answers: exit `code` (a signal when `None`), saying `stderr`.
fn nft_says(code: Option<i32>, stderr: &str) -> Output {
    Output {
        status: ExitStatus::from_raw(code.map_or(9, |c| c << 8)),
        stdout: Vec::new(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

#[test]
fn only_positive_evidence_that_the_table_is_gone_counts() {
    // contract: ENF-011
    let gone = |code, said: &str| guard::table_still_present(&|_| Ok(nft_says(code, said)));
    // nft's two ways of saying the table is not there, naming this table.
    assert!(
        gone(
            Some(1),
            "Error: No such file or directory\nlist table inet fort_e2e\n"
        )
        .is_none()
    );
    assert!(gone(Some(1), "table inet fort_e2e does not exist").is_none());
    // The table is there.
    assert!(gone(Some(0), "").unwrap().contains("the guard is still up"));
    // Every other exit is "unknown", and says how to remove the table by hand.
    for (code, said) in [
        (Some(1), "Error: Operation not permitted"),
        (Some(1), "Error: Could not process rule: Netlink error"),
        (Some(1), ""),
        // The right words, for another table.
        (
            Some(1),
            "Error: No such file or directory\nlist table inet other",
        ),
        // Killed by a signal: no exit status, whatever it printed.
        (
            None,
            "Error: No such file or directory\nlist table inet fort_e2e",
        ),
    ] {
        let line = gone(code, said).unwrap_or_else(|| panic!("{code:?} {said:?} looked gone"));
        assert!(line.contains("guard state unknown"), "{line}");
        assert!(
            line.contains("by hand: nft delete table inet fort_e2e"),
            "{line}"
        );
    }
}
