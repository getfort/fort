//! The bounded runner (SPA-548), against stand-in programs run with `sh -c`. The waits are real
//! time with wide margins: a limit only delays a stop and never causes a false one. A killed
//! orphan stays a zombie in its group until it is reaped, so group checks poll with a deadline.

use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use super::{Bound, Proc, describe, run_within, stalled, stop_group};

const SHORT: Bound = Bound {
    limit: Duration::from_secs(1),
    grace: Duration::from_millis(300),
};

fn script(body: &str) -> Command {
    let mut c = Command::new("sh");
    c.args(["-c", body]);
    c
}

/// A scratch directory for pid files.
fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bounded-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pid_of(file: &Path) -> u32 {
    std::fs::read_to_string(file)
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// Whether process group `pid` still has a member.
fn group_alive(pid: u32) -> bool {
    Command::new("kill")
        .args(["-0", "--", &format!("-{pid}")])
        .output()
        .unwrap()
        .status
        .success()
}

/// Waits up to 10 s for the group to empty.
fn group_gone(pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if !group_alive(pid) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn nothing(_: Option<u32>) {}

fn timed_out(got: &io::Result<std::process::Output>) -> String {
    match got {
        Err(e) if stalled(e) => e.to_string(),
        other => panic!("expected a stall, got {other:?}"),
    }
}

#[test]
fn a_stalled_command_is_stopped_and_named() {
    let dir = scratch("stalled");
    let pid = dir.join("pid");
    let mut command = script(&format!("echo $$ > {}; sleep 60", pid.display()));
    let began = Instant::now();
    let got = run_within(&mut command, SHORT, &nothing);
    let text = timed_out(&got);
    assert!(
        text.contains("sleep 60") && text.contains("ran past 1s"),
        "{text}"
    );
    assert!(
        began.elapsed() < Duration::from_secs(20),
        "{:?}",
        began.elapsed()
    );
    assert!(group_gone(pid_of(&pid)), "the process group is still alive");
}

#[test]
fn a_quick_command_keeps_its_output_status_and_stderr() {
    let out = run_within(
        &mut script("echo out; echo err >&2; exit 3"),
        SHORT,
        &nothing,
    )
    .unwrap();
    assert_eq!(out.status.code(), Some(3));
    assert_eq!(out.stdout, b"out\n");
    assert_eq!(out.stderr, b"err\n");
}

#[test]
fn a_chatty_command_does_not_look_stalled() {
    // A pipe nobody reads fills at 64 KiB and blocks the writer: 200 KiB on each stream.
    let out = run_within(
        &mut script("head -c 204800 /dev/zero; head -c 204800 /dev/zero >&2"),
        Bound {
            limit: Duration::from_secs(30),
            ..SHORT
        },
        &nothing,
    )
    .unwrap();
    assert!(out.status.success());
    assert_eq!((out.stdout.len(), out.stderr.len()), (204_800, 204_800));
}

#[test]
fn a_term_ignoring_command_is_killed_after_the_grace() {
    let dir = scratch("term");
    let pid = dir.join("pid");
    let got = run_within(
        &mut script(&format!(
            "trap '' TERM; echo $$ > {}; sleep 60",
            pid.display()
        )),
        SHORT,
        &nothing,
    );
    timed_out(&got);
    assert!(group_gone(pid_of(&pid)), "the TERM-ignoring group survived");
}

#[test]
fn the_kill_is_sent_even_when_the_leader_exits_on_term() {
    // The leader dies on TERM; its child ignores TERM and holds the pipes.
    let dir = scratch("leader");
    let pid = dir.join("pid");
    let got = run_within(
        &mut script(&format!(
            "echo $$ > {}; (trap '' TERM; sleep 60) & wait",
            pid.display()
        )),
        SHORT,
        &nothing,
    );
    timed_out(&got);
    assert!(group_gone(pid_of(&pid)), "the child outlived the leader");
}

#[test]
fn a_helper_left_after_a_normal_exit_does_not_hang_the_call() {
    // The command exits 0 and leaves a helper holding the pipes.
    let dir = scratch("leftover");
    let pid = dir.join("pid");
    let began = Instant::now();
    let out = run_within(
        &mut script(&format!("echo $$ > {}; sleep 60 & exit 0", pid.display())),
        SHORT,
        &nothing,
    )
    .unwrap();
    assert!(out.status.success());
    assert!(
        began.elapsed() < Duration::from_secs(20),
        "{:?}",
        began.elapsed()
    );
    assert!(group_gone(pid_of(&pid)), "the helper was left running");
}

#[test]
fn a_helper_outside_the_group_does_not_hang_the_call() {
    // `setpgrp` puts the helper outside the group, so it is not stopped, and it keeps the
    // pipes for 4 s: the call must return after the grace, not when the pipes close.
    let began = Instant::now();
    let out = run_within(
        &mut script("perl -e 'setpgrp(0,0); sleep 4' & echo done"),
        Bound {
            limit: Duration::from_secs(30),
            grace: Duration::from_millis(300),
        },
        &nothing,
    )
    .unwrap();
    assert!(out.status.success());
    assert!(
        began.elapsed() < Duration::from_secs(3),
        "{:?}",
        began.elapsed()
    );
}

#[test]
fn a_missing_program_is_a_spawn_error_not_a_stall() {
    let mut command = Command::new("fort-e2e-no-such-program");
    let e = run_within(&mut command, SHORT, &nothing).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::NotFound);
    assert!(!stalled(&e));
}

/// Records every call of the tracker.
fn tracked(
    command: &mut Command,
    bound: Bound,
) -> (io::Result<std::process::Output>, Vec<Option<u32>>) {
    let calls = Mutex::new(Vec::new());
    let got = run_within(command, bound, &|g| calls.lock().unwrap().push(g));
    (got, calls.into_inner().unwrap())
}

#[test]
fn the_running_group_is_reported_and_then_cleared() {
    let dir = scratch("track");
    let pid = dir.join("pid");
    // A normal run: the group is the command's own pid, then cleared.
    let (got, calls) = tracked(&mut script(&format!("echo $$ > {}", pid.display())), SHORT);
    got.unwrap();
    assert_eq!(calls, [Some(pid_of(&pid)), None]);
    // A stall: the same.
    let (got, calls) = tracked(
        &mut script(&format!("echo $$ > {}; sleep 60", pid.display())),
        SHORT,
    );
    timed_out(&got);
    assert_eq!(calls, [Some(pid_of(&pid)), None]);
    // A spawn error never tracked anything.
    let (got, calls) = tracked(&mut Command::new("fort-e2e-no-such-program"), SHORT);
    assert!(got.is_err());
    assert!(calls.iter().all(Option::is_none), "{calls:?}");
}

#[test]
fn describe_shows_the_program_and_its_arguments() {
    let mut c = Command::new("nft");
    c.args(["delete", "table"]);
    assert_eq!(describe(&c), "nft delete table");
}

/// A child that a kill does not end (stuck in uninterruptible I/O), or that ends after it.
struct Stuck {
    killed: bool,
    dies_on_kill: bool,
}

impl Proc for Stuck {
    fn id(&self) -> u32 {
        1
    }
    fn try_wait(&mut self) -> io::Result<Option<std::process::ExitStatus>> {
        use std::os::unix::process::ExitStatusExt;
        Ok((self.killed && self.dies_on_kill).then(|| std::process::ExitStatus::from_raw(9)))
    }
    fn kill(&mut self) -> io::Result<()> {
        self.killed = true;
        Ok(())
    }
}

#[test]
fn a_child_that_outlives_the_kill_does_not_hang_the_call() {
    // contract: ENF-011
    let grace = Duration::from_millis(300);
    let began = Instant::now();
    let mut stuck = Stuck {
        killed: false,
        dies_on_kill: false,
    };
    // The group signals "work" (the group is still there), the child never exits.
    let reaped = stop_group(&mut stuck, grace, &|_, _| true);
    assert!(!reaped, "an unreapable child cannot be reported as reaped");
    assert!(stuck.killed, "the kill was still sent");
    // TERM wait plus reap wait, each at most the grace, and nothing unbounded.
    assert!(
        began.elapsed() < Duration::from_secs(5),
        "{:?}",
        began.elapsed()
    );
    let mut dies = Stuck {
        killed: false,
        dies_on_kill: true,
    };
    assert!(stop_group(&mut dies, grace, &|_, _| false));
}
