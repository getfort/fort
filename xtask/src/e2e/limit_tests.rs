//! The per-test limit of `cargo xtask e2e` (SPA-508), against stand-in programs run with
//! `sh -c`. The waits are real time with wide margins: the poll interval only delays a stop and
//! never causes a false one, so a loaded machine cannot fail the passing cases. A killed orphan
//! stays a zombie in its process group until it is reaped, so group checks poll with a deadline.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::{
    Bound, Cancel, Current, TEST_LIMIT, marker, names_of, pump, run_bounded_to, run_with,
    signal_group,
};

const BOUND: Bound = Bound {
    limit: Duration::from_secs(2),
    grace: Duration::from_secs(1),
    poll: Duration::from_millis(50),
};

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn script(body: &str) -> Command {
    let mut c = Command::new("sh");
    c.args(["-c", body]);
    c
}

/// A scratch directory for pid files.
fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("limit-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Collects what is written to it.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A writer that fails every write (a closed pipe).
struct Broken;

impl std::io::Write for Broken {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("closed"))
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Err(std::io::Error::other("closed"))
    }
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

fn run(body: &str, listed: &[&str]) -> (crate::report::Result<bool>, Duration, Vec<u8>) {
    let out = Capture::default();
    let began = Instant::now();
    let got = run_with(
        &mut script(body),
        &names(listed),
        BOUND,
        Box::new(out.clone()),
        signal_group,
        &not_cancelled(),
    );
    let seen = out.0.lock().unwrap().clone();
    (got, began.elapsed(), seen)
}

fn not_cancelled() -> Arc<Cancel> {
    Arc::new(Cancel::default())
}

fn message(got: &crate::report::Result<bool>) -> String {
    match got {
        Err(e) => e.to_string(),
        Ok(v) => panic!("expected an error, got Ok({v})"),
    }
}

#[test]
fn marker_accepts_only_listed_names() {
    let n = names(&["a::b"]);
    assert_eq!(marker(b"test a::b ... ", &n), Some("a::b"));
    assert_eq!(marker(b"test a::b ... ok", &n), Some("a::b"));
    // libtest 1.95 prints the mode of a should_panic test between the name and the dots.
    assert_eq!(marker(b"test a::b - should panic ... ", &n), Some("a::b"));
    assert_eq!(marker(b"test other ... ", &n), None, "not listed");
    assert_eq!(marker(b"  test a::b ... ", &n), None, "indented");
    assert_eq!(marker(b"no test a::b ... ", &n), None, "not at the start");
    assert_eq!(marker(b"test a::b", &n), None, "no dots yet");
}

#[test]
fn a_hung_test_is_stopped_and_named() {
    let dir = scratch("hung");
    let pid = dir.join("pid");
    let (got, took, _) = run(
        &format!(
            "echo $$ > {}; printf 'test slow ... '; sleep 60",
            pid.display()
        ),
        &["slow"],
    );
    let text = message(&got);
    assert!(text.contains("slow") && text.contains("ran past"), "{text}");
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert!(group_gone(pid_of(&pid)), "the process group is still alive");
}

#[test]
fn a_hang_before_the_first_test_is_named() {
    let (got, took, _) = run("sleep 60", &["slow"]);
    let text = message(&got);
    assert!(text.contains("before the first test"), "{text}");
    assert!(took < Duration::from_secs(20), "{took:?}");
}

#[test]
fn a_passing_run_keeps_its_status_and_output() {
    let (got, _, seen) = run(
        "printf 'test a ... \\n'; printf 'test b ... \\n'",
        &["a", "b"],
    );
    assert!(got.unwrap());
    assert_eq!(String::from_utf8_lossy(&seen), "test a ... \ntest b ... \n");
    let (got, _, _) = run("printf 'test a ... \\n'; exit 1", &["a"]);
    assert!(!got.unwrap());
}

#[test]
fn the_clock_restarts_per_test_not_per_print() {
    // Each test is under the limit and the run as a whole is over it.
    let (got, took, _) = run(
        "printf 'test one ... '; sleep 1.2; printf 'ok\\n'; printf 'test two ... '; sleep 1.2; printf 'ok\\n'",
        &["one", "two"],
    );
    assert!(got.unwrap());
    assert!(took > Duration::from_secs(2), "{took:?}");
    // Printing the same marker again does not restart it.
    let (got, _, _) = run(
        "i=0; while [ $i -lt 16 ]; do printf 'test one ... \\n'; sleep 0.5; i=$((i+1)); done",
        &["one"],
    );
    let text = message(&got);
    assert!(
        text.contains("`one`") && text.contains("ran past"),
        "{text}"
    );
}

#[test]
fn a_term_ignoring_program_is_killed_after_the_grace() {
    let dir = scratch("term");
    let pid = dir.join("pid");
    let (got, took, _) = run(
        &format!(
            "trap '' TERM; echo $$ > {}; printf 'test t ... '; sleep 60",
            pid.display()
        ),
        &["t"],
    );
    assert!(message(&got).contains("`t`"));
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert!(group_gone(pid_of(&pid)), "the TERM-ignoring group survived");
}

#[test]
fn kill_is_sent_even_when_the_leader_exits_on_term() {
    // The leader dies on TERM; its child ignores TERM and holds the output.
    let dir = scratch("leader");
    let pid = dir.join("pid");
    let (got, took, _) = run(
        &format!(
            "echo $$ > {}; printf 'test x ... '; (trap '' TERM; sleep 60) & wait",
            pid.display()
        ),
        &["x"],
    );
    assert!(message(&got).contains("`x`"));
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert!(group_gone(pid_of(&pid)), "the child outlived the leader");
}

#[test]
fn a_leftover_helper_does_not_block_a_normal_exit() {
    // The suite exits 0 and leaves a helper holding the output.
    let dir = scratch("leftover");
    let pid = dir.join("pid");
    let (got, took, _) = run(
        &format!(
            "echo $$ > {}; printf 'test y ... \\n'; sleep 60 & exit 0",
            pid.display()
        ),
        &["y"],
    );
    assert!(got.unwrap());
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert!(group_gone(pid_of(&pid)), "the helper was left running");
}

#[test]
fn a_helper_that_left_the_group_does_not_block_the_result() {
    // `setpgrp` puts the helper outside the group, so it is not stopped, and it keeps the pipe.
    let dir = scratch("left");
    let helper = dir.join("helper");
    let (got, took, _) = run(
        &format!(
            "perl -e 'setpgrp(0,0); sleep 60' & echo $! > {}; printf 'test z ... '; sleep 60",
            helper.display()
        ),
        &["z"],
    );
    let text = message(&got);
    assert!(text.contains("`z`"), "{text}");
    assert!(took < Duration::from_secs(20), "{took:?}");
    // The helper is outside the group by design; the test ends it.
    let _ = Command::new("kill")
        .arg(pid_of(&helper).to_string())
        .status();
}

#[test]
fn a_failing_output_writer_does_not_hang_the_run() {
    // 200 KiB first (more than a pipe holds), then a test that hangs: the marker is still
    // read, so the run ends and names it.
    let got = run_with(
        &mut script("head -c 204800 /dev/zero | tr '\\0' x; printf '\\ntest late ... '; sleep 60"),
        &names(&["late"]),
        BOUND,
        Box::new(Broken),
        signal_group,
        &not_cancelled(),
    );
    assert!(message(&got).contains("`late`"));
}

#[test]
fn harness_limit_equals_the_nextest_e2e_profile() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let text = std::fs::read_to_string(root.join(".config/nextest.toml")).unwrap();
    let doc: toml::Table = text.parse().unwrap();
    let profile = &doc["profile"]["e2e"]["slow-timeout"];
    let period: u64 = profile["period"]
        .as_str()
        .unwrap()
        .trim_end_matches('s')
        .parse()
        .unwrap();
    let times = u64::try_from(profile["terminate-after"].as_integer().unwrap()).unwrap();
    assert_eq!(Duration::from_secs(period * times), TEST_LIMIT);
}

#[test]
fn names_of_reads_the_list() {
    let got = names_of(&mut script("printf 'a: test\\nb: test\\n'")).unwrap();
    assert_eq!(got, names(&["a", "b"]));
    assert!(names_of(&mut script("exit 3")).is_err(), "a failed list");
    assert!(names_of(&mut script("true")).is_err(), "no tests listed");
}

/// A signaller that cannot send anything (`kill` cannot be started).
fn no_signal(_: u32, _: &str) -> bool {
    false
}

#[test]
fn a_failing_signaller_does_not_hang_the_run() {
    // If `kill` cannot be run, the group cannot be signalled and a failed `kill -0` reads as an
    // empty group. The run must still end: the leader is killed directly and not waited for
    // without limit.
    let dir = scratch("nosignal");
    let helper = dir.join("helper");
    let began = Instant::now();
    let got = run_with(
        &mut script(&format!(
            "printf 'test s ... '; sleep 60 & echo $! > {}; wait",
            helper.display()
        )),
        &names(&["s"]),
        BOUND,
        Box::new(Capture::default()),
        no_signal,
        &not_cancelled(),
    );
    assert!(message(&got).contains("`s`"));
    assert!(
        began.elapsed() < Duration::from_secs(20),
        "{:?}",
        began.elapsed()
    );
    // The helper could not be signalled by design here; the test ends it.
    let _ = Command::new("kill")
        .arg(pid_of(&helper).to_string())
        .status();
}

#[test]
fn a_marker_split_across_reads_is_recognised() {
    let (got, _, _) = run(
        "printf 'test spl'; sleep 0.5; printf 'it ... '; sleep 60",
        &["split"],
    );
    let text = message(&got);
    assert!(
        text.contains("`split`") && text.contains("ran past"),
        "{text}"
    );
}

#[test]
fn an_interrupted_read_is_retried() {
    struct Once(Vec<std::io::Result<Vec<u8>>>);
    impl std::io::Read for Once {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.0.pop() {
                Some(Ok(bytes)) => {
                    buf[..bytes.len()].copy_from_slice(&bytes);
                    Ok(bytes.len())
                }
                Some(Err(e)) => Err(e),
                None => Ok(0),
            }
        }
    }
    let source = Once(vec![
        Ok(b"test a ... ".to_vec()),
        Err(std::io::ErrorKind::Interrupted.into()),
    ]);
    let current: Current = Arc::new(Mutex::new((None, Instant::now())));
    pump(
        source,
        Box::new(Capture::default()),
        &names(&["a"]),
        &current,
    );
    assert_eq!(current.lock().unwrap().0.as_deref(), Some("a"));
}

#[test]
fn a_cancelled_run_stops_the_group_and_says_so() {
    // The flag is what a signal sets: the run stops the program's group (terminate, grace,
    // kill) and returns an error saying it was cancelled.
    let dir = scratch("cancel");
    let pid = dir.join("pid");
    let cancel = not_cancelled();
    let flag = cancel.clone();
    let setter = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(500));
        flag.set();
    });
    let began = Instant::now();
    let got = run_with(
        &mut script(&format!(
            "echo $$ > {}; printf 'test c ... '; (trap '' TERM; sleep 60) & wait",
            pid.display()
        )),
        &names(&["c"]),
        BOUND,
        Box::new(Capture::default()),
        signal_group,
        &cancel,
    );
    setter.join().unwrap();
    let text = message(&got);
    assert!(text.contains("cancelled"), "{text}");
    assert!(
        began.elapsed() < Duration::from_secs(20),
        "{:?}",
        began.elapsed()
    );
    assert!(
        group_gone(pid_of(&pid)),
        "the cancelled run left its group alive"
    );
}

/// Real signals reach the whole test process, so these tests never overlap; nextest runs every
/// test in its own process, which keeps them away from the others.
static SIGNALS: Mutex<()> = Mutex::new(());

fn cancelled_by(signal: &str) {
    // A second signal to a process exits it (the watcher stays armed for the life of the
    // process), so tests that send real signals need a process each: nextest provides it.
    if std::env::var_os("NEXTEST").is_none() {
        eprintln!("skipped: real signals need one process per test (cargo nextest)");
        return;
    }
    let _alone = SIGNALS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = scratch(&format!("sig{signal}"));
    let pid = dir.join("pid");
    let me = std::process::id().to_string();
    let signal = signal.to_owned();
    let sender = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(800));
        let _ = Command::new("kill")
            .args([&format!("-{signal}"), &me])
            .status();
    });
    let began = Instant::now();
    let got = run_bounded_to(
        &mut script(&format!(
            "echo $$ > {}; printf 'test r ... '; sleep 60",
            pid.display()
        )),
        &names(&["r"]),
        Bound {
            limit: Duration::from_mins(5),
            ..BOUND
        },
        Box::new(Capture::default()),
    );
    sender.join().unwrap();
    let text = message(&got);
    assert!(text.contains("cancelled"), "{text}");
    assert!(
        began.elapsed() < Duration::from_secs(20),
        "{:?}",
        began.elapsed()
    );
    assert!(
        group_gone(pid_of(&pid)),
        "the group outlived the cancelled run"
    );
}

#[test]
fn ctrl_c_stops_the_test_program_too() {
    cancelled_by("INT");
}

#[test]
fn a_terminate_signal_stops_the_test_program_too() {
    cancelled_by("TERM");
}

/// The program a second-signal test signals: it registers the watcher and then blocks, as a
/// stalled finish step would. Ignored, so a normal run skips it; the test below starts it.
#[test]
#[ignore = "started by a_second_signal_exits_without_cleanup"]
fn second_signal_helper() {
    let _watcher = super::watch_cancel().unwrap();
    println!("ready");
    std::thread::sleep(Duration::from_mins(2));
}

#[test]
fn a_second_signal_exits_without_cleanup() {
    use std::io::BufRead;
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "e2e::limit::tests::second_signal_helper",
            "--nocapture",
        ])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let out = child.stdout.take().unwrap();
    let ready = std::io::BufReader::new(out)
        .lines()
        .map_while(Result::ok)
        .any(|l| l.contains("ready"));
    assert!(ready, "the helper never said it was ready");
    let pid = child.id().to_string();
    let signal = |name: &str| {
        let _ = Command::new("kill").args([name, &pid]).status();
    };
    // The first signal only cancels; the helper keeps running, as a stalled finish would.
    signal("-INT");
    std::thread::sleep(Duration::from_millis(500));
    assert!(child.try_wait().unwrap().is_none(), "one signal ended it");
    signal("-INT");
    let deadline = Instant::now() + Duration::from_secs(10);
    let code = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status.code();
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the second signal did not end the helper");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    assert_eq!(code, Some(130));
}
