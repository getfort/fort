//! A time limit on every end-to-end test (SPA-508). The suite's test program runs with one test
//! thread, so the test being run is the last `test <name> ... ` marker it printed; a test that
//! runs past [`TEST_LIMIT`] gets its process group stopped, and the run fails naming it.

use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use crate::cmd;
use crate::report::{Result, XtaskError};

/// The most one test may run: the `e2e` profile of `.config/nextest.toml` (`period` ×
/// `terminate-after`), which a test keeps in step. The ops suite alone gets
/// [`super::slowest::OPS_LIMIT`] under `cargo xtask e2e` (SPA-681).
pub const TEST_LIMIT: Duration = Duration::from_mins(30);

/// The clocks of a bounded run.
#[derive(Clone, Copy, Debug)]
pub struct Bound {
    /// The most one test (or the time before the first test) may run.
    pub limit: Duration,
    /// How long a terminate signal gets before the kill.
    pub grace: Duration,
    /// How often the run is looked at.
    pub poll: Duration,
}

impl Bound {
    /// The bound `cargo xtask e2e` uses.
    pub const DEFAULT: Self = Self {
        limit: TEST_LIMIT,
        grace: Duration::from_secs(10),
        poll: Duration::from_millis(250),
    };
}

/// The test names `command` (a test program with `--ignored --list --format terse`) prints.
/// A program that fails, or lists nothing, is an error: the limit is never guessed.
pub fn names_of(command: &mut Command) -> Result<Vec<String>> {
    let text = cmd::stdout(command)?;
    let names: Vec<String> = text
        .lines()
        .filter_map(|l| l.strip_suffix(": test"))
        .map(str::to_owned)
        .collect();
    if names.is_empty() {
        return Err(e2e("the test program listed no ignored tests"));
    }
    Ok(names)
}

/// The names `binary` lists as its ignored tests.
pub fn test_names(binary: &Path) -> Result<Vec<String>> {
    names_of(Command::new(binary).args(["--ignored", "--list", "--format", "terse"]))
}

/// The test `line` announces as started, if it is one of `names`: `test ` at the start of the
/// line, the name, an optional ` - <mode>` (libtest prints `test <name> - should panic ... `),
/// then ` ... `. Recognised as soon as the dots are read, without waiting for a newline.
pub fn marker<'a>(line: &[u8], names: &'a [String]) -> Option<&'a str> {
    let rest = line.strip_prefix(b"test ")?;
    let dots = rest.windows(5).position(|w| w == b" ... ")?;
    let title = rest.get(..dots)?;
    let name = title
        .windows(3)
        .position(|w| w == b" - ")
        .map_or(title, |at| title.get(..at).unwrap_or(title));
    names
        .iter()
        .find(|n| n.as_bytes() == name)
        .map(String::as_str)
}

fn e2e(message: impl Into<String>) -> XtaskError {
    XtaskError::E2e(message.into())
}

/// Runs `command` to its end, or stops it when one test runs past `bound.limit`.
pub fn run_bounded(command: &mut Command, names: &[String], bound: Bound) -> Result<bool> {
    run_bounded_to(command, names, bound, Box::new(std::io::stdout()))
}

/// The test now running (`None` before the first marker) and when it started.
type Current = Arc<Mutex<(Option<String>, Instant)>>;

/// Passes `source` to `out` as it comes and keeps `current` to the last marker. Write errors
/// are ignored and reading goes on: a program must never block on a full pipe and look hung.
fn pump(
    mut source: impl Read,
    mut out: Box<dyn Write + Send>,
    names: &[String],
    current: &Current,
) {
    // The start of the line being read; a marker is at its start, so the rest need not be kept.
    const KEEP: usize = 4096;
    let mut line: Vec<u8> = Vec::new();
    let mut chunk = [0_u8; 8192];
    loop {
        let n = match source.read(&mut chunk) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        };
        let Some(read) = chunk.get(..n).filter(|r| !r.is_empty()) else {
            break;
        };
        let _ = out.write_all(read).and_then(|()| out.flush());
        for part in read.split_inclusive(|b| *b == b'\n') {
            let room = KEEP.saturating_sub(line.len());
            line.extend_from_slice(part.get(..part.len().min(room)).unwrap_or_default());
            if let Some(name) = marker(&line, names) {
                let mut cur = current.lock().unwrap_or_else(PoisonError::into_inner);
                // The same test again does not restart its clock.
                if cur.0.as_deref() != Some(name) {
                    *cur = (Some(name.to_owned()), Instant::now());
                }
            }
            if part.ends_with(b"\n") {
                line.clear();
            }
        }
    }
}

/// Sends a signal to a process group: whether some member received it.
type Signal = fn(u32, &str) -> bool;

/// `kill -<signal> -- -<pgid>`: whether some member of the group received it.
fn signal_group(pgid: u32, signal: &str) -> bool {
    Command::new("kill")
        .args([signal, "--", &format!("-{pgid}")])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Stops the process group of `child`: a terminate signal, up to `grace` for it to empty, then
/// always a kill (even if the leader has exited: a member that ignored the terminate signal must
/// not live on and hold the output). "No such process" is success.
fn stop_group(child: &mut Child, grace: Duration, signal: Signal) {
    let pgid = child.id();
    signal(pgid, "-TERM");
    let until = Instant::now() + grace;
    while Instant::now() < until {
        // Reaping the leader lets the group empty.
        let _ = child.try_wait();
        if !signal(pgid, "-0") {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    signal(pgid, "-KILL");
    // If `kill` could not be run the group was not signalled; the leader itself is still
    // killed (std, no helper process), so the wait below always ends.
    let _ = child.kill();
    let _ = child.wait();
}

/// "30m" or "2s".
fn show(d: Duration) -> String {
    let s = d.as_secs();
    if s >= 60 && s.is_multiple_of(60) {
        format!("{}m", s / 60)
    } else {
        format!("{s}s")
    }
}

/// [`run_bounded`], passing the program's output to `out`.
///
/// The program runs in its own process group. Whatever the end (its own, or a stop), the group
/// is then signalled, so a helper the suite left behind cannot keep the output open; and the
/// result never waits for end of file, which a process that left the group would withhold. A
/// consequence: a terminal's Ctrl-C no longer reaches the program, only xtask.
pub fn run_bounded_to(
    command: &mut Command,
    names: &[String],
    bound: Bound,
    out: Box<dyn Write + Send>,
) -> Result<bool> {
    run_with(command, names, bound, out, signal_group, cancel()?)
}

/// What a signal to this process sets, and the process group a second signal must still stop.
#[derive(Default)]
pub struct Cancel {
    hit: AtomicBool,
    /// The program's process group while one is running, else 0.
    group: AtomicU32,
}

impl Cancel {
    /// Whether a signal has arrived.
    pub fn hit(&self) -> bool {
        self.hit.load(Ordering::SeqCst)
    }

    /// Records a signal; true if one had already arrived.
    fn set(&self) -> bool {
        self.hit.swap(true, Ordering::SeqCst)
    }

    /// Records the process group now running (`Some`), or that it has ended (`None`): the
    /// second signal kills it.
    pub fn track(&self, pgid: Option<u32>) {
        self.group.store(pgid.unwrap_or(0), Ordering::SeqCst);
    }
}

static CANCEL: OnceLock<Arc<Cancel>> = OnceLock::new();

/// The process-wide watcher, registered on the first call: the in-place run makes it before
/// anything starts, so a signal during setup is seen and the finish step is covered even when
/// the suite never started. An error means no signal can be watched; the run must not start.
pub fn cancel() -> Result<&'static Arc<Cancel>> {
    static REGISTERING: Mutex<()> = Mutex::new(());
    let _one = REGISTERING.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(cancel) = CANCEL.get() {
        return Ok(cancel);
    }
    let watching = watch_cancel()?;
    Ok(CANCEL.get_or_init(|| watching))
}

/// [`Cancel::track`] on the process-wide watcher, if one has been registered: the tracker the
/// finish step's commands report their process group to.
pub fn track(pgid: Option<u32>) {
    if let Some(cancel) = CANCEL.get() {
        cancel.track(pgid);
    }
}

/// What SIGINT or SIGTERM to this process does. The program runs in its own process group, so a
/// terminal's Ctrl-C reaches xtask but not the program; the **first** signal is caught here and
/// the run then stops the program's group itself and fails as cancelled, so the finish step runs.
/// The **second** signal, at any point in the process's life after this, ends xtask at once
/// (exit code 130, after a best-effort kill of the running command's group): the finish step's
/// commands are bounded (SPA-548) but the bound is minutes, and tokio cannot unregister a
/// handler, so without this a stalled cleanup could not be interrupted. The handlers are registered before this returns (so no
/// signal can slip between it and the start of the program), on a thread that stays in a loop
/// for the life of the process.
fn watch_cancel() -> Result<Arc<Cancel>> {
    use tokio::signal::unix::{SignalKind, signal};
    let flag = Arc::new(Cancel::default());
    let seen = flag.clone();
    let (ready, registered) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .build()
        else {
            let _ = ready.send(false);
            return;
        };
        // `signal` registers with the runtime that is entered.
        let _entered = runtime.enter();
        let (Ok(mut interrupt), Ok(mut terminate)) = (
            signal(SignalKind::interrupt()),
            signal(SignalKind::terminate()),
        ) else {
            let _ = ready.send(false);
            return;
        };
        let _ = ready.send(true);
        runtime.block_on(async {
            loop {
                std::future::poll_fn(|cx| {
                    // `poll_recv` registers the waker for the next signal.
                    let hit =
                        interrupt.poll_recv(cx).is_ready() | terminate.poll_recv(cx).is_ready();
                    if hit {
                        std::task::Poll::Ready(())
                    } else {
                        std::task::Poll::Pending
                    }
                })
                .await;
                if seen.set() {
                    // A second signal: force-quit. Cleanup may be stalled (its commands are
                    // bounded, but by minutes), and tokio keeps the handlers installed, so
                    // nothing else would end xtask sooner.
                    force_quit(&seen);
                }
            }
        });
    });
    match registered.recv_timeout(Duration::from_secs(10)) {
        Ok(true) => Ok(flag),
        _ => Err(e2e(
            "cannot watch for Ctrl-C or SIGTERM; the suite was not started",
        )),
    }
}

/// "Ctrl-C twice to force-quit": one line, a best-effort kill of the tracked group if one is
/// running, and exit code 130 (the conventional status of a process ended by SIGINT).
fn force_quit(cancel: &Cancel) -> ! {
    eprintln!(
        "second signal: exiting without cleanup; a guarded `fort` call is a systemd unit and \
         keeps running: systemctl kill --signal=KILL 'fort-e2e-cli-*.service'"
    );
    let group = cancel.group.load(Ordering::SeqCst);
    if group != 0 {
        signal_group(group, "-KILL");
    }
    std::process::exit(130)
}

/// Forgets the program's group when its run ends.
struct Untrack<'a>(&'a Cancel);

impl Drop for Untrack<'_> {
    fn drop(&mut self) {
        self.0.group.store(0, Ordering::SeqCst);
    }
}

/// [`run_bounded_to`] with the signaller given, so a test can make signalling fail.
fn run_with(
    command: &mut Command,
    names: &[String],
    bound: Bound,
    out: Box<dyn Write + Send>,
    signal: Signal,
    cancel: &Arc<Cancel>,
) -> Result<bool> {
    eprintln!("xtask: running `{}`", cmd::describe(command));
    let mut child = command
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| XtaskError::Command {
            command: cmd::describe(command),
            detail: e.to_string(),
        })?;
    cancel.group.store(child.id(), Ordering::SeqCst);
    let _untrack = Untrack(cancel);
    let source = child
        .stdout
        .take()
        .ok_or_else(|| e2e("the test program has no output"))?;
    let current: Current = Arc::new(Mutex::new((None, Instant::now())));
    let (ended, reader_ended) = mpsc::channel();
    let (seen, listed) = (current.clone(), names.to_vec());
    std::thread::spawn(move || {
        pump(source, out, &listed, &seen);
        let _ = ended.send(());
    });
    loop {
        let status = match child.try_wait() {
            Ok(status) => status,
            Err(e) => {
                // Never leave the program running because it could not be asked about.
                stop_group(&mut child, bound.grace, signal);
                return Err(e2e(format!("waiting for the test program: {e}")));
            }
        };
        if let Some(status) = status {
            stop_group(&mut child, bound.grace, signal);
            let _ = reader_ended.recv_timeout(bound.grace);
            return Ok(status.success());
        }
        if cancel.hit() {
            stop_group(&mut child, bound.grace, signal);
            let _ = reader_ended.recv_timeout(bound.grace);
            return Err(e2e(
                "the e2e run was cancelled by a signal; the test program's process group was stopped",
            ));
        }
        let (running, since) = current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if since.elapsed() > bound.limit {
            stop_group(&mut child, bound.grace, signal);
            // End of file may never come (a helper outside the group holds the pipe).
            let _ = reader_ended.recv_timeout(bound.grace);
            let limit = show(bound.limit);
            return Err(e2e(match running {
                Some(name) => format!("e2e test `{name}` ran past {limit} and was stopped"),
                None => format!("the suite ran past {limit} before the first test and was stopped"),
            }));
        }
        std::thread::sleep(bound.poll);
    }
}

#[cfg(test)]
#[path = "limit_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "limit_watch_tests.rs"]
mod watch_tests;
