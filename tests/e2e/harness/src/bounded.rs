//! Running a command with a time limit (SPA-548). The finish step of `cargo xtask e2e` runs
//! Docker, `journalctl`, `nft` and `systemctl`, and a stalled one must not hang the run: the
//! command runs in its own process group, its output is read on threads (a full pipe never looks
//! like a stall), and past the limit the group is stopped and the caller gets a `TimedOut`
//! error that names the command. The call never waits for the pipes to close, which a helper
//! that left the group would withhold.

use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// The clocks of one bounded command.
#[derive(Clone, Copy, Debug)]
pub struct Bound {
    /// The most the command may run.
    pub limit: Duration,
    /// How long the terminate signal gets before the kill, and the most the output threads are
    /// waited for.
    pub grace: Duration,
}

impl Bound {
    /// `limit`, with the grace the finish step uses.
    pub const fn new(limit: Duration) -> Self {
        Self {
            limit,
            grace: Duration::from_secs(10),
        }
    }
}

/// Told which process group is running (`Some`), and when it has ended (`None`).
pub type Track<'a> = dyn Fn(Option<u32>) + 'a;

/// Runs a command within a bound: [`run_within`], or a stand-in in a test.
pub type Runner<'a> = dyn Fn(&mut Command, Bound, &Track<'_>) -> io::Result<Output> + 'a;

/// `program arg arg`, for messages.
pub fn describe(command: &Command) -> String {
    let mut line = command.get_program().to_string_lossy().into_owned();
    for arg in command.get_args() {
        line.push(' ');
        line.push_str(&arg.to_string_lossy());
    }
    line
}

/// Whether `e` is a command that ran past its limit.
pub fn stalled(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::TimedOut
}

/// How often the command is looked at.
const POLL: Duration = Duration::from_millis(50);

/// `kill -<signal> -- -<pgid>`: whether some member of the group received it.
fn signal_group(pgid: u32, signal: &str) -> bool {
    Command::new("kill")
        .args([signal, "--", &format!("-{pgid}")])
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// What [`stop_group`] needs of a child: a real one, or a stand-in in a test.
trait Proc {
    fn id(&self) -> u32;
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    fn kill(&mut self) -> io::Result<()>;
}

impl Proc for Child {
    fn id(&self) -> u32 {
        Child::id(self)
    }
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        Child::try_wait(self)
    }
    fn kill(&mut self) -> io::Result<()> {
        Child::kill(self)
    }
}

/// Stops the process group of `child`: a terminate signal, up to `grace` for it to empty, then
/// always a kill (even if the leader has exited: a member that ignored the terminate signal must
/// not live on and hold the output). "No such process" is success. Then up to `grace` more for
/// the leader to be reaped: a process in uninterruptible I/O can outlive a kill, and nothing
/// here may wait for it without a limit. Whether it was reaped.
fn stop_group(child: &mut impl Proc, grace: Duration, signal: &dyn Fn(u32, &str) -> bool) -> bool {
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
    // killed (std, no helper process).
    let _ = child.kill();
    let until = Instant::now() + grace;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if Instant::now() < until => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) | Err(_) => return false,
        }
    }
}

/// [`stop_group`] for a child this call owns; one that could not be reaped in time is reaped by
/// a detached thread, so the caller goes on.
fn end_group(mut child: Child, grace: Duration) {
    if !stop_group(&mut child, grace, &signal_group) {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
    }
}

/// One stream, read on a thread into a buffer that can be taken at any time.
struct Pipe {
    data: Arc<Mutex<Vec<u8>>>,
    ended: mpsc::Receiver<()>,
}

impl Pipe {
    fn start(mut source: impl Read + Send + 'static) -> Self {
        let data = Arc::new(Mutex::new(Vec::new()));
        let (done, ended) = mpsc::channel();
        let into = data.clone();
        std::thread::spawn(move || {
            let mut chunk = [0_u8; 8192];
            loop {
                match source.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        if let Some(read) = chunk.get(..n) {
                            into.lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .extend_from_slice(read);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
            let _ = done.send(());
        });
        Self { data, ended }
    }

    /// What was read; waits for the end of the stream for at most `grace`, because a process
    /// that left the group keeps it open.
    fn take(&self, grace: Duration) -> Vec<u8> {
        let _ = self.ended.recv_timeout(grace);
        std::mem::take(&mut *self.data.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Tells the tracker the command is gone, on every way out.
struct Untrack<'a, 'b>(&'a Track<'b>);

impl Drop for Untrack<'_, '_> {
    fn drop(&mut self) {
        (self.0)(None);
    }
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

/// Runs `command`; see the module comment. The group is signalled after a normal exit too, so a
/// helper the command left behind cannot hold the pipes. A command that never starts is the
/// spawn error, not a stall.
pub fn run_within(command: &mut Command, bound: Bound, track: &Track<'_>) -> io::Result<Output> {
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()?;
    track(Some(child.id()));
    let _untrack = Untrack(track);
    let out = child.stdout.take().map(Pipe::start);
    let err = child.stderr.take().map(Pipe::start);
    let began = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if began.elapsed() >= bound.limit => break None,
            Ok(None) => std::thread::sleep(POLL),
            Err(e) => {
                // Never leave the command running because it could not be asked about.
                end_group(child, bound.grace);
                return Err(e);
            }
        }
    };
    end_group(child, bound.grace);
    let Some(status) = status else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "`{}` ran past {} and was stopped",
                describe(command),
                show(bound.limit)
            ),
        ));
    };
    let take = |pipe: Option<Pipe>| pipe.map(|p| p.take(bound.grace)).unwrap_or_default();
    Ok(Output {
        status,
        stdout: take(out),
        stderr: take(err),
    })
}

#[cfg(test)]
#[path = "bounded_tests.rs"]
mod tests;
