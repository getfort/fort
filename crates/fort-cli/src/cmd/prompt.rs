//! A secret typed at a hidden prompt (design/08 §2.2, SPA-501): `provider add` with no key flag,
//! on a terminal, asks `API key: ` with the terminal's echo off.
//!
//! Echo goes off **before** the prompt is printed, and comes back on every way out: the guard
//! restores it when it is dropped, whether `ask` returns, fails, is cancelled (the CLI's Ctrl-C
//! drops the running command) or panics. The terminal stays in line mode, in which the kernel
//! cuts a line at its own limit without saying so (4,095 bytes on Linux, 1,023 on macOS), so a
//! line of [`MAX_LINE`] bytes or more is refused, never cut. Input is read with `read(2)` straight
//! into a wiped buffer, not through `std`'s stdin, whose buffer would keep an unwiped copy.

use std::fs::File;
use std::future::ready;
use std::io::{self, IsTerminal as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{Mode, OFlags};
use rustix::io::Errno;
use rustix::termios::{self, LocalModes, OptionalActions, Termios};
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroizing;

use crate::cmd::bundle::failed;
use crate::cmd::secret::trim_newline;
use crate::{CliError, exit};

/// A line this long (without its newline) is refused: below what any terminal delivers whole.
pub(crate) const MAX_LINE: usize = 1000;

/// What one read of the terminal found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Line {
    /// A line, or the end of input.
    Done,
    /// [`MAX_LINE`] bytes or more.
    TooLong,
    /// The prompt was cancelled before a line came; nothing was read.
    Stopped,
}

/// How often a waiting reader looks at its stop flag.
const TICK: Duration = Duration::from_millis(100);

/// Ends a reader, synchronized with the terminal's restore: a reader decides to read and reads
/// while holding `busy`, and `set` takes `busy` after raising the flag, so once `set` returns no
/// read is in flight and none will start. The restore's flush therefore cannot fall between a
/// reader's "input is ready" and its `read(2)`, and input that arrives after the cancel is
/// never taken.
pub(crate) struct Stop {
    flag: AtomicBool,
    busy: Mutex<()>,
}

impl Stop {
    pub(crate) fn new() -> Self {
        Self {
            flag: AtomicBool::new(false),
            busy: Mutex::new(()),
        }
    }

    /// Whether the prompt was cancelled.
    pub(crate) fn is_set(&self) -> bool {
        self.flag.load(Ordering::SeqCst)
    }

    /// Cancels, and waits for a read in flight (a moment: it only runs on ready input).
    fn set(&self) {
        self.flag.store(true, Ordering::SeqCst);
        drop(self.busy.lock().unwrap_or_else(PoisonError::into_inner));
    }
}

/// The terminal the prompt talks to; tests stand in for it.
pub(crate) trait Terminal: Send + Sync {
    /// Whether a person can answer: input and output are both terminals.
    fn interactive(&self) -> bool;
    /// Turns echo off until the guard is dropped. An error means nothing may be read.
    fn hide_echo(&self) -> io::Result<EchoGuard>;
    /// Writes `text` to the output side.
    fn say(&self, text: &str);
    /// Reads one line into `into`, waiting for it; returns [`Line::Stopped`], without reading
    /// anything, once `stop` is set (the prompt was cancelled), so no reader outlives its prompt.
    fn read_line(&self, into: &mut Zeroizing<Vec<u8>>, stop: &Stop) -> io::Result<Line>;
}

/// Restores the terminal when dropped.
pub(crate) struct EchoGuard(Option<Box<dyn FnOnce() + Send>>);

impl EchoGuard {
    /// A guard that runs `restore` once, when dropped.
    pub(crate) fn new(restore: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(restore)))
    }
}

impl Drop for EchoGuard {
    fn drop(&mut self) {
        if let Some(restore) = self.0.take() {
            restore();
        }
    }
}

/// Puts `orig` back on `input`, discarding anything unread (the rest of a refused line, keys
/// typed ahead): nothing typed for the prompt is left for the shell.
type Restore = fn(&OwnedFd, &Termios) -> io::Result<()>;

fn restore_attrs(input: &OwnedFd, orig: &Termios) -> io::Result<()> {
    Ok(termios::tcsetattr(input, OptionalActions::Flush, orig)?)
}

/// The input and output sides.
struct Fds {
    input: Arc<OwnedFd>,
    output: Arc<File>,
}

/// The real terminal: file descriptors for input and output.
pub(crate) struct StdTerminal {
    fds: Option<Fds>,
    tty: bool,
    restore: Restore,
    /// Test hooks at points of the reader loop (see [`Hooks`]).
    #[cfg(test)]
    hooks: Hooks,
}

/// Test-only closures the reader calls at fixed points, so the tests can hold it there and
/// control the order of the reader and a cancel. Each wait inside a hook has a time limit that
/// only turns a deadlock into a failure; no ordering relies on a sleep.
#[cfg(test)]
#[derive(Clone, Default)]
#[allow(clippy::type_complexity, reason = "shared closures, written out once")]
pub(crate) struct Hooks {
    /// After the outer readiness poll, before taking `busy`.
    pub(crate) before_lock: Option<Arc<dyn Fn(&Stop) + Send + Sync>>,
    /// With `busy` held and input found, before `read(2)`.
    pub(crate) under_lock: Option<Arc<dyn Fn(&OwnedFd, &Stop) + Send + Sync>>,
    /// When `read_line` returns, whatever it returns.
    pub(crate) done: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl StdTerminal {
    /// This process's: a copy of stdin and of stderr. `ctx.stdin_tty` is false in tests, which
    /// therefore never reach the real terminal. A closed descriptor is not a terminal.
    pub(crate) fn of(ctx: &crate::Ctx) -> Self {
        let dup = |fd: io::Result<OwnedFd>| fd.ok();
        let input = dup(io::stdin().as_fd().try_clone_to_owned());
        let output = dup(io::stderr().as_fd().try_clone_to_owned());
        let fds = input.zip(output).map(|(input, output)| Fds {
            input: Arc::new(input),
            output: Arc::new(File::from(output)),
        });
        Self {
            fds,
            tty: ctx.stdin_tty,
            restore: restore_attrs,
            #[cfg(test)]
            hooks: Hooks::default(),
        }
    }

    /// Any two descriptors (the pseudoterminal tests use a terminal's slave side for both),
    /// with `restore` standing in for the real restore step.
    #[cfg(test)]
    pub(crate) fn on(input: OwnedFd, output: OwnedFd, restore: Option<Restore>) -> Self {
        Self {
            fds: Some(Fds {
                input: Arc::new(input),
                output: Arc::new(File::from(output)),
            }),
            tty: true,
            restore: restore.unwrap_or(restore_attrs),
            hooks: Hooks::default(),
        }
    }

    /// The reader's test hooks.
    #[cfg(test)]
    pub(crate) fn with_hooks(mut self, hooks: Hooks) -> Self {
        self.hooks = hooks;
        self
    }
}

impl Terminal for StdTerminal {
    fn interactive(&self) -> bool {
        self.tty
            && self
                .fds
                .as_ref()
                .is_some_and(|f| f.input.is_terminal() && f.output.is_terminal())
    }

    fn hide_echo(&self) -> io::Result<EchoGuard> {
        let fds = self.fds.as_ref().ok_or(Errno::BADF)?;
        let orig = termios::tcgetattr(&*fds.input)?;
        let mut hidden = orig.clone();
        hidden
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ECHONL);
        // Discards typeahead: keys typed before the prompt are not read as the key.
        termios::tcsetattr(&*fds.input, OptionalActions::Flush, &hidden)?;
        let (input, output, restore) = (
            Arc::clone(&fds.input),
            Arc::clone(&fds.output),
            self.restore,
        );
        Ok(EchoGuard::new(move || {
            if restore(&input, &orig).is_err() {
                let mut out: &File = &output;
                let _ = writeln!(
                    out,
                    "warning: could not restore terminal echo; run `stty sane`"
                );
            }
        }))
    }

    fn say(&self, text: &str) {
        if let Some(fds) = &self.fds {
            let mut out: &File = &fds.output;
            let _ = out.write_all(text.as_bytes());
            let _ = out.flush();
        }
    }

    fn read_line(&self, into: &mut Zeroizing<Vec<u8>>, stop: &Stop) -> io::Result<Line> {
        let result = self.read_loop(into, stop);
        #[cfg(test)]
        if let Some(done) = &self.hooks.done {
            done();
        }
        result
    }
}

impl StdTerminal {
    /// The reader loop (see the module docs and the implementation plan's shutdown protocol).
    fn read_loop(&self, into: &mut Zeroizing<Vec<u8>>, stop: &Stop) -> io::Result<Line> {
        let fds = self.fds.as_ref().ok_or(Errno::BADF)?;
        // The reader's own open of the terminal: `O_NONBLOCK` is a property of an open file
        // description, and stdin's is shared with the shell and every other process holding it.
        let input = reopen_nonblocking(&fds.input)?;
        let mut chunk = Zeroizing::new([0u8; 4096]);
        let tick = Timespec {
            tv_sec: 0,
            tv_nsec: i64::from(TICK.subsec_nanos()),
        };
        let none = Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        loop {
            // Wait for input without holding anything, a tick at a time, so a cancel is seen
            // within one tick and the reader never sits blocked in `read(2)`.
            if stop.is_set() {
                return Ok(Line::Stopped);
            }
            let mut watch = [PollFd::new(&input, PollFlags::IN)];
            match poll(&mut watch, Some(&tick)) {
                Ok(0) | Err(Errno::INTR) => continue,
                Ok(_) => {}
                Err(e) => return Err(e.into()),
            }
            #[cfg(test)]
            if let Some(hook) = &self.hooks.before_lock {
                hook(stop);
            }
            // Decide and read under `busy`: the cancel waits for this, so it never flushes
            // between "ready" and `read(2)`, and a cancel that came first wins.
            let busy = stop.busy.lock().unwrap_or_else(PoisonError::into_inner);
            if stop.is_set() {
                return Ok(Line::Stopped);
            }
            let mut again = [PollFd::new(&input, PollFlags::IN)];
            if !matches!(poll(&mut again, Some(&none)), Ok(n) if n > 0) {
                continue;
            }
            #[cfg(test)]
            if let Some(hook) = &self.hooks.under_lock {
                hook(&input, stop);
            }
            // Never blocks, so holding `busy` is bounded even when the terminal driver flushes the
            // queue after the poll (a real Ctrl-C does): the read then finds nothing.
            let n = match rustix::io::read(&input, chunk.as_mut_slice()) {
                Ok(n) => n,
                Err(Errno::INTR | Errno::AGAIN) => continue,
                Err(e) => return Err(e.into()),
            };
            drop(busy);
            let got = chunk.get(..n).unwrap_or_default();
            let end = got.iter().position(|b| *b == b'\n');
            let take = end.map_or(got.len(), |i| i + 1);
            into.extend_from_slice(got.get(..take).unwrap_or_default());
            let body = into.len() - usize::from(end.is_some());
            if body >= MAX_LINE {
                return Ok(Line::TooLong);
            }
            if end.is_some() || n == 0 {
                return Ok(Line::Done);
            }
        }
    }
}

/// A second, non-blocking open of the terminal `fd` is, by its name.
fn reopen_nonblocking(fd: &OwnedFd) -> io::Result<OwnedFd> {
    let name = termios::ttyname(fd, Vec::new())?;
    Ok(rustix::fs::open(
        name.as_c_str(),
        OFlags::RDONLY | OFlags::NOCTTY | OFlags::NONBLOCK,
        Mode::empty(),
    )?)
}

/// What the wait for the line ended with.
enum Outcome {
    Read(Got),
    Interrupted,
}

/// What the reader thread sent back: the line and how it ended, or why there is none.
type Got = Result<io::Result<(Zeroizing<Vec<u8>>, Line)>, tokio::sync::oneshot::error::RecvError>;

/// Sets the flag when dropped: every way out of `ask` (return, error, the future being dropped)
/// stops its reader.
struct StopOnDrop(Arc<Stop>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.set();
    }
}

/// Room for [`MAX_LINE`] plus the largest chunk read after it, so the buffer never moves.
const CAPACITY: usize = MAX_LINE + 8192;

/// Asks for a secret with echo off: `label` is printed (after echo went off), one line is read.
/// `what` names it in errors ("the API key"). The value is wiped on drop.
///
/// # Errors
/// Not a terminal, echo could not be turned off, the input could not be read, an empty or too
/// long line, or Ctrl-C ([`CliError::Interrupted`]); echo is back on in every case.
pub(crate) async fn ask(
    term: &Arc<dyn Terminal>,
    label: &str,
    what: &str,
) -> Result<Zeroizing<Vec<u8>>, CliError> {
    if !term.interactive() {
        return Err(CliError::Usage(format!("no terminal to ask for {what}")));
    }
    // Created first: the stream installs the SIGINT handler now (`ctrl_c()` installs on its first
    // poll), so Ctrl-C cannot kill the process with echo off.
    let mut sigint = signal(SignalKind::interrupt())
        .map_err(|_| failed(exit::ERROR, "cannot watch for Ctrl-C; nothing was read"))?;
    let guard = term.hide_echo().map_err(|_| {
        failed(
            exit::ERROR,
            "cannot turn off the terminal echo; nothing was read",
        )
    })?;
    term.say(label);
    // A signal that already arrived (best effort: tokio delivers it to the stream a little later).
    tokio::select! {
        biased;
        _ = sigint.recv() => return Err(CliError::Interrupted),
        () = ready(()) => {}
    }
    let (tx, rx) = tokio::sync::oneshot::channel();
    let reader = Arc::clone(term);
    // Declared after the echo guard, so it is dropped first: the reader is told to stop before
    // the terminal is restored and flushed.
    let stop = StopOnDrop(Arc::new(Stop::new()));
    let flag = Arc::clone(&stop.0);
    // A detached thread, like `from_stdin`: it watches `stop` every tick, so it ends within one
    // tick of the prompt ending and reads nothing after that.
    std::thread::spawn(move || {
        let mut line = Zeroizing::new(Vec::with_capacity(CAPACITY));
        let _ = tx.send(reader.read_line(&mut line, &flag).map(|l| (line, l)));
    });
    let outcome = tokio::select! {
        r = rx => Outcome::Read(r),
        _ = sigint.recv() => Outcome::Interrupted,
    };
    drop(stop);
    drop(guard);
    term.say("\n");
    match outcome {
        Outcome::Interrupted | Outcome::Read(Ok(Ok((_, Line::Stopped)))) => {
            Err(CliError::Interrupted)
        }
        Outcome::Read(Err(_)) => Err(CliError::Internal("terminal reader ended")),
        Outcome::Read(Ok(Err(_))) => Err(failed(exit::ERROR, "cannot read from the terminal")),
        Outcome::Read(Ok(Ok((_, Line::TooLong)))) => Err(CliError::Usage(format!(
            "{what} is too long to type or paste here (limit {MAX_LINE} bytes); use --api-key-file"
        ))),
        Outcome::Read(Ok(Ok((mut value, Line::Done)))) => {
            trim_newline(&mut value);
            if value.is_empty() {
                return Err(CliError::Usage(format!("{what} is empty")));
            }
            Ok(value)
        }
    }
}

#[cfg(test)]
#[path = "prompt_fake.rs"]
pub(crate) mod fake;

#[cfg(test)]
#[path = "prompt_tests.rs"]
mod tests;

#[cfg(all(test, unix))]
#[path = "prompt_pty_tests.rs"]
mod pty_tests;

#[cfg(all(test, unix))]
#[path = "prompt_pty_cancel_tests.rs"]
mod pty_cancel_tests;
