//! The prompt on a real pseudoterminal: the production `StdTerminal` and `ask`, with the
//! terminal's master side driven by the test. These would fail if echo were never turned off,
//! never turned back on, or typeahead were not discarded; the scripted terminal cannot tell.
//! The signal tests rely on nextest running each test in its own process.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::OwnedFd;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::fs::{Mode, OFlags};
use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
use rustix::termios::{self, LocalModes, Termios};

use super::{Hooks, Restore, StdTerminal, Terminal, ask};
use crate::CliError;

pub(super) const LABEL: &str = "API key: ";
pub(super) const WAIT: Duration = Duration::from_secs(10);

pub(super) struct Pty {
    pub(super) master: File,
    pub(super) slave: OwnedFd,
    pub(super) seen: Arc<Mutex<Vec<u8>>>,
}

impl Pty {
    pub(super) fn open() -> Self {
        let master = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY)
            .expect("a pseudoterminal (/dev/ptmx) to test the real prompt on");
        grantpt(&master).unwrap();
        unlockpt(&master).unwrap();
        let name = ptsname(&master, Vec::new()).unwrap();
        let slave = rustix::fs::open(
            name.as_c_str(),
            OFlags::RDWR | OFlags::NOCTTY,
            Mode::empty(),
        )
        .unwrap();
        let master = File::from(master);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let (mut reader, sink) = (master.try_clone().unwrap(), Arc::clone(&seen));
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().extend_from_slice(&buf[..n]);
            }
        });
        Self {
            master,
            slave,
            seen,
        }
    }

    pub(super) fn term(&self, restore: Option<Restore>) -> Arc<dyn Terminal> {
        let dup = || self.slave.try_clone().unwrap();
        Arc::new(StdTerminal::on(dup(), dup(), restore))
    }

    pub(super) fn term_with(&self, hooks: Hooks) -> Arc<dyn Terminal> {
        let dup = || self.slave.try_clone().unwrap();
        Arc::new(StdTerminal::on(dup(), dup(), None).with_hooks(hooks))
    }

    /// Whether the terminal has input for a reader right now.
    pub(super) fn slave_readable(&self) -> bool {
        let mut fds = [rustix::event::PollFd::new(
            &self.slave,
            rustix::event::PollFlags::IN,
        )];
        let none = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        rustix::event::poll(&mut fds, Some(&none)).unwrap() > 0
    }

    /// What is queued for a reader (call only when [`Pty::slave_readable`] is true).
    pub(super) fn read_slave(&self) -> Vec<u8> {
        let mut buf = [0u8; 256];
        let n = rustix::io::read(&self.slave, &mut buf[..]).unwrap();
        buf[..n].to_vec()
    }

    pub(super) fn attrs(&self) -> Termios {
        termios::tcgetattr(&self.slave).unwrap()
    }

    pub(super) fn echo_is_on(&self) -> bool {
        self.attrs().local_modes.contains(LocalModes::ECHO)
    }

    /// Everything the terminal has written so far.
    pub(super) fn text(&self) -> String {
        String::from_utf8_lossy(&self.seen.lock().unwrap()).into_owned()
    }

    pub(super) fn type_bytes(&self, bytes: &[u8]) {
        (&self.master).write_all(bytes).unwrap();
    }

    pub(super) async fn wait_until(&self, what: &str, cond: impl Fn() -> bool) {
        let start = Instant::now();
        while !cond() {
            assert!(start.elapsed() < WAIT, "timed out waiting for {what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Starts `ask` and waits until it shows the prompt (echo is off by then).
    pub(super) async fn start_ask(
        &self,
        term: &Arc<dyn Terminal>,
    ) -> tokio::task::JoinHandle<Result<Vec<u8>, CliError>> {
        let term = Arc::clone(term);
        let task =
            tokio::spawn(async move { ask(&term, LABEL, "the API key").await.map(|v| v.to_vec()) });
        self.wait_until("the prompt", || self.text().contains(LABEL))
            .await;
        task
    }
}

pub(super) fn same_modes(a: &Termios, b: &Termios) -> bool {
    a.input_modes == b.input_modes
        && a.output_modes == b.output_modes
        && a.control_modes == b.control_modes
        && a.local_modes == b.local_modes
}

pub(super) fn usage(r: Result<Vec<u8>, CliError>) -> String {
    match r {
        Err(CliError::Usage(m)) => m,
        other => panic!("expected a usage error, got {other:?}"),
    }
}

#[tokio::test]
async fn pty_hides_the_typed_key_and_restores_echo() {
    let pty = Pty::open();
    let before = pty.attrs();
    assert!(pty.echo_is_on(), "a new terminal echoes");
    let term = pty.term(None);
    assert!(term.interactive());
    let task = pty.start_ask(&term).await;
    assert!(!pty.echo_is_on(), "echo is off while the key is read");
    pty.type_bytes(b"sk-secret\n");
    assert_eq!(task.await.unwrap().unwrap(), b"sk-secret");
    let shown = pty.text();
    assert!(shown.contains(LABEL), "{shown:?}");
    assert!(
        !shown.contains("sk-secret"),
        "the key was echoed: {shown:?}"
    );
    assert!(
        same_modes(&before, &pty.attrs()),
        "the terminal is as it was"
    );
}

#[tokio::test]
async fn pty_echo_is_off_before_the_prompt_appears() {
    let pty = Pty::open();
    let term = pty.term(None);
    let term2 = Arc::clone(&term);
    let task = tokio::spawn(async move { ask(&term2, LABEL, "the API key").await });
    // The moment the prompt can be read, echo is already off.
    pty.wait_until("the prompt", || {
        let shown = pty.text().contains(LABEL);
        shown && {
            assert!(!pty.echo_is_on(), "the prompt showed with echo on");
            true
        }
    })
    .await;
    pty.type_bytes(b"k\n");
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn pty_discards_typeahead() {
    let pty = Pty::open();
    // Typed before the prompt: echoed (echo is still on), and then thrown away.
    pty.type_bytes(b"early\n");
    pty.wait_until("the early echo", || pty.text().contains("early"))
        .await;
    let term = pty.term(None);
    let task = pty.start_ask(&term).await;
    pty.type_bytes(b"real\n");
    assert_eq!(task.await.unwrap().unwrap(), b"real");
}

#[tokio::test]
async fn pty_restores_echo_after_a_real_sigint() {
    let pty = Pty::open();
    let before = pty.attrs();
    let term = pty.term(None);
    let task = pty.start_ask(&term).await;
    assert!(!pty.echo_is_on());
    // Nothing in this test installs a handler: `ask` does, before echo goes off.
    rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::INT).unwrap();
    let r = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    assert!(matches!(r, Err(CliError::Interrupted)), "{r:?}");
    assert!(same_modes(&before, &pty.attrs()));
}

#[tokio::test]
async fn pty_restores_echo_when_the_input_ends() {
    let pty = Pty::open();
    let before = pty.attrs();
    let term = pty.term(None);
    let task = pty.start_ask(&term).await;
    // Ctrl-D at an empty line, without hanging the terminal up (a hung-up Linux terminal makes
    // its ioctls fail, which would hide a restore bug).
    pty.type_bytes(&[0x04]);
    assert_eq!(usage(task.await.unwrap()), "the API key is empty");
    assert!(same_modes(&before, &pty.attrs()));
}

#[tokio::test]
async fn pty_refuses_lines_of_1000_bytes_or_more_and_never_cuts_them() {
    for (len, accepted) in [
        (999usize, true),
        (1000, false),
        (4095, false),
        (70_000, false),
    ] {
        let pty = Pty::open();
        let before = pty.attrs();
        let term = pty.term(None);
        let task = pty.start_ask(&term).await;
        let mut line = vec![b'a'; len];
        line.push(b'\n');
        let master = pty.master.try_clone().unwrap();
        // Not joined: after a refusal nobody reads the rest of a long write.
        std::thread::spawn(move || {
            let _ = (&master).write_all(&line);
        });
        let mut task = task;
        // Linux hands over a line the kernel cut at 4,095 bytes; macOS drops the Enter of a
        // line past 1,023, so the line never completes and the prompt waits for Ctrl-C. Either
        // way no cut line is ever accepted.
        let answered = tokio::time::timeout(Duration::from_secs(2), &mut task).await;
        let Ok(done) = answered else {
            assert!(!accepted && len > 1023, "{len} bytes: no answer");
            rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::INT)
                .unwrap();
            let r = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
            assert!(
                matches!(r, Err(CliError::Interrupted)),
                "{len} bytes: {r:?}"
            );
            assert!(same_modes(&before, &pty.attrs()), "{len} bytes");
            continue;
        };
        let r = done.unwrap();
        if accepted {
            assert_eq!(r.unwrap(), vec![b'a'; len], "{len} bytes");
        } else {
            let m = usage(r);
            assert!(
                m.contains("too long") && m.contains("--api-key-file"),
                "{len}: {m}"
            );
        }
        assert!(same_modes(&before, &pty.attrs()), "{len} bytes");
    }
}

#[tokio::test]
async fn pty_refused_line_leaves_nothing_for_the_shell() {
    let pty = Pty::open();
    let term = pty.term(None);
    let task = pty.start_ask(&term).await;
    // The refused line, and a second line already queued behind it.
    let mut typed = vec![b'a'; 1000];
    typed.extend_from_slice(b"\nsecond\n");
    pty.type_bytes(&typed);
    let m = usage(tokio::time::timeout(WAIT, task).await.unwrap().unwrap());
    assert!(m.contains("too long"), "{m}");
    let mut fds = [rustix::event::PollFd::new(
        &pty.slave,
        rustix::event::PollFlags::IN,
    )];
    let ready = rustix::event::poll(
        &mut fds,
        Some(&rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 100_000_000,
        }),
    )
    .unwrap();
    assert_eq!(
        ready, 0,
        "input was left in the terminal for the next reader"
    );
}

fn failing_restore(_: &OwnedFd, _: &Termios) -> std::io::Result<()> {
    Err(std::io::Error::other("injected"))
}

#[tokio::test]
async fn pty_restore_failure_prints_the_stty_sane_warning() {
    let pty = Pty::open();
    let term = pty.term(Some(failing_restore));
    let task = pty.start_ask(&term).await;
    pty.type_bytes(b"sk-key\n");
    assert_eq!(task.await.unwrap().unwrap(), b"sk-key");
    pty.wait_until("the warning", || pty.text().contains("stty sane"))
        .await;
    let shown = pty.text();
    assert!(
        shown.contains("warning: could not restore terminal echo; run `stty sane`"),
        "{shown:?}"
    );
    assert!(!shown.contains("sk-key"));
}

#[tokio::test]
async fn pty_not_interactive_when_input_is_not_a_terminal() {
    let pty = Pty::open();
    let (reader, _writer) = std::io::pipe().unwrap();
    let term: Arc<dyn Terminal> = Arc::new(StdTerminal::on(
        OwnedFd::from(reader),
        pty.slave.try_clone().unwrap(),
        None,
    ));
    assert!(!term.interactive());
    let r = ask(&term, LABEL, "the API key").await.map(|v| v.to_vec());
    assert!(matches!(r, Err(CliError::Usage(_))), "{r:?}");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        pty.text().is_empty(),
        "nothing was written: {:?}",
        pty.text()
    );
}
