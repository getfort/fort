//! A stand-in terminal for the prompt's tests: it logs what the prompt does to it (`echo_off`,
//! `say:<text>`, `read`, `echo_on`) and answers as a script says.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io;
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use zeroize::Zeroizing;

use super::{EchoGuard, Line, Stop, Terminal};

/// What the next `read_line` does.
pub(crate) enum Read {
    /// Answers with these bytes.
    Bytes(&'static [u8]),
    /// Answers "too long".
    TooLong,
    /// Fails.
    Fail,
    /// Waits until the sender sends or is dropped, or the prompt is cancelled (`stop`).
    Block(Receiver<()>),
}

/// The scripted terminal.
pub(crate) struct Fake {
    pub(crate) log: Arc<Mutex<Vec<String>>>,
    pub(crate) interactive: bool,
    pub(crate) hide_fails: bool,
    /// Runs inside `hide_echo`, after echo went off (the signal tests raise SIGINT here).
    pub(crate) on_hide: Option<fn()>,
    pub(crate) read: Mutex<Option<Read>>,
    /// The address of the buffer `read_line` was given, to see that it is never copied.
    pub(crate) buffer: Mutex<Option<usize>>,
}

impl Fake {
    /// An interactive terminal that answers `read`.
    pub(crate) fn new(read: Read) -> Self {
        Self {
            log: Arc::new(Mutex::new(Vec::new())),
            interactive: true,
            hide_fails: false,
            on_hide: None,
            read: Mutex::new(Some(read)),
            buffer: Mutex::new(None),
        }
    }

    /// The events so far.
    pub(crate) fn events(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }

    fn push(&self, e: impl Into<String>) {
        self.log.lock().unwrap().push(e.into());
    }
}

impl Terminal for Fake {
    fn interactive(&self) -> bool {
        self.interactive
    }

    fn hide_echo(&self) -> io::Result<EchoGuard> {
        self.push("echo_off");
        if self.hide_fails {
            return Err(io::Error::other("no terminal attributes"));
        }
        if let Some(f) = self.on_hide {
            f();
        }
        let log = Arc::clone(&self.log);
        Ok(EchoGuard::new(move || {
            log.lock().unwrap().push("echo_on".to_owned());
        }))
    }

    fn say(&self, text: &str) {
        self.push(format!("say:{text}"));
    }

    fn read_line(&self, into: &mut Zeroizing<Vec<u8>>, stop: &Stop) -> io::Result<Line> {
        self.push("read");
        *self.buffer.lock().unwrap() = Some(into.as_ptr() as usize);
        let read = self.read.lock().unwrap().take().expect("one read scripted");
        match read {
            Read::Bytes(b) => {
                into.extend_from_slice(b);
                Ok(Line::Done)
            }
            Read::TooLong => Ok(Line::TooLong),
            Read::Fail => Err(io::Error::other("read failed")),
            Read::Block(rx) => loop {
                if stop.is_set() {
                    self.push("reader_stopped");
                    return Ok(Line::Stopped);
                }
                match rx.recv_timeout(Duration::from_millis(5)) {
                    Err(RecvTimeoutError::Timeout) => {}
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => return Ok(Line::Done),
                }
            },
        }
    }
}
