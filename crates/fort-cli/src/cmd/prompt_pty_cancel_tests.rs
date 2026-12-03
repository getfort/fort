//! The prompt's cancellation on a real pseudoterminal: the reader and the cancel, window by
//! window (the implementation plan's "Shutdown and read protocol"). The signal tests rely on
//! nextest running each test in its own process.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rustix::termios;

use super::pty_tests::{LABEL, Pty, WAIT, same_modes};
use super::{Hooks, ask};
use crate::CliError;

#[tokio::test]
async fn pty_cancelled_reader_does_not_consume_later_input() {
    // After Ctrl-C the reader ends and reads nothing more: a line typed the instant the prompt
    // ended, while a waiting reader may still be inside its tick, is left in the terminal for
    // whoever reads it next. Repeated, since the window is narrow.
    for round in 0..5 {
        let pty = Pty::open();
        let term = pty.term(None);
        let task = pty.start_ask(&term).await;
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::INT)
            .unwrap();
        let r = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
        assert!(matches!(r, Err(CliError::Interrupted)), "{r:?}");
        pty.type_bytes(b"late\n");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut fds = [rustix::event::PollFd::new(
            &pty.slave,
            rustix::event::PollFlags::IN,
        )];
        let none = rustix::event::Timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        let ready = rustix::event::poll(&mut fds, Some(&none)).unwrap();
        assert_eq!(
            ready, 1,
            "round {round}: the late line was taken by an orphan reader"
        );
    }
}

/// Waits on a hook's channel from the async test, with the deadlock limit.
async fn wait_for(rx: Receiver<()>, what: &str) {
    let what = what.to_owned();
    tokio::task::spawn_blocking(move || {
        rx.recv_timeout(WAIT)
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
    })
    .await
    .unwrap();
}

fn sigint_self() {
    rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::INT).unwrap();
}

// Case A: the in-lock flag check. The reader is held after the outer readiness poll, before it
// takes the lock; the cancel completes; a marker is queued; the reader is released and finishes;
// only then is the marker looked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pty_cancel_before_the_reader_takes_the_lock_leaves_later_input() {
    let pty = Pty::open();
    let (gate_tx, gate_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let armed = AtomicBool::new(true);
    let hooks = Hooks {
        before_lock: Some(Arc::new(move |_| {
            if armed.swap(false, Ordering::SeqCst) {
                gate_tx.send(()).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(WAIT)
                    .expect("the test releases the reader");
            }
        })),
        done: Some(Arc::new(move || {
            let _ = done_tx.send(());
        })),
        ..Hooks::default()
    };
    let term = pty.term_with(hooks);
    let task = pty.start_ask(&term).await;
    pty.type_bytes(b"a\n");
    wait_for(gate_rx, "the reader at the gate").await;
    sigint_self();
    let r = tokio::time::timeout(WAIT, task)
        .await
        .expect("the prompt ended")
        .unwrap();
    assert!(matches!(r, Err(CliError::Interrupted)), "{r:?}");
    pty.type_bytes(b"late\n");
    pty.wait_until("the late line to be queued", || pty.slave_readable())
        .await;
    release_tx.send(()).unwrap();
    wait_for(done_rx, "the reader to finish").await;
    assert!(
        pty.slave_readable(),
        "the reader took the late line after the cancel"
    );
    assert_eq!(pty.read_slave(), b"late\n");
}

// Case B: the cancel waits for a read in flight. The reader is held under the lock until the
// cancel's stop flag is visible (it is stored before the cancel waits for the lock), so the
// cancel is parked on the lock; it must not finish while the reader is still in flight.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pty_cancel_waits_for_a_read_in_flight() {
    let pty = Pty::open();
    let before = pty.attrs();
    let (held_tx, held_rx) = mpsc::channel::<()>();
    let (flag_tx, flag_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let release_rx = Mutex::new(release_rx);
    let armed = AtomicBool::new(true);
    let hooks = Hooks {
        under_lock: Some(Arc::new(move |_, stop| {
            if armed.swap(false, Ordering::SeqCst) {
                held_tx.send(()).unwrap();
                let start = Instant::now();
                while !stop.is_set() {
                    assert!(
                        start.elapsed() < WAIT,
                        "the cancel never raised the stop flag"
                    );
                    std::thread::yield_now();
                }
                flag_tx.send(()).unwrap();
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(WAIT)
                    .expect("the test releases the reader");
            }
        })),
        ..Hooks::default()
    };
    let term = pty.term_with(hooks);
    let task = pty.start_ask(&term).await;
    pty.type_bytes(b"a\n");
    wait_for(held_rx, "the reader holding the lock").await;
    sigint_self();
    wait_for(flag_rx, "the stop flag").await;
    // A correct cancel is parked on the lock and cannot be finished here (no false failure);
    // one that does not wait for the reader finishes within this time.
    // (A plain sleep on the test's own thread: the cancel is parked on the lock on a runtime
    // worker, and this must not depend on the runtime's timers.)
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        !task.is_finished(),
        "the cancel finished while a read was in flight"
    );
    release_tx.send(()).unwrap();
    let r = tokio::time::timeout(WAIT, task)
        .await
        .expect("the prompt ended")
        .unwrap();
    // The line typed before the cancel may have been read; either outcome ends the prompt.
    assert!(
        matches!(r, Err(CliError::Interrupted)) || r.as_deref().is_ok_and(|k| k == b"a"),
        "{r:?}"
    );
    assert!(same_modes(&before, &pty.attrs()));
}

// Case C: a flush after readiness cannot block the reader. The queue is flushed (as the driver
// does for a Ctrl-C) between "ready" and `read(2)`; a blocking read would hold the lock forever
// and the cancel would never finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pty_input_flushed_after_readiness_cannot_block_cancellation() {
    let pty = Pty::open();
    let before = pty.attrs();
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let armed = AtomicBool::new(true);
    let hooks = Hooks {
        under_lock: Some(Arc::new(move |fd, _| {
            if armed.swap(false, Ordering::SeqCst) {
                termios::tcflush(fd, termios::QueueSelector::IFlush).unwrap();
                entered_tx.send(()).unwrap();
            }
        })),
        ..Hooks::default()
    };
    let term = pty.term_with(hooks);
    let task = pty.start_ask(&term).await;
    pty.type_bytes(b"a\n");
    wait_for(entered_rx, "the reader after the flush").await;
    sigint_self();
    let r = tokio::time::timeout(WAIT, task)
        .await
        .expect("the cancel was blocked by a reader stuck in read")
        .unwrap();
    assert!(matches!(r, Err(CliError::Interrupted)), "{r:?}");
    assert!(same_modes(&before, &pty.attrs()));
}

#[tokio::test]
async fn pty_partial_secret_input_is_flushed_when_the_prompt_is_cancelled() {
    // A partial secret line is queued in the terminal when the prompt is cancelled by an
    // external signal (not the terminal's own Ctrl-C handling, which would flush by itself). A
    // bare newline typed afterwards must come back alone: the restore discarded the partial.
    let pty = Pty::open();
    let term = pty.term(None);
    let task = pty.start_ask(&term).await;
    pty.type_bytes(b"sk-par");
    // Let the terminal driver take the bytes into its line buffer before the cancel.
    tokio::time::sleep(Duration::from_millis(500)).await;
    sigint_self();
    let r = tokio::time::timeout(WAIT, task).await.unwrap().unwrap();
    assert!(matches!(r, Err(CliError::Interrupted)), "{r:?}");
    pty.type_bytes(b"\n");
    pty.wait_until("the newline to be queued", || pty.slave_readable())
        .await;
    assert_eq!(
        pty.read_slave(),
        b"\n",
        "the partial secret was left in the terminal"
    );
}

#[tokio::test]
async fn pty_ctrl_c_flushing_the_queue_cannot_block_cancellation() {
    // A real Ctrl-C (the terminal's VINTR character) makes the terminal driver flush the input
    // queue itself. A reader that saw a ready line a moment before must not then block in
    // `read(2)` while the cancel waits for it: each round types a line and VINTR together, then
    // cancels, and the prompt must still end and restore echo.
    for round in 0..30 {
        let pty = Pty::open();
        let before = pty.attrs();
        let term = pty.term(None);
        let task = pty.start_ask(&term).await;
        pty.type_bytes(b"k\n\x03");
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::INT)
            .unwrap();
        let r = tokio::time::timeout(WAIT, task)
            .await
            .unwrap_or_else(|_| panic!("round {round}: the cancel was blocked by the reader"))
            .unwrap();
        // The line may be read before the cancel lands; either way the prompt ended.
        assert!(
            matches!(r, Err(CliError::Interrupted)) || r.as_deref().is_ok_and(|k| k == b"k"),
            "round {round}: {r:?}"
        );
        assert!(same_modes(&before, &pty.attrs()), "round {round}");
    }
}

#[tokio::test]
async fn pty_restores_echo_after_sigint_through_the_cli_branch() {
    // As `run_interruptible` does: the command races `ctrl_c()`, and the loser is dropped.
    let pty = Pty::open();
    let before = pty.attrs();
    let term = pty.term(None);
    let raiser = {
        let text = Arc::clone(&pty.seen);
        tokio::spawn(async move {
            while !String::from_utf8_lossy(&text.lock().unwrap()).contains(LABEL) {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::INT)
                .unwrap();
        })
    };
    let ended = {
        let command = ask(&term, LABEL, "the API key");
        tokio::pin!(command);
        // The loser is dropped when this block ends, before the terminal is looked at.
        tokio::select! {
            r = &mut command => r.map(|_| ()),
            _ = tokio::signal::ctrl_c() => Err(CliError::Interrupted),
        }
    };
    raiser.await.unwrap();
    assert!(matches!(ended, Err(CliError::Interrupted)), "{ended:?}");
    assert!(same_modes(&before, &pty.attrs()));
}
