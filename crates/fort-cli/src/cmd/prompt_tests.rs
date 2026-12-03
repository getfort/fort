//! The hidden prompt over a scripted terminal: the order of what it does, and that echo comes
//! back on every way out. The real terminal is `prompt_pty_tests.rs`.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use super::fake::{Fake, Read};
use super::{Terminal, ask};
use crate::CliError;

const LABEL: &str = "API key: ";

fn run_with(fake: Fake) -> (Arc<Fake>, Arc<dyn Terminal>) {
    let fake = Arc::new(fake);
    let term: Arc<dyn Terminal> = fake.clone();
    (fake, term)
}

async fn asked(fake: Fake) -> (Arc<Fake>, Result<Vec<u8>, CliError>) {
    let (fake, term) = run_with(fake);
    let r = ask(&term, LABEL, "the API key").await.map(|v| v.to_vec());
    (fake, r)
}

fn usage(r: Result<Vec<u8>, CliError>) -> String {
    match r {
        Err(CliError::Usage(m)) => m,
        other => panic!("expected a usage error, got {other:?}"),
    }
}

#[tokio::test]
async fn hidden_prompt_hides_echo_before_it_prints_and_restores_it() {
    let (fake, r) = asked(Fake::new(Read::Bytes(b"sk-typed\n"))).await;
    assert_eq!(r.unwrap(), b"sk-typed");
    assert_eq!(
        fake.events(),
        ["echo_off", "say:API key: ", "read", "echo_on", "say:\n"]
    );
}

#[tokio::test]
async fn hidden_prompt_restores_echo_when_the_read_fails() {
    let (fake, r) = asked(Fake::new(Read::Fail)).await;
    assert!(matches!(r, Err(CliError::Exit { code: 1, .. })), "{r:?}");
    assert!(fake.events().contains(&"echo_on".to_owned()));
}

#[tokio::test]
async fn hidden_prompt_restores_echo_when_the_line_is_empty() {
    let (fake, r) = asked(Fake::new(Read::Bytes(b"\n"))).await;
    assert_eq!(usage(r), "the API key is empty");
    assert!(fake.events().contains(&"echo_on".to_owned()));
}

#[tokio::test]
async fn hidden_prompt_restores_echo_when_the_line_is_too_long() {
    let (fake, r) = asked(Fake::new(Read::TooLong)).await;
    let m = usage(r);
    assert!(
        m.contains("too long") && m.contains("--api-key-file"),
        "{m}"
    );
    assert!(fake.events().contains(&"echo_on".to_owned()));
}

#[tokio::test]
async fn hidden_prompt_restores_echo_when_the_future_is_dropped() {
    let (tx, rx) = mpsc::channel::<()>();
    let (fake, term) = run_with(Fake::new(Read::Block(rx)));
    // What the CLI's Ctrl-C handler does to the running command.
    let cut = tokio::time::timeout(Duration::from_millis(100), ask(&term, LABEL, "the API key"));
    assert!(cut.await.is_err(), "the read was still waiting");
    assert!(fake.events().contains(&"echo_on".to_owned()));
    drop(tx);
}

#[tokio::test]
async fn hidden_prompt_refuses_an_empty_line_and_end_of_input() {
    for bytes in [&b"\n"[..], b"\r\n", b""] {
        let bytes: &'static [u8] = Box::leak(bytes.to_vec().into_boxed_slice());
        let (_, r) = asked(Fake::new(Read::Bytes(bytes))).await;
        assert_eq!(usage(r), "the API key is empty");
    }
    let e = CliError::Usage(String::new());
    assert_eq!(e.exit_code(), crate::exit::USAGE);
}

#[tokio::test]
async fn hidden_prompt_strips_one_trailing_newline() {
    for (typed, key) in [
        (&b"k1\n"[..], &b"k1"[..]),
        (b"k2\r\n", b"k2"),
        (b"k3", b"k3"),
    ] {
        let typed: &'static [u8] = Box::leak(typed.to_vec().into_boxed_slice());
        let (_, r) = asked(Fake::new(Read::Bytes(typed))).await;
        assert_eq!(r.unwrap(), key);
    }
}

#[tokio::test]
async fn hidden_prompt_never_prints_or_reads_if_echo_cannot_be_hidden() {
    let mut fake = Fake::new(Read::Bytes(b"sk\n"));
    fake.hide_fails = true;
    let (fake, r) = asked(fake).await;
    assert!(matches!(r, Err(CliError::Exit { code: 1, .. })), "{r:?}");
    assert_eq!(fake.events(), ["echo_off"], "no prompt text, no read");
}

#[tokio::test]
async fn hidden_prompt_without_a_terminal_touches_nothing() {
    let mut fake = Fake::new(Read::Bytes(b"sk\n"));
    fake.interactive = false;
    let (fake, r) = asked(fake).await;
    assert!(matches!(r, Err(CliError::Usage(_))), "{r:?}");
    assert!(fake.events().is_empty());
}

#[tokio::test]
async fn hidden_prompt_value_is_moved_not_copied() {
    // contract: PRV-004
    let (fake, term) = run_with(Fake::new(Read::Bytes(b"sk-moved\n")));
    let value = ask(&term, LABEL, "the API key").await.unwrap();
    let seen = fake.buffer.lock().unwrap().unwrap();
    assert_eq!(
        value.as_ptr() as usize,
        seen,
        "the reader's own buffer, never a copy"
    );
}

#[cfg(unix)]
fn raise_sigint() {
    rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::INT).unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn hidden_prompt_sigint_while_echo_is_being_turned_off_is_caught_and_restored() {
    // The window before the CLI's own Ctrl-C handler could exist: the process survives, echo
    // comes back, and nothing is returned (so nothing can be sent). Relies on nextest's process
    // per test: a signal is process-wide.
    let (tx, rx) = mpsc::channel::<()>();
    let mut fake = Fake::new(Read::Block(rx));
    fake.on_hide = Some(raise_sigint);
    let (fake, r) = asked(fake).await;
    assert!(matches!(r, Err(CliError::Interrupted)), "{r:?}");
    assert!(fake.events().contains(&"echo_on".to_owned()));
    drop(tx);
}

#[cfg(unix)]
#[tokio::test]
async fn hidden_prompt_sigint_during_the_read_is_caught_and_restored() {
    let (tx, rx) = mpsc::channel::<()>();
    let (fake, term) = run_with(Fake::new(Read::Block(rx)));
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        raise_sigint();
    });
    let r = ask(&term, LABEL, "the API key").await;
    assert!(matches!(r, Err(CliError::Interrupted)), "{r:?}");
    assert!(fake.events().contains(&"echo_on".to_owned()));
    drop(tx);
}

/// Waits (up to 2 s) until the fake saw its reader stop.
async fn reader_stopped(fake: &Fake) {
    for _ in 0..200 {
        if fake.events().contains(&"reader_stopped".to_owned()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the reader never stopped: {:?}", fake.events());
}

#[tokio::test]
async fn hidden_prompt_reader_stops_when_the_future_is_dropped() {
    let (_tx, rx) = mpsc::channel::<()>();
    let (fake, term) = run_with(Fake::new(Read::Block(rx)));
    let cut = tokio::time::timeout(Duration::from_millis(100), ask(&term, LABEL, "the API key"));
    assert!(cut.await.is_err());
    reader_stopped(&fake).await;
}

#[cfg(unix)]
#[tokio::test]
async fn hidden_prompt_reader_stops_when_interrupted() {
    let (_tx, rx) = mpsc::channel::<()>();
    let (fake, term) = run_with(Fake::new(Read::Block(rx)));
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_millis(100)).await;
        raise_sigint();
    });
    let r = ask(&term, LABEL, "the API key").await;
    assert!(matches!(r, Err(CliError::Interrupted)), "{r:?}");
    reader_stopped(&fake).await;
}
