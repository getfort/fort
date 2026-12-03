#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::Duration;

use fort_testkit::supervisor::TempDir;

use super::*;

fn receiver(dir: &TempDir) -> (UnixDatagram, std::path::PathBuf) {
    let path = dir.path().join("notify.sock");
    (UnixDatagram::bind(&path).unwrap(), path)
}

#[test]
fn notify_sends_ready_and_stopping() {
    let dir = TempDir::new().unwrap();
    let (rx, path) = receiver(&dir);
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let n = Notifier::at(&path);
    n.ready();
    n.stopping();
    let mut buf = [0u8; 64];
    let len = rx.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"READY=1");
    let len = rx.recv(&mut buf).unwrap();
    assert_eq!(&buf[..len], b"STOPPING=1");
}

// contract: OPS-012, OPS-004
#[test]
fn notify_sends_watchdog_and_extension() {
    let dir = TempDir::new().unwrap();
    let (rx, path) = receiver(&dir);
    rx.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let n = Notifier::at(&path);
    n.watchdog();
    n.extend_timeout(Duration::from_mins(2));
    n.extend_timeout(Duration::from_millis(1500));
    let mut buf = [0u8; 64];
    let mut got = Vec::new();
    for _ in 0..3 {
        let len = rx.recv(&mut buf).unwrap();
        got.push(String::from_utf8(buf[..len].to_vec()).unwrap());
    }
    assert_eq!(
        got,
        [
            "WATCHDOG=1",
            "EXTEND_TIMEOUT_USEC=120000000",
            "EXTEND_TIMEOUT_USEC=1500000"
        ]
    );
    // Without a socket they are silent too.
    let silent = Notifier::default();
    silent.watchdog();
    silent.extend_timeout(Duration::from_secs(1));
}

#[test]
fn notify_without_socket_is_silent() {
    let n = Notifier::default();
    n.ready();
    n.stopping();
    // A path that does not exist is logged, never an error or a panic.
    let dir = TempDir::new().unwrap();
    Notifier::at(dir.path().join("absent.sock")).ready();
}

#[tokio::test]
async fn notify_saturated_socket_does_not_block() {
    let dir = TempDir::new().unwrap();
    let (_rx, path) = receiver(&dir);
    let fill = UnixDatagram::unbound().unwrap();
    fill.set_nonblocking(true).unwrap();
    let mut sent = 0;
    while fill.send_to(&[0u8; 512], &path).is_ok() {
        sent += 1;
        assert!(sent < 1_000_000, "the receiver never filled");
    }
    let n = Notifier::at(&path);
    let done = tokio::task::spawn_blocking(move || n.stopping());
    tokio::time::timeout(Duration::from_secs(2), done)
        .await
        .expect("stopping() returns at once")
        .unwrap();
}
