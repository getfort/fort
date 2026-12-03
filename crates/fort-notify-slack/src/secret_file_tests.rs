use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use super::*;

/// A fresh private directory for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fort-slack-{name}-{}", ulid::Ulid::generate()));
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

#[test]
fn secret_file_open_refuses_fifo_and_symlink_without_blocking() {
    // contract: SEC-005 (a key file is a regular file: a FIFO or symlink swapped in after the
    // check is refused at once, and start-up never blocks on it)
    let dir = scratch("open");
    let fifo = dir.join("action.key");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());

    let (tx, rx) = mpsc::channel();
    let path = fifo.clone();
    let worker = std::thread::spawn(move || {
        let _ = tx.send(open_checked(&path).map(|_| ()).map_err(|e| e.kind()));
    });
    let opened = rx.recv_timeout(Duration::from_secs(1)).ok();
    if opened.is_none() {
        // Blocked waiting for a writer: be that writer, so the worker ends, then fail.
        drop(std::fs::OpenOptions::new().write(true).open(&fifo));
    }
    worker.join().unwrap();
    assert!(opened.is_some(), "open blocked on a FIFO");
    assert_eq!(read(&fifo, 64).unwrap_err(), "is not a regular file");

    // A symlink to a private key file is not followed.
    let real = dir.join("real.key");
    std::fs::write(&real, b"0123456789abcdef").unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = dir.join("link.key");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert!(open_checked(&link).is_err(), "a symlink is not followed");
    assert!(read(&link, 64).is_err());
    assert_eq!(read(&real, 64).unwrap().as_slice(), b"0123456789abcdef");
    std::fs::remove_dir_all(&dir).unwrap();
}
