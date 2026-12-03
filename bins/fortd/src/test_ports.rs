//! Loopback ports for daemons under test (SPA-479).
//!
//! A port read from `bind("127.0.0.1:0")` is closed again before fortd binds it, and in between
//! the kernel may hand it to any process: every `bind(0)` and every outgoing connection's source
//! port come from the same ephemeral range. On a busy CI runner that made fortd's `api.listen`
//! fail with "Address already in use". The ports here come from below every ephemeral range
//! (Linux 32768–60999, macOS 49152–65535), where only explicit binds land, and each is leased:
//! a lock file under the temp directory is held for as long as the lease lives, so no other
//! test process on the machine takes the same port.

use std::fs::{File, OpenOptions};
use std::net::{SocketAddr, TcpListener};
use std::path::Path;

/// The leased range: below every ephemeral range.
const FIRST: u16 = 20_000;
const LAST: u16 = 31_999;

/// One loopback port, kept from other tests while this lives.
#[derive(Debug)]
pub(crate) struct PortLease {
    port: u16,
    /// Holds the port's lock until the lease is dropped.
    _lock: File,
}

impl PortLease {
    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    /// `127.0.0.1:<port>`.
    pub(crate) fn addr(&self) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], self.port))
    }
}

/// A port no other test holds and nothing listens on. Each process starts its search at its
/// own offset, so concurrent test processes rarely contend for the same lock.
pub(crate) fn lease() -> PortLease {
    let dir = std::env::temp_dir().join("fortd-test-ports");
    std::fs::create_dir_all(&dir).unwrap();
    let span = u32::from(LAST - FIRST) + 1;
    let start = std::process::id() % span;
    let ports = (0..span).map(|i| {
        let offset = u16::try_from((start + i) % span).unwrap();
        FIRST + offset
    });
    lease_in(&dir, ports).expect("every test port is taken")
}

/// The first of `ports` whose lock under `dir` is free and that nothing listens on.
fn lease_in(dir: &Path, ports: impl IntoIterator<Item = u16>) -> Option<PortLease> {
    ports.into_iter().find_map(|port| {
        let lock = lock_in(dir, port)?;
        // Something other than a test may listen there.
        TcpListener::bind(("127.0.0.1", port)).ok()?;
        Some(PortLease { port, _lock: lock })
    })
}

/// `port`'s lock under `dir`, unless another lease holds it.
fn lock_in(dir: &Path, port: u16) -> Option<File> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join(port.to_string()))
        .unwrap();
    lock.try_lock().ok()?;
    Some(lock)
}

#[test]
fn leases_are_below_every_ephemeral_range() {
    let held: Vec<PortLease> = (0..20).map(|_| lease()).collect();
    for l in &held {
        assert!(
            (FIRST..=LAST).contains(&l.port()),
            "{} is ephemeral",
            l.port()
        );
    }
}

#[test]
fn a_held_lease_is_not_handed_out_again() {
    let held: Vec<PortLease> = (0..50).map(|_| lease()).collect();
    let mut ports: Vec<u16> = held.iter().map(PortLease::port).collect();
    ports.sort_unstable();
    ports.dedup();
    assert_eq!(ports.len(), held.len(), "a port was leased twice");
}

#[test]
fn a_port_locked_by_another_lease_is_skipped() {
    // Locks only, in this test's own directory: no port is bound.
    let dir = fort_testkit::supervisor::TempDir::new().unwrap();
    let held = lock_in(dir.path(), FIRST).expect("free");
    assert!(
        lock_in(dir.path(), FIRST).is_none(),
        "held by another lease"
    );
    drop(held);
    assert!(lock_in(dir.path(), FIRST).is_some(), "released");
}

#[test]
fn a_port_something_listens_on_is_skipped() {
    // This test's own listener holds the port; `dir` is its own.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let dir = fort_testkit::supervisor::TempDir::new().unwrap();
    assert!(lease_in(dir.path(), [port]).is_none());
}
