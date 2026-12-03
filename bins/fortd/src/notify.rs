//! systemd's readiness protocol (OPS-003, design/06 §3.2 step 13): one datagram, `READY=1` or
//! `STOPPING=1`, to `$NOTIFY_SOCKET`. Sending never blocks or fails start-up or shutdown: the
//! socket is nonblocking, and any error is logged once.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::time::Duration;

/// The variable systemd sets for a `Type=notify` service.
const NOTIFY_SOCKET: &str = "NOTIFY_SOCKET";

/// Where readiness goes; nowhere when systemd set no socket.
#[derive(Clone, Debug, Default)]
pub(crate) struct Notifier {
    socket: Option<OsString>,
}

impl Notifier {
    /// `$NOTIFY_SOCKET`, read once.
    pub(crate) fn from_env() -> Self {
        Self {
            socket: std::env::var_os(NOTIFY_SOCKET),
        }
    }

    /// A socket path, or `@name` for an abstract one (tests).
    #[cfg(test)]
    pub(crate) fn at(socket: impl Into<OsString>) -> Self {
        Self {
            socket: Some(socket.into()),
        }
    }

    /// `READY=1`: every listener is bound and start-up is done.
    pub(crate) fn ready(&self) {
        self.send("READY=1");
    }

    /// `STOPPING=1`: shutdown has begun.
    pub(crate) fn stopping(&self) {
        self.send("STOPPING=1");
    }

    /// `WATCHDOG=1`: every watched part made progress (OPS-012).
    pub(crate) fn watchdog(&self) {
        self.send("WATCHDOG=1");
    }

    /// `EXTEND_TIMEOUT_USEC=<d>`: start-up is still making progress, so systemd waits `d` more
    /// before it ends the start (OPS-004).
    pub(crate) fn extend_timeout(&self, d: Duration) {
        self.send(&format!("EXTEND_TIMEOUT_USEC={}", d.as_micros()));
    }

    fn send(&self, state: &str) {
        let Some(target) = &self.socket else {
            return;
        };
        if let Err(error) = deliver(target, state.as_bytes()) {
            tracing::warn!(state, %error, "cannot notify systemd");
        }
    }
}

fn deliver(target: &OsStr, msg: &[u8]) -> io::Result<()> {
    let socket = UnixDatagram::unbound()?;
    socket.set_nonblocking(true)?;
    match target.as_bytes().strip_prefix(b"@") {
        Some(name) => send_abstract(&socket, name, msg),
        None => socket.send_to(msg, Path::new(target)).map(drop),
    }
}

#[cfg(target_os = "linux")]
fn send_abstract(socket: &UnixDatagram, name: &[u8], msg: &[u8]) -> io::Result<()> {
    use std::os::linux::net::SocketAddrExt as _;
    let addr = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
    socket.send_to_addr(msg, &addr).map(drop)
}

#[cfg(not(target_os = "linux"))]
fn send_abstract(_: &UnixDatagram, _: &[u8], _: &[u8]) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "abstract socket names are Linux only",
    ))
}

#[cfg(test)]
#[path = "notify_tests.rs"]
mod tests;
