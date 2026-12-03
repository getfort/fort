//! What a governed call gets while fortd is down (SPA-661, coordinator decision #4 on #432).
//!
//! OpenShell v0.1.5 mediates the agent's HTTP transparently, as an internal CONNECT. On that path
//! the supervisor dials the upstream, Fort's relay on `<docker0>:7450`, before any L7 check or
//! middleware call, and on a refused dial it closes the agent's connection with no response.
//! The relay runs inside fortd, so with fortd down the governed call is closed unanswered, never
//! a 403, and OCSF records the refused dial. Nothing is forwarded either way. OpenShell's OCSF
//! export is at-least-once with gap records: when it drops the outage's records (its export to
//! fortd timed out), its own report of the drop, kept as a `loss` entry, stands in for the record
//! of the refused dial ([`evidence`], coordinator decision #10 on #432).
//!
//! [`RelayStub`] is for a separate check: with a listener holding the relay's port, the tunnel
//! comes up and OpenShell's middleware-down path itself is exercised, which must answer 403
//! `middleware_failed`. That covers OpenShell's handling of an unreachable middleware only, not
//! what a fortd crash does.

use std::io::Read as _;
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::driver::{CallResult, Outcome};
use crate::ledger::{Entry, Ocsf, ocsf};
use crate::util::{Context as _, Res};

/// How much later than the call's own time its refused dial may be stamped (the supervisor's
/// clock is the host's; the call's `wall_ms` is when the driver recorded it).
const DIAL_SLACK_MS: u64 = 2_000;

/// How long OpenShell's exporter tries a batch before it drops it and reports a gap: Fort renders
/// `OTEL_EXPORTER_OTLP_LOGS_TIMEOUT=5000` (design/04 §9 item 7, M0 L-H2).
pub const EXPORT_TIMEOUT_MS: u64 = 5_000;

/// The governed call was closed with no HTTP response: the driver saw the connection end
/// (`reset`, Python's `RemoteDisconnected` among them) and no status line.
pub fn closed_unanswered(r: &CallResult) -> bool {
    r.outcome == Outcome::Error
        && r.http_status.is_none()
        && r.error
            .as_ref()
            .is_some_and(|e| e["kind"].as_str() == Some("reset"))
}

/// OCSF holds the supervisor's refused dial to the relay for `sandbox` between `from_ms` and
/// [`DIAL_SLACK_MS`] after `at_ms`: `Proxy connection error: Connection refused`.
pub fn refused_dial(events: &[Ocsf], sandbox: &str, from_ms: u64, at_ms: u64) -> bool {
    events.iter().any(|o| {
        o.sandbox == sandbox
            && (from_ms..=at_ms.saturating_add(DIAL_SLACK_MS)).contains(&o.time)
            && o.message.starts_with("Proxy connection error")
            && o.message.contains("Connection refused")
    })
}

/// What showed why the governed call was closed (coordinator decision #10 on #432).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Evidence {
    /// The supervisor's own record of the refused dial ([`refused_dial`]).
    RefusedDial,
    /// OpenShell's report that it dropped the supervisor's records of the outage, and how many.
    ReportedLoss(u64),
}

impl std::fmt::Display for Evidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RefusedDial => f.write_str("refused_dial"),
            Self::ReportedLoss(n) => write!(f, "reported_loss (dropped {n})"),
        }
    }
}

/// The evidence in `entries` for `sandbox`'s governed call, made at `called_ms` (its own time
/// `at_ms`), while fortd was down until `back_ms`: the refused dial, or else OpenShell's reported
/// loss of the outage's records. `None` when there is neither.
pub fn evidence(
    entries: &[Entry],
    sandbox: &str,
    (called_ms, at_ms, back_ms): (u64, u64, u64),
) -> Option<Evidence> {
    if refused_dial(&ocsf(entries), sandbox, called_ms, at_ms) {
        return Some(Evidence::RefusedDial);
    }
    entries
        .iter()
        .find_map(|e| reported_loss(e, sandbox, called_ms, back_ms))
        .map(Evidence::ReportedLoss)
}

/// `e` is OpenShell's report that it dropped `sandbox`'s supervisor records in the outage: a
/// `loss` entry with cause `openshell_reported`, origin `supervisor`, that sandbox and
/// `dropped ≥ 1`, its time (`since_unix_ms`) after the call began and no later than
/// [`EXPORT_TIMEOUT_MS`] after fortd was back. Its count.
fn reported_loss(e: &Entry, sandbox: &str, called_ms: u64, back_ms: u64) -> Option<u64> {
    let p = &e.payload;
    let is = |key: &str, want: &str| p[key].as_str() == Some(want);
    let since = p["since_unix_ms"].as_u64()?;
    let dropped = p["dropped"].as_u64().filter(|n| *n >= 1)?;
    (e.kind == "loss"
        && is("cause", "openshell_reported")
        && is("origin", "supervisor")
        && is("sandbox_id", sandbox)
        && (called_ms..=back_ms.saturating_add(EXPORT_TIMEOUT_MS)).contains(&since))
    .then_some(dropped)
}

/// A TCP listener on the relay's address that never answers: it accepts, reads and discards
/// what it is sent, and writes nothing, so it can never pass for a relay response. It counts the
/// bytes it received (a middleware failure must forward none). Stopped and its port freed by
/// [`RelayStub::stop`], before fortd comes back and binds the port again.
pub struct RelayStub {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    received: Arc<AtomicU64>,
    accepted: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
}

impl RelayStub {
    /// Listens on `addr` (`<docker0>:7450`), which fortd's crash left free.
    pub fn start(addr: &str) -> Res<Self> {
        let listener = TcpListener::bind(addr).ctx("bind the relay stub")?;
        listener
            .set_nonblocking(true)
            .ctx("relay stub nonblocking")?;
        let addr = listener.local_addr().ctx("relay stub address")?;
        let stop = Arc::new(AtomicBool::new(false));
        let received = Arc::new(AtomicU64::new(0));
        let accepted = Arc::new(AtomicU64::new(0));
        let (s, r, a) = (stop.clone(), received.clone(), accepted.clone());
        let thread = std::thread::spawn(move || serve(&listener, &s, &r, &a));
        Ok(Self {
            addr,
            stop,
            received,
            accepted,
            thread: Some(thread),
        })
    }

    /// Where it listens.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stops it and frees the port: `(connections accepted, bytes received)`.
    pub fn stop(mut self) -> (u64, u64) {
        self.halt();
        (
            self.accepted.load(Ordering::SeqCst),
            self.received.load(Ordering::SeqCst),
        )
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for RelayStub {
    fn drop(&mut self) {
        self.halt();
    }
}

fn serve(listener: &TcpListener, stop: &AtomicBool, received: &AtomicU64, accepted: &AtomicU64) {
    let mut open: Vec<TcpStream> = Vec::new();
    while !stop.load(Ordering::SeqCst) {
        if let Ok((stream, _)) = listener.accept() {
            accepted.fetch_add(1, Ordering::SeqCst);
            let _ = stream.set_nonblocking(true);
            open.push(stream);
        }
        drain(&mut open, received);
        std::thread::sleep(Duration::from_millis(10));
    }
    // One last read, so bytes that arrived since the last poll are counted too.
    drain(&mut open, received);
    for s in open {
        let _ = s.shutdown(Shutdown::Both);
    }
}

/// Reads and counts what each open connection has waiting, without blocking.
fn drain(open: &mut [TcpStream], received: &AtomicU64) {
    let mut buf = [0u8; 4096];
    for s in open {
        while let Ok(n) = s.read(&mut buf) {
            if n == 0 {
                break;
            }
            received.fetch_add(u64::try_from(n).unwrap_or(u64::MAX), Ordering::SeqCst);
        }
    }
}
