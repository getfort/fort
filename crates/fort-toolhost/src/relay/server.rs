//! The relay's listener (design/10 §2.5, §4): HTTP/1.1 only on docker0's IPv4 and the relay port.
//!
//! The docker0 address is resolved at every bind attempt and re-read every 60 s with the host's
//! address set (step 1): a moved address rebinds, a lost one goes back to retrying. A bind failure
//! retries every 5 s and writes one `relay_unavailable` per outage. An address other than
//! `openshell.docker0_ip` serves but reports `Degraded`, so health fails until `fort up`.

use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use fort_config::gate::AttestConfig;
use fort_config::toolhost::RelayConfig;
use fort_core::Clock;
use fort_core::approval::StopSwitch;
use fort_core::attest::AttestKeys;
use fort_core::ledger::DecisionSink;
use fort_store::repos::{AgentRepo, SandboxMapRepo};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::admit::{Checks, Endpoints, SandboxIndex, StoreIndex};
use super::cuts::Cuts;
use super::forward::Upstream;
use super::grants::{ActiveIr, Grants, ProbeGrants};
use super::handler::{Counters, Relay, Timeouts};
use super::ledger::{Rejections, unavailable};
use super::marks::{MarkStore, log_start_fault};
use super::replay::{Config as ReplayConfig, ReplayCache};
use super::session::Sessions;
use crate::lifecycle::DockerToolHost;

const RETRY: Duration = Duration::from_secs(5);
const RECHECK: Duration = Duration::from_mins(1);
/// How long open connections may finish at shutdown (the gate's drain, design/06 §3.3).
const DRAIN: Duration = Duration::from_secs(5);

/// The host's addresses.
pub trait HostAddrs: Send + Sync {
    /// The first IPv4 address of `name`.
    fn interface_v4(&self, name: &str) -> Option<Ipv4Addr>;
    /// Every address on every interface.
    fn local_ips(&self) -> HashSet<IpAddr>;
}

/// `getifaddrs`.
pub struct SystemAddrs;

impl HostAddrs for SystemAddrs {
    fn interface_v4(&self, name: &str) -> Option<Ipv4Addr> {
        nix::ifaddrs::getifaddrs().ok()?.find_map(|a| {
            let v4 = a.address?.as_sockaddr_in()?.ip();
            (a.interface_name == name).then_some(v4)
        })
    }

    fn local_ips(&self) -> HashSet<IpAddr> {
        let Ok(all) = nix::ifaddrs::getifaddrs() else {
            return HashSet::new();
        };
        all.filter_map(|a| {
            let s = a.address?;
            s.as_sockaddr_in()
                .map(|v| IpAddr::V4(v.ip()))
                .or_else(|| s.as_sockaddr_in6().map(|v| IpAddr::V6(v.ip())))
        })
        .collect()
    }
}

/// Where to listen: an interface (docker0) and the port.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayBind {
    /// The interface.
    pub ifname: String,
    /// The port.
    pub port: u16,
}

/// The relay's state for `SystemService.Health`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RelayState {
    /// Not bound yet.
    Starting = 0,
    /// Listening on `openshell.docker0_ip`.
    Serving = 1,
    /// Listening on a docker0 address that is not `openshell.docker0_ip`.
    Degraded = 2,
    /// Cannot bind; retrying.
    Unavailable = 3,
}

/// The relay's status and counters.
#[derive(Default)]
pub struct RelayStatus {
    state: AtomicU8,
    /// Requests forwarded, refused and answered at step 7a.
    pub counters: Arc<Counters>,
}

impl RelayStatus {
    /// The current state.
    pub fn state(&self) -> RelayState {
        match self.state.load(Ordering::Acquire) {
            1 => RelayState::Serving,
            2 => RelayState::Degraded,
            3 => RelayState::Unavailable,
            _ => RelayState::Starting,
        }
    }

    fn set(&self, s: RelayState) {
        self.state.store(s as u8, Ordering::Release);
    }
}

/// Everything the relay is built from.
pub struct RelayDeps {
    /// The attestation keys (current and previous).
    pub keys: Arc<AttestKeys>,
    /// `[relay]`.
    pub relay: RelayConfig,
    /// `[gate.attest]`: the freshness window and the replay cache size.
    pub attest: AttestConfig,
    /// The interface and port to listen on.
    pub bind: RelayBind,
    /// `openshell.docker0_ip`.
    pub expected: Ipv4Addr,
    /// The sandbox map (step 8).
    pub sandboxes: Arc<dyn SandboxMapRepo>,
    /// The agents (step 8).
    pub agents: Arc<dyn AgentRepo>,
    /// The stop switch (step 9).
    pub stop: Arc<dyn StopSwitch>,
    /// The active bundle (step 10).
    pub registry: Arc<dyn ActiveIr>,
    /// The probe slot (step 10).
    pub probe: Arc<ProbeGrants>,
    /// The endpoint table (step 11).
    pub toolhost: Arc<DockerToolHost>,
    /// The ledger (steps 14 and 17, `relay_rejected`, `relay_unavailable`).
    pub sink: Arc<dyn DecisionSink>,
    /// The clock.
    pub clock: Arc<dyn Clock>,
    /// The host's addresses.
    pub addrs: Arc<dyn HostAddrs>,
}

/// Everything but the two store- and Docker-backed seams, which tests replace.
pub(crate) struct Core {
    pub keys: Arc<AttestKeys>,
    pub relay: RelayConfig,
    pub attest: AttestConfig,
    pub bind: RelayBind,
    pub expected: Ipv4Addr,
    pub stop: Arc<dyn StopSwitch>,
    pub registry: Arc<dyn ActiveIr>,
    pub probe: Arc<ProbeGrants>,
    pub sink: Arc<dyn DecisionSink>,
    pub clock: Arc<dyn Clock>,
    pub addrs: Arc<dyn HostAddrs>,
}

/// The relay's request side, before it is bound.
pub(crate) struct Parts {
    pub core: Core,
    pub index: Arc<dyn SandboxIndex>,
    pub endpoints: Arc<dyn Endpoints>,
}

pub(crate) fn build(
    p: Parts,
    peers: Arc<RwLock<HashSet<IpAddr>>>,
    counters: Arc<Counters>,
) -> Relay {
    let d = &p.core;
    let r = &d.relay;
    let secs = |s: u32| Duration::from_secs(u64::from(s));
    let store = Arc::new(MarkStore::new(d.attest.high_water_file.clone()));
    let cfg = ReplayConfig {
        capacity: d.attest.replay_cache_capacity,
        past: Duration::from(d.attest.max_skew_past),
        future: Duration::from(d.attest.max_skew_future),
    };
    let (replay, start_fault) = ReplayCache::start(cfg, store, d.clock.as_ref());
    Relay {
        keys: d.keys.clone(),
        ceiling: r.max_body_bytes,
        timeouts: Timeouts {
            body_read: secs(r.body_read_timeout_secs),
            max_request: secs(r.max_request_secs),
            sse_idle: secs(r.sse_idle_timeout_secs),
            max_sse_stream: secs(r.max_sse_stream_secs),
            max_response_bytes: r.max_response_bytes,
        },
        peers,
        replay,
        start_fault,
        index: p.index,
        checks: Checks {
            cuts: Cuts::new(d.stop.clone()),
            stop: d.stop.clone(),
            grants: Grants {
                active: d.registry.clone(),
                probe: d.probe.clone(),
            },
            endpoints: p.endpoints,
            sessions: Sessions::new(r.session_binding_max, secs(r.session_binding_idle_secs)),
            sink: d.sink.clone(),
            clock: d.clock.clone(),
            per_agent: r.max_in_flight_per_agent,
            total: Arc::new(Semaphore::new(
                usize::try_from(r.max_in_flight_total).unwrap_or(1),
            )),
            agents: Mutex::new(HashMap::new()),
        },
        upstream: Upstream::new(Duration::from_millis(u64::from(r.connect_timeout_ms))),
        rejections: Arc::new(Rejections::new(
            Duration::from_millis(u64::from(r.rejection_ledger_interval_ms)),
            d.sink.clone(),
        )),
        counters,
        pumps: TaskTracker::new(),
    }
}

/// What the 60 s check does with the listener.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Tick {
    Keep,
    Rebind(SocketAddrV4),
    Lost,
}

pub(crate) fn on_tick(bound: SocketAddrV4, now: Option<Ipv4Addr>) -> Tick {
    match now {
        None => Tick::Lost,
        Some(ip) if ip == *bound.ip() => Tick::Keep,
        Some(ip) => Tick::Rebind(SocketAddrV4::new(ip, bound.port())),
    }
}

/// The relay listener.
pub struct RelayServer {
    relay: Arc<Relay>,
    bind: RelayBind,
    expected: Ipv4Addr,
    addrs: Arc<dyn HostAddrs>,
    sink: Arc<dyn DecisionSink>,
    clock: Arc<dyn Clock>,
    peers: Arc<RwLock<HashSet<IpAddr>>>,
    status: Arc<RelayStatus>,
    /// Every connection, so `run` returns only after they all end.
    conns: TaskTracker,
    /// Cuts the connections still open after the drain.
    kill: CancellationToken,
}

impl RelayServer {
    /// The relay over the store index and the tool host's endpoint table.
    pub fn new(d: RelayDeps) -> Self {
        let index = Arc::new(StoreIndex {
            sandboxes: d.sandboxes,
            agents: d.agents,
        });
        let core = Core {
            keys: d.keys,
            relay: d.relay,
            attest: d.attest,
            bind: d.bind,
            expected: d.expected,
            stop: d.stop,
            registry: d.registry,
            probe: d.probe,
            sink: d.sink,
            clock: d.clock,
            addrs: d.addrs,
        };
        Self::from_parts(Parts {
            core,
            index,
            endpoints: d.toolhost,
        })
    }

    pub(crate) fn from_parts(p: Parts) -> Self {
        let status = Arc::new(RelayStatus::default());
        let peers = Arc::new(RwLock::new(p.core.addrs.local_ips()));
        let (bind, expected) = (p.core.bind.clone(), p.core.expected);
        let (addrs, sink, clock) = (
            p.core.addrs.clone(),
            p.core.sink.clone(),
            p.core.clock.clone(),
        );
        let relay = Arc::new(build(p, peers.clone(), status.counters.clone()));
        Self {
            relay,
            bind,
            expected,
            addrs,
            sink,
            clock,
            peers,
            status,
            conns: TaskTracker::new(),
            kill: CancellationToken::new(),
        }
    }

    /// The status, for health.
    pub fn status(&self) -> Arc<RelayStatus> {
        self.status.clone()
    }

    /// Serves until `shutdown`, then drains: open connections finish their requests for up to
    /// 5 s and the rest are cut (their results recorded), so `run` returns only after every
    /// request has written its record (design/06 §3.3 step 5, before the ledger closes).
    pub async fn run(self, shutdown: CancellationToken) {
        if let Some(fault) = self.relay.start_fault {
            // The clock marks could not be read or written: never bind, say why (TLH-006).
            log_start_fault(fault, self.relay.replay.path());
            self.status.set(RelayState::Unavailable);
            unavailable(self.sink.as_ref(), fault.cause(), self.clock.now());
            shutdown.cancelled().await;
            return;
        }
        self.spawn_flush(shutdown.clone());
        // Watches the stop switch until the drain is over, so a stop during it still cuts.
        let watching = CancellationToken::new();
        tokio::spawn(self.relay.checks.cuts.clone().watch(watching.clone()));
        let _watching = watching.drop_guard();
        let mut outage = false;
        while !shutdown.is_cancelled() {
            match self.bind_once().await {
                Ok(listener) => {
                    outage = false;
                    self.serve(listener, &shutdown).await;
                }
                Err(cause) => {
                    self.unavailable(cause, &mut outage);
                    tokio::select! {
                        () = shutdown.cancelled() => {}
                        () = tokio::time::sleep(RETRY) => {}
                    }
                }
            }
        }
        self.conns.close();
        if tokio::time::timeout(DRAIN, self.conns.wait())
            .await
            .is_err()
        {
            self.kill.cancel();
            self.conns.wait().await;
        }
        // Cut connections drop their response bodies, which ends their pumps; each records.
        self.relay.pumps.close();
        self.relay.pumps.wait().await;
        // Every pending rejection count, including those of the drain (TLH-012).
        self.relay.rejections.flush_all(self.clock.now());
    }

    /// Flushes `relay_rejected` often enough for its one-per-interval records.
    fn spawn_flush(&self, stop: CancellationToken) {
        let (flush, clock) = (self.relay.rejections.clone(), self.clock.clone());
        let every = Duration::from_millis(250);
        tokio::spawn(async move {
            while !stop.is_cancelled() {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = tokio::time::sleep(every) => flush.flush(clock.now()),
                }
            }
        });
    }

    /// A bind failed: unavailable, and one `relay_unavailable` per outage.
    fn unavailable(&self, cause: &'static str, outage: &mut bool) {
        self.status.set(RelayState::Unavailable);
        if !*outage {
            tracing::warn!(cause, "relay cannot bind; retrying every 5 s");
            unavailable(self.sink.as_ref(), cause, self.clock.now());
            *outage = true;
        }
    }

    async fn bind_once(&self) -> Result<(TcpListener, SocketAddrV4), &'static str> {
        let ip = self
            .addrs
            .interface_v4(&self.bind.ifname)
            .ok_or("docker0 has no IPv4 address")?;
        let addr = SocketAddrV4::new(ip, self.bind.port);
        let l = TcpListener::bind(addr).await.map_err(|_| "bind failed")?;
        // The peer set as it is now, not as it was at start (docker0 may have just appeared).
        *self.peers.write().unwrap_or_else(PoisonError::into_inner) = self.addrs.local_ips();
        self.mark(ip);
        Ok((l, addr))
    }

    fn mark(&self, ip: Ipv4Addr) {
        let s = if ip == self.expected {
            RelayState::Serving
        } else {
            RelayState::Degraded
        };
        self.status.set(s);
    }

    async fn serve(
        &self,
        (listener, bound): (TcpListener, SocketAddrV4),
        shutdown: &CancellationToken,
    ) {
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + RECHECK, RECHECK);
        loop {
            tokio::select! {
                () = shutdown.cancelled() => return,
                accepted = listener.accept() => {
                    if let Ok((stream, peer)) = accepted {
                        self.connection(stream, peer, shutdown.clone());
                    }
                }
                _ = tick.tick() => {
                    *self.peers.write().unwrap_or_else(PoisonError::into_inner) = self.addrs.local_ips();
                    match on_tick(bound, self.addrs.interface_v4(&self.bind.ifname)) {
                        Tick::Keep => self.mark(*bound.ip()),
                        Tick::Rebind(_) | Tick::Lost => return,
                    }
                }
            }
        }
    }

    fn connection(&self, stream: tokio::net::TcpStream, peer: SocketAddr, stop: CancellationToken) {
        let relay = self.relay.clone();
        let read = relay.timeouts.body_read;
        let kill = self.kill.clone();
        self.conns.spawn(async move {
            let svc = service_fn(move |req| {
                let relay = relay.clone();
                async move { Ok::<_, Infallible>(relay.handle(req, peer).await) }
            });
            let conn = http1::Builder::new()
                .timer(TokioTimer::new())
                .keep_alive(true)
                .header_read_timeout(read)
                .serve_connection(TokioIo::new(stream), svc);
            let mut conn = std::pin::pin!(conn);
            tokio::select! {
                r = conn.as_mut() => {
                    if r.is_err() {
                        tracing::debug!("relay connection closed with an error");
                    }
                }
                () = stop.cancelled() => {
                    // No new requests; the one in flight may finish until the drain ends.
                    conn.as_mut().graceful_shutdown();
                    tokio::select! {
                        _ = conn.as_mut() => {}
                        () = kill.cancelled() => {}
                    }
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_on_tick() {
        let bound = SocketAddrV4::new(Ipv4Addr::new(172, 17, 0, 1), 7450);
        assert_eq!(
            on_tick(bound, Some(Ipv4Addr::new(172, 17, 0, 1))),
            Tick::Keep
        );
        let moved = Ipv4Addr::new(172, 18, 0, 1);
        assert_eq!(
            on_tick(bound, Some(moved)),
            Tick::Rebind(SocketAddrV4::new(moved, 7450))
        );
        assert_eq!(on_tick(bound, None), Tick::Lost);
    }
}
