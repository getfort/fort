//! The listener helpers of the test world: a `RelayServer` over the world's fakes.

use super::*;

impl World {
    /// A listener over this world's fakes, on `addrs`' docker0 and `port`.
    pub fn server(&self, addrs: Arc<dyn HostAddrs>, port: u16) -> super::super::RelayServer {
        let n = SERVERS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.server_on(addrs, port, self.state.0.join(format!("server-{n}")))
    }

    /// [`server`](Self::server) with its marks in `file`.
    pub fn server_on(
        &self,
        addrs: Arc<dyn HostAddrs>,
        port: u16,
        file: std::path::PathBuf,
    ) -> super::super::RelayServer {
        let core = Core {
            keys: Arc::new(AttestKeys {
                current: key(k()),
                previous: None,
            }),
            relay: RelayConfig::default(),
            attest: AttestConfig {
                high_water_file: file,
                ..AttestConfig::default()
            },
            bind: RelayBind {
                ifname: "docker0".into(),
                port,
            },
            expected: Ipv4Addr::new(172, 17, 0, 1),
            stop: self.stop.clone(),
            registry: self.active.clone(),
            probe: self.probe.clone(),
            sink: Arc::new(self.ledger.clone()),
            clock: self.clock.clone(),
            addrs,
        };
        // The listener's cache starts at `start_ms` too, then the clock is back at its time.
        let now = self.clock.now();
        self.clock
            .set_wall(TimestampMs::from_millis((TS - 60) * 1000));
        let server = super::super::RelayServer::from_parts(Parts {
            core,
            index: self.index.clone(),
            endpoints: self.endpoints.clone(),
        });
        self.clock.set_wall(now);
        server
    }
}
