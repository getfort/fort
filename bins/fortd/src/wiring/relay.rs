//! Wires the relay (design/10 §3.7, M12c). Daemon composition (M08i) builds `RelayWiring` from
//! the stores, the stop switch, the gate's registry, the tool host and the ledger; until then the
//! component reports itself unwired.

use std::net::Ipv4Addr;
use std::sync::Arc;

use fort_config::DaemonConfig;
use fort_config::toolhost::{RELAY_INTERFACE, RelayBind as ConfigBind};
use fort_core::Clock;
use fort_core::approval::StopSwitch;
use fort_core::attest::AttestKeys;
use fort_core::gate::GateRegistry;
use fort_core::ledger::DecisionSink;
use fort_store::repos::{AgentRepo, SandboxMapRepo};
use fort_toolhost::DockerToolHost;
use fort_toolhost::relay::{ProbeGrants, RelayBind, RelayDeps, RelayServer, SystemAddrs};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{Deps, WiringError};

/// What the relay needs from the rest of fortd.
#[derive(Clone)]
pub(crate) struct RelayWiring {
    pub(crate) sandboxes: Arc<dyn SandboxMapRepo>,
    pub(crate) agents: Arc<dyn AgentRepo>,
    pub(crate) stop: Arc<dyn StopSwitch>,
    pub(crate) registry: Arc<dyn GateRegistry>,
    /// Shared with the probe runner (M16b), which loads it next to the gate's probe slot.
    pub(crate) probe: Arc<ProbeGrants>,
    pub(crate) toolhost: Arc<DockerToolHost>,
    pub(crate) sink: Arc<dyn DecisionSink>,
    pub(crate) clock: Arc<dyn Clock>,
    /// The attestation key, read at start (a missing key stops fortd, design/10 §4).
    pub(crate) keys: Arc<AttestKeys>,
    pub(crate) shutdown: CancellationToken,
    /// fortd's serve barrier: the relay makes its first bind attempt once it reads `true`.
    pub(crate) serve: tokio::sync::watch::Receiver<bool>,
}

fn failed(reason: &str) -> WiringError {
    WiringError::Failed {
        component: "relay",
        reason: reason.to_owned(),
    }
}

/// `relay.bind` as the interface to follow: `docker0:<port>` as is, and docker0's own IPv4
/// literal (`openshell.docker0_ip`, ARC-007) as `docker0` with its port. The address is resolved at
/// every bind and every 60 s, never once here. Anything else is refused.
pub(crate) fn bind(config: &DaemonConfig) -> Result<(RelayBind, Ipv4Addr), WiringError> {
    let docker0: Ipv4Addr = config
        .openshell
        .docker0_ip
        .parse()
        .map_err(|_| failed("openshell.docker0_ip is not an IPv4 address"))?;
    let port = match config.relay.parsed_bind() {
        Some(ConfigBind::Interface { name, port }) if name == RELAY_INTERFACE => port,
        Some(ConfigBind::Addr(a)) if *a.ip() == docker0 => a.port(),
        _ => {
            return Err(failed(
                "relay.bind must be docker0:<port> or <openshell.docker0_ip>:<port>",
            ));
        }
    };
    let ifname = RELAY_INTERFACE.to_owned();
    Ok((RelayBind { ifname, port }, docker0))
}

/// Builds the relay and spawns it on `tasks`.
pub(crate) fn spawn(deps: &Deps, tasks: &TaskTracker) -> Result<(), WiringError> {
    let Some(w) = deps.relay.clone() else {
        return Err(WiringError::NotImplemented { component: "relay" });
    };
    let (bind, expected) = bind(&deps.config)?;
    let relay = RelayDeps {
        keys: w.keys,
        relay: deps.config.relay.clone(),
        attest: deps.config.attest.clone(),
        bind,
        expected,
        sandboxes: w.sandboxes,
        agents: w.agents,
        stop: w.stop,
        registry: Arc::new(w.registry),
        probe: w.probe,
        toolhost: w.toolhost,
        sink: w.sink,
        clock: w.clock,
        addrs: Arc::new(SystemAddrs),
    };
    let server = RelayServer::new(relay);
    let barrier = w.serve;
    let shutdown = w.shutdown;
    tasks.spawn(async move {
        if super::released(barrier).await {
            server.run(shutdown).await;
        }
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(bind: &str) -> DaemonConfig {
        let mut c = DaemonConfig::default();
        c.openshell.docker0_ip = "172.17.0.1".into();
        c.relay.bind = bind.into();
        c
    }

    // contract: TLH-013 (the relay binds only docker0: both config forms name it; any other
    // address, the wildcard and loopback are refused)
    #[test]
    fn tlh_013_binds_docker0_only() {
        let want = RelayBind {
            ifname: "docker0".into(),
            port: 7450,
        };
        for ok in ["docker0:7450", "172.17.0.1:7450"] {
            assert_eq!(
                bind(&config(ok)).unwrap(),
                (want.clone(), Ipv4Addr::new(172, 17, 0, 1)),
                "{ok}"
            );
        }
        for bad in [
            "0.0.0.0:7450",
            "127.0.0.1:7450",
            "10.0.0.5:7450",
            "eth0:7450",
            "lo:7450",
            "docker0:0",
            "docker0",
        ] {
            assert!(
                matches!(bind(&config(bad)), Err(WiringError::Failed { .. })),
                "{bad}"
            );
        }
    }
}
