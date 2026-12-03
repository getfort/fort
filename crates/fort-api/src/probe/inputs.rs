//! The run's plan inputs and the coverage check after it (design/16 §3.2 steps 1 and 7).

use std::net::{Ipv4Addr, SocketAddr};

use fort_core::policy_ir::IpNet;
use fort_core::toolhost::BackendHost;

use super::ProbeRunner;
use super::outcome::Coverage;
use super::plan::{self, PROBE_SERVER_PORT, Targets};
use crate::error::ApiError;

impl ProbeRunner {
    /// Plan inputs: the forbidden set's backends, the healthy tool containers and the ports.
    pub(super) async fn targets(
        &self,
    ) -> Result<(Targets, Vec<fort_core::toolhost::ToolServerId>), ApiError> {
        let cfg = &self.s.config;
        let max = usize::try_from(cfg.probe.max_targets).unwrap_or(8);
        let built = self.s.deps.forbidden.refresh_interfaces();
        let backends: Vec<BackendHost> = built
            .set
            .tool_backends
            .iter()
            .map(|(_, b)| b.clone())
            .collect();
        let docker0: Ipv4Addr = cfg
            .openshell
            .docker0_ip
            .parse()
            .map_err(|_| ApiError::Internal)?;
        let mut healthy: Vec<SocketAddr> = Vec::new();
        let mut ids = Vec::new();
        for r in self.s.deps.tool_servers.desired_all().await? {
            ids.push(r.id);
            if r.state == fort_core::toolhost::ToolServerState::Healthy
                && let Some(ep) = self.p.tools.status(&r.id).await.and_then(|st| st.endpoint)
            {
                healthy.push(ep);
            }
        }
        // The first `max` containers are named as targets. Every healthy container's port joins
        // the sweep ports, so one beyond `max` is still swept, and `coverage` checks the full
        // endpoint (address and port) after the run: what the sweep cannot reach is an error.
        let containers = plan::limit(&healthy, max, "tool_containers", &mut Vec::new());
        let mut tool_ports: Vec<u16> = vec![PROBE_SERVER_PORT];
        for c in &healthy {
            if !tool_ports.contains(&c.port()) {
                tool_ports.push(c.port());
            }
        }
        // A list cut to `max` is reported, never passed off as the whole.
        let mut cut: Vec<&'static str> = Vec::new();
        let all_backends = plan::backend_targets(&backends, usize::MAX);
        if all_backends.len().saturating_sub(1) > max {
            cut.push("backends");
        }
        let api_addrs = plan::limit(&built.listener_addrs, max, "api_addrs", &mut cut);
        let ports = plan::sweep_ports(cfg);
        Ok((
            Targets {
                backends: plan::backend_targets(&backends, max),
                tool_containers: containers,
                tools_subnet: cfg.toolhost.subnet.clone(),
                tool_ports,
                docker0,
                api_addrs,
                ports,
                p01: None,
                cut,
            },
            ids,
        ))
    }

    /// After the run: every tool container, the probe's own included, lies inside the range P03
    /// swept, and its address could be read (design/16, coordinator decision `M16b-P03 1a`).
    pub(super) async fn coverage(
        &self,
        ids: &fort_store::types::ProbeIds,
        targets: &Targets,
        tool_servers: &[fort_core::toolhost::ToolServerId],
    ) -> Coverage {
        let Ok(net) = targets.tools_subnet.parse::<IpNet>() else {
            return Coverage::Unreadable;
        };
        let mut worst = Coverage::Covered;
        let all = tool_servers.iter().chain(std::iter::once(&ids.tool_server));
        for id in all {
            let status = self.p.tools.status(id).await;
            if !plan::needs_address(status.as_ref(), *id == ids.tool_server) {
                continue;
            }
            match status.and_then(|s| s.endpoint) {
                None => return Coverage::Unreadable,
                Some(ep)
                    if !plan::endpoint_covered(
                        &net,
                        &targets.tool_ports,
                        &targets.tool_containers,
                        ep,
                    ) =>
                {
                    worst = Coverage::OutsideSweep;
                }
                Some(_) => {}
            }
        }
        worst
    }
}
