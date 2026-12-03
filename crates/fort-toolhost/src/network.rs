//! The `fort-tools` network (design/10 §3.1): a bridge on `[toolhost].subnet` with ICC off,
//! masquerade on and IPv6 off. Created when missing; when present every option is verified,
//! and any mismatch is [`ToolHostError::Network`], so no tool server starts on a network Fort
//! did not configure.

use std::collections::HashMap;

use bollard::models::{Ipam, IpamConfig, NetworkCreateRequest};

use crate::ToolhostConfig;
use crate::container::labels::{MANAGED_BY, MANAGED_BY_VALUE};
use crate::container::{Docker, NetworkInfo};
use crate::host::ToolHostError;

/// The network driver.
pub const DRIVER: &str = "bridge";
/// Driver option: the Linux bridge name (`[toolhost].bridge_name`).
pub const OPT_BRIDGE_NAME: &str = "com.docker.network.bridge.name";
/// Driver option: inter-container communication, always `false`.
pub const OPT_ENABLE_ICC: &str = "com.docker.network.bridge.enable_icc";
/// Driver option: masquerade for outbound traffic to backends, always `true`.
pub const OPT_ENABLE_IP_MASQUERADE: &str = "com.docker.network.bridge.enable_ip_masquerade";

/// The driver options `fort-tools` must carry, with their values.
fn required_options(cfg: &ToolhostConfig) -> [(&'static str, String); 3] {
    [
        (OPT_BRIDGE_NAME, cfg.bridge_name.clone()),
        (OPT_ENABLE_ICC, "false".to_owned()),
        (OPT_ENABLE_IP_MASQUERADE, "true".to_owned()),
    ]
}

/// The create request for `fort-tools` (the `docker network create` of design/10 §3.1).
pub fn network_request(cfg: &ToolhostConfig) -> NetworkCreateRequest {
    NetworkCreateRequest {
        name: cfg.network_name.clone(),
        driver: Some(DRIVER.to_owned()),
        ipam: Some(Ipam {
            config: Some(vec![IpamConfig {
                subnet: Some(cfg.subnet.clone()),
                ..IpamConfig::default()
            }]),
            ..Ipam::default()
        }),
        enable_ipv6: Some(false),
        options: Some(
            required_options(cfg)
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
        ),
        labels: Some(HashMap::from([(
            MANAGED_BY.to_owned(),
            MANAGED_BY_VALUE.to_owned(),
        )])),
        ..NetworkCreateRequest::default()
    }
}

/// Whether an existing network has every option of [`network_request`].
fn matches(info: &NetworkInfo, cfg: &ToolhostConfig) -> bool {
    let options_ok = required_options(cfg)
        .iter()
        .all(|(k, v)| info.options.get(*k) == Some(v));
    info.driver == DRIVER
        && info.subnets == [cfg.subnet.as_str()]
        && options_ok
        && !info.ipv6
        && info.labels.get(MANAGED_BY).map(String::as_str) == Some(MANAGED_BY_VALUE)
}

/// Creates `fort-tools` if it is missing, else verifies it. Docker unreachable or slow keeps its
/// own error; every other failure, and any option mismatch, is [`ToolHostError::Network`].
pub async fn ensure_network(
    docker: &dyn Docker,
    cfg: &ToolhostConfig,
) -> Result<(), ToolHostError> {
    let net_err = |e: crate::container::DockerError| e.toolhost(ToolHostError::Network);
    match docker
        .inspect_network(&cfg.network_name)
        .await
        .map_err(net_err)?
    {
        None => docker
            .create_network(&network_request(cfg))
            .await
            .map_err(net_err),
        Some(info) if matches(&info, cfg) => Ok(()),
        Some(_) => Err(ToolHostError::Network),
    }
}
