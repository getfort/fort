//! [`ClientConfig`]: how the adapter reaches the gateway, built from `fortd.toml`'s
//! `[openshell]`, the two `[providers]` waits and `[toolhost].subnet` (design/06 §3.12.6, §5).

use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use fort_config::DaemonConfig;
use fort_config::openshell::Landlock;
use fort_core::runtime::LandlockCompatibility;

use super::ClientError;
use crate::compile::HostEnv;

/// How the adapter reaches the gateway: endpoint, operator mTLS files (paths only, never key
/// material), timeouts, retries. No `Default`: every security value is set explicitly.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// The gateway's `https://` endpoint.
    pub endpoint: String,
    /// The TLS name the gateway's certificate carries.
    pub tls_server_name: String,
    /// The gateway server CA (PEM file).
    pub ca_cert: PathBuf,
    /// fortd's `OU=operator` client certificate (PEM file).
    pub client_cert: PathBuf,
    /// Its key (PEM file).
    pub client_key: PathBuf,
    /// Connect timeout.
    pub connect_timeout: Duration,
    /// Per attempt of every call but `CreateSandbox`.
    pub rpc_timeout: Duration,
    /// Per attempt of `CreateSandbox`.
    pub create_timeout: Duration,
    /// Attempts per call.
    pub retry_max_attempts: u32,
    /// First retry backoff.
    pub retry_initial_backoff: Duration,
    /// Largest retry backoff.
    pub retry_max_backoff: Duration,
    /// HTTP/2 keepalive interval.
    pub keepalive_interval: Duration,
    /// HTTP/2 keepalive timeout.
    pub keepalive_timeout: Duration,
    /// First backoff before a watch reconnects (1 s).
    pub watch_reconnect_initial_backoff: Duration,
    /// Largest backoff before a watch reconnects.
    pub watch_reconnect_max_backoff: Duration,
    /// The gateway version fortd was built against.
    pub expected_gateway_version: String,
    /// Governed even when the gateway version differs.
    pub allow_version_mismatch: bool,
    /// Extensions the gateway must report.
    pub require_extensions: Vec<String>,
    /// Host facts for the compile step.
    pub host: HostEnv,
    /// How long a refresh may take to report `refreshed` (`providers.refresh_ready_timeout_secs`).
    pub refresh_ready_timeout: Duration,
    /// How long a rotation waits for sandbox receipts (`providers.rotation_wait_secs`).
    pub rotation_wait: Duration,
    /// Refresh status poll cadence (1 s).
    pub refresh_poll_interval: Duration,
    /// Receipt poll cadence (1 s).
    pub receipt_poll_interval: Duration,
    /// `ListSandboxes` page size for `adopt` (1000).
    pub list_page_size: u32,
}

impl ClientConfig {
    /// From a validated daemon config. A value that does not parse is `Config { key }` (fort-config
    /// has already checked both).
    pub fn from_config(cfg: &DaemonConfig) -> Result<Self, ClientError> {
        let o = &cfg.openshell;
        let docker0_ip: Ipv4Addr = o.docker0_ip.parse().map_err(|_| ClientError::Config {
            key: "openshell.docker0_ip",
        })?;
        let tools_subnet = cfg
            .toolhost
            .subnet
            .parse()
            .map_err(|_| ClientError::Config {
                key: "toolhost.subnet",
            })?;
        let landlock_compatibility = match o.landlock_compatibility {
            Landlock::HardRequirement => LandlockCompatibility::HardRequirement,
            Landlock::BestEffort => LandlockCompatibility::BestEffort,
        };
        let secs = |s: u32| Duration::from_secs(u64::from(s));
        Ok(Self {
            endpoint: o.endpoint.clone(),
            tls_server_name: o.tls_server_name.clone(),
            ca_cert: o.ca_cert.clone(),
            client_cert: o.client_cert.clone(),
            client_key: o.client_key.clone(),
            connect_timeout: o.connect_timeout.get(),
            rpc_timeout: o.rpc_timeout.get(),
            create_timeout: o.create_timeout.get(),
            retry_max_attempts: o.retry_max_attempts,
            retry_initial_backoff: o.retry_initial_backoff.get(),
            retry_max_backoff: o.retry_max_backoff.get(),
            keepalive_interval: o.keepalive_interval.get(),
            keepalive_timeout: o.keepalive_timeout.get(),
            watch_reconnect_initial_backoff: Duration::from_secs(1),
            watch_reconnect_max_backoff: o.watch_reconnect_max_backoff.get(),
            expected_gateway_version: o.expected_gateway_version.clone(),
            allow_version_mismatch: o.allow_version_mismatch,
            require_extensions: o.require_extensions.clone(),
            host: HostEnv {
                relay_host: o.relay_host.clone(),
                relay_port: o.relay_port,
                docker0_ip,
                tools_subnet,
                middleware_name: o.middleware_name.clone(),
                landlock_compatibility,
                allow_insecure_http: cfg.providers.allow_insecure_http,
            },
            refresh_ready_timeout: secs(cfg.providers.refresh_ready_timeout_secs),
            rotation_wait: secs(cfg.providers.rotation_wait_secs),
            refresh_poll_interval: Duration::from_secs(1),
            receipt_poll_interval: Duration::from_secs(1),
            list_page_size: 1000,
        })
    }
}
