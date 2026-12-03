//! Sections owned by design/10 §5: `[toolhost]`, `[relay]` and `[secrets]`. The relay's
//! attestation freshness and replay-cache size are `[attest]`'s (design/02 §9, R49).

use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;

/// `[toolhost]`: Docker-hosted tool servers.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ToolhostConfig {
    /// Docker API socket; must exist at start.
    pub docker_socket: PathBuf,
    /// Per Docker API call, 1..=300 s.
    pub docker_timeout_secs: u32,
    /// Per image pull, 10..=3600 s.
    pub pull_timeout_secs: u32,
    /// Tool network; fixed to `fort-tools` in v0.
    pub network_name: String,
    /// Linux bridge name, at most 15 bytes.
    pub bridge_name: String,
    /// Tool network IPv4 CIDR, /16../28; must not overlap docker0 or another Docker network.
    pub subnet: String,
    /// CPUs per tool server unless its spec says otherwise, 0.05..=`max_cpus`.
    pub default_cpus: f64,
    /// Memory per tool server, 32..=`max_memory_mb` MiB.
    pub default_memory_mb: u32,
    /// Process limit per tool server, 16..=4096.
    pub default_pids: u32,
    /// Largest CPU limit a spec may ask for.
    pub max_cpus: f64,
    /// Largest memory limit a spec may ask for (MiB).
    pub max_memory_mb: u32,
    /// Start to healthy, 5..=600 s.
    pub start_timeout_secs: u32,
    /// Health check cadence, 2..=300 s.
    pub health_interval_secs: u32,
    /// Per health check, 100..=30000 ms.
    pub health_timeout_ms: u32,
    /// Failed checks before unhealthy, 1..=20.
    pub health_failures: u32,
    /// Unhealthy this long → restart, 30..=3600 s.
    pub unhealthy_restart_secs: u32,
    /// First restart backoff.
    pub restart_backoff_initial_ms: u32,
    /// Largest restart backoff.
    pub restart_backoff_max_secs: u32,
    /// Restarts within the window that make a crash loop.
    pub crashloop_restarts: u32,
    /// The crash-loop window.
    pub crashloop_window_secs: u32,
    /// Wait before retrying a crash-looping server.
    pub crashloop_retry_secs: u32,
    /// Drain before stopping a server.
    pub drain_secs: u32,
    /// SIGTERM → SIGKILL grace.
    pub stop_grace_secs: u32,
    /// Container log file size (MiB).
    pub log_max_size_mb: u32,
    /// Container log files kept.
    pub log_max_files: u32,
}

/// The only tool network name in v0.
pub const TOOL_NETWORK: &str = "fort-tools";

impl Default for ToolhostConfig {
    fn default() -> Self {
        Self {
            docker_socket: "/var/run/docker.sock".into(),
            docker_timeout_secs: 30,
            pull_timeout_secs: 600,
            network_name: TOOL_NETWORK.into(),
            bridge_name: "arc-tools0".into(),
            subnet: "172.30.0.0/24".into(),
            default_cpus: 0.5,
            default_memory_mb: 256,
            default_pids: 256,
            max_cpus: 4.0,
            max_memory_mb: 8192,
            start_timeout_secs: 120,
            health_interval_secs: 10,
            health_timeout_ms: 2000,
            health_failures: 3,
            unhealthy_restart_secs: 300,
            restart_backoff_initial_ms: 1000,
            restart_backoff_max_secs: 60,
            crashloop_restarts: 5,
            crashloop_window_secs: 600,
            crashloop_retry_secs: 300,
            drain_secs: 30,
            stop_grace_secs: 10,
            log_max_size_mb: 10,
            log_max_files: 3,
        }
    }
}

/// `a.b.c.d/len` → (network, prefix length).
fn parse_subnet(s: &str) -> Option<(u32, u32)> {
    let (ip, len) = s.split_once('/')?;
    let ip = ip.parse::<Ipv4Addr>().ok()?;
    let len = len.parse::<u32>().ok().filter(|l| *l <= 32)?;
    Some((u32::from(ip), len))
}

/// `16 <= len <= 28` and no host bits set.
fn subnet_ok(s: &str) -> bool {
    parse_subnet(s)
        .is_some_and(|(net, len)| (16..=28).contains(&len) && net & (u32::MAX >> len) == 0)
}

/// True when `ip` lies inside the CIDR `subnet` (false when `subnet` does not parse).
pub(crate) fn subnet_contains(subnet: &str, ip: Ipv4Addr) -> bool {
    parse_subnet(subnet).is_some_and(|(net, len)| {
        let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
        u32::from(ip) & mask == net & mask
    })
}

impl ToolhostConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        let k = |s: &str| format!("toolhost.{s}");
        c.absolute(&k("docker_socket"), &self.docker_socket);
        c.range(&k("docker_timeout_secs"), self.docker_timeout_secs, 1, 300);
        c.range(&k("pull_timeout_secs"), self.pull_timeout_secs, 10, 3600);
        c.require(
            self.network_name == TOOL_NETWORK,
            &k("network_name"),
            "is fixed to fort-tools in v0",
        );
        c.require(
            self.bridge_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            &k("bridge_name"),
            "letters, digits and - only",
        );
        c.range(&k("bridge_name"), self.bridge_name.len(), 1, 15);
        c.require(
            subnet_ok(&self.subnet),
            &k("subnet"),
            "must be an IPv4 CIDR between /16 and /28 with no host bits",
        );
        c.finite(&k("max_cpus"), self.max_cpus, 0.05, f64::from(u16::MAX));
        c.at_least(&k("max_memory_mb"), self.max_memory_mb, 32);
        c.finite(&k("default_cpus"), self.default_cpus, 0.05, self.max_cpus);
        self.validate_restarts(c);
        c.range(
            &k("default_memory_mb"),
            self.default_memory_mb,
            32,
            self.max_memory_mb,
        );
        c.range(&k("default_pids"), self.default_pids, 16, 4096);
        c.range(&k("start_timeout_secs"), self.start_timeout_secs, 5, 600);
        c.range(
            &k("health_interval_secs"),
            self.health_interval_secs,
            2,
            300,
        );
        c.range(&k("health_timeout_ms"), self.health_timeout_ms, 100, 30_000);
        c.range(&k("health_failures"), self.health_failures, 1, 20);
        c.range(
            &k("unhealthy_restart_secs"),
            self.unhealthy_restart_secs,
            30,
            3600,
        );
    }
    /// Restart, crash-loop, drain and log settings: zero is never meant.
    fn validate_restarts(&self, c: &mut Checker) {
        let k = |s: &str| format!("toolhost.{s}");
        for (key, v) in [
            (
                "restart_backoff_initial_ms",
                self.restart_backoff_initial_ms,
            ),
            ("restart_backoff_max_secs", self.restart_backoff_max_secs),
            ("crashloop_restarts", self.crashloop_restarts),
            ("crashloop_window_secs", self.crashloop_window_secs),
            ("crashloop_retry_secs", self.crashloop_retry_secs),
            ("stop_grace_secs", self.stop_grace_secs),
            ("log_max_size_mb", self.log_max_size_mb),
            ("log_max_files", self.log_max_files),
        ] {
            c.positive(&k(key), v);
        }
    }
}

/// `[relay]`: the HTTP endpoint on `<docker0>:7450` (design/10 §3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RelayConfig {
    /// `docker0:<port>` or `<docker0 IPv4>:<port>`; any other interface or address is
    /// rejected (ARC-007).
    pub bind: String,
    /// The ceiling for every tool server (R14); equals `gate.max_payload_bytes`.
    pub max_body_bytes: u64,
    /// Reading a request body.
    pub body_read_timeout_secs: u32,
    /// Connecting to a tool server.
    pub connect_timeout_ms: u32,
    /// Waiting for response headers; a server may override up to 600 s.
    pub default_response_headers_secs: u32,
    /// Whole request.
    pub max_request_secs: u32,
    /// Idle SSE stream.
    pub sse_idle_timeout_secs: u32,
    /// Longest SSE stream.
    pub max_sse_stream_secs: u32,
    /// Largest response.
    pub max_response_bytes: u64,
    /// Concurrent requests per agent.
    pub max_in_flight_per_agent: u32,
    /// Concurrent requests overall.
    pub max_in_flight_total: u32,
    /// MCP session bindings held.
    pub session_binding_max: u32,
    /// Idle session binding lifetime.
    pub session_binding_idle_secs: u32,
    /// Rejection ledger entries are summarised per interval.
    pub rejection_ledger_interval_ms: u32,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            bind: "docker0:7450".into(),
            max_body_bytes: 1_048_576,
            body_read_timeout_secs: 10,
            connect_timeout_ms: 2000,
            default_response_headers_secs: 120,
            max_request_secs: 600,
            sse_idle_timeout_secs: 300,
            max_sse_stream_secs: 3600,
            max_response_bytes: 16_777_216,
            max_in_flight_per_agent: 16,
            max_in_flight_total: 256,
            session_binding_max: 10_000,
            session_binding_idle_secs: 86_400,
            rejection_ledger_interval_ms: 1000,
        }
    }
}

/// The only interface `relay.bind` may name.
pub const RELAY_INTERFACE: &str = "docker0";

/// A parsed `relay.bind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RelayBind {
    /// The first IPv4 address of this interface (always [`RELAY_INTERFACE`]).
    Interface {
        /// Linux interface name (≤ 15 bytes).
        name: String,
        /// Port.
        port: u16,
    },
    /// A literal address.
    Addr(SocketAddrV4),
}

impl RelayConfig {
    /// Parses `bind`; `None` if malformed, an interface other than `docker0`, or an
    /// unspecified, loopback, multicast or broadcast address (ARC-007).
    pub fn parsed_bind(&self) -> Option<RelayBind> {
        if let Ok(a) = self.bind.parse::<SocketAddrV4>() {
            let ip = a.ip();
            let unicast = !ip.is_unspecified()
                && !ip.is_loopback()
                && !ip.is_multicast()
                && !ip.is_broadcast();
            return (unicast && a.port() != 0).then_some(RelayBind::Addr(a));
        }
        // The relay listens only beside docker0 (architecture §A, design/10 §3): the one
        // interface name accepted is `docker0`, so `eth0:7450` can never expose it on a host
        // interface; an address bind must be docker0's own (checked against
        // `openshell.docker0_ip` in the cross-section checks).
        let (name, port) = self.bind.rsplit_once(':')?;
        let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
        (name == RELAY_INTERFACE).then(|| RelayBind::Interface {
            name: name.to_owned(),
            port,
        })
    }

    pub(crate) fn validate(&self, c: &mut Checker) {
        c.require(
            self.parsed_bind().is_some(),
            "relay.bind",
            "must be docker0:<port> or <docker0 IPv4>:<port> (ARC-007)",
        );
        for (key, v) in [
            ("body_read_timeout_secs", self.body_read_timeout_secs),
            ("connect_timeout_ms", self.connect_timeout_ms),
            ("max_request_secs", self.max_request_secs),
            ("sse_idle_timeout_secs", self.sse_idle_timeout_secs),
            ("max_sse_stream_secs", self.max_sse_stream_secs),
            ("max_in_flight_per_agent", self.max_in_flight_per_agent),
            ("session_binding_max", self.session_binding_max),
            ("session_binding_idle_secs", self.session_binding_idle_secs),
            (
                "rejection_ledger_interval_ms",
                self.rejection_ledger_interval_ms,
            ),
        ] {
            c.positive(&format!("relay.{key}"), v);
        }
        c.positive("relay.max_body_bytes", self.max_body_bytes);
        c.positive("relay.max_response_bytes", self.max_response_bytes);
        c.range(
            "relay.default_response_headers_secs",
            self.default_response_headers_secs,
            1,
            600,
        );
        c.require(
            self.default_response_headers_secs <= self.max_request_secs,
            "relay.default_response_headers_secs",
            "must not exceed relay.max_request_secs",
        );
        c.require(
            self.max_in_flight_per_agent <= self.max_in_flight_total,
            "relay.max_in_flight_per_agent",
            "must not exceed relay.max_in_flight_total",
        );
    }
}

/// `[secrets]`: tool-server secrets sealed with the KEK.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SecretsConfig {
    /// Key-encryption key: exactly 32 bytes, 0600 `fort`.
    pub kek_path: PathBuf,
    /// Largest secret value.
    pub max_value_bytes: u32,
    /// Secrets per project.
    pub max_per_project: u32,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            kek_path: "${keys_dir}/toolsecrets.kek".into(),
            max_value_bytes: 65_536,
            max_per_project: 256,
        }
    }
}

impl SecretsConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        c.absolute("secrets.kek_path", &self.kek_path);
        c.positive("secrets.max_value_bytes", self.max_value_bytes);
        c.positive("secrets.max_per_project", self.max_per_project);
    }
}
