//! Sections owned by design/06 §5: `[openshell]` (the runtime adapter) and `[reconciler]`.

use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;
use crate::duration::ConfigDuration as D;

/// `openshell.landlock_compatibility` (D17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Landlock {
    /// Refuse to run without Landlock.
    HardRequirement,
    /// Use Landlock where the kernel has it.
    BestEffort,
}

/// `[openshell]`: how fortd reaches the gateway (design/06 §3.12.6).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OpenShellConfig {
    /// Gateway gRPC endpoint (`https://`).
    pub endpoint: String,
    /// Must match a SAN of the gateway server certificate (design/11).
    pub tls_server_name: String,
    /// Gateway server CA (design/11 §3.5).
    pub ca_cert: PathBuf,
    /// fortd's `OU=operator` client certificate.
    pub client_cert: PathBuf,
    /// Its key.
    pub client_key: PathBuf,
    /// Connect timeout.
    pub connect_timeout: D,
    /// Per-RPC timeout.
    pub rpc_timeout: D,
    /// `CreateSandbox` timeout.
    pub create_timeout: D,
    /// Attempts per call, 1..=10.
    pub retry_max_attempts: u32,
    /// First retry backoff.
    pub retry_initial_backoff: D,
    /// Largest retry backoff.
    pub retry_max_backoff: D,
    /// HTTP/2 keepalive interval.
    pub keepalive_interval: D,
    /// HTTP/2 keepalive timeout.
    pub keepalive_timeout: D,
    /// Largest backoff before a watch reconnects.
    pub watch_reconnect_max_backoff: D,
    /// The gateway version fortd was built against.
    pub expected_gateway_version: String,
    /// Start against another gateway version; `true` only for the weekly conformance job.
    pub allow_version_mismatch: bool,
    /// Extensions the gateway must report as negotiated.
    pub require_extensions: Vec<String>,
    /// Host name sandboxes use for the relay.
    pub relay_host: String,
    /// Relay port.
    pub relay_port: u16,
    /// The `docker0` IPv4 address; required, written by `fort up` (design/11).
    pub docker0_ip: String,
    /// Middleware registration name; must equal `interceptor.middleware_name`.
    pub middleware_name: String,
    /// Landlock policy (D17).
    pub landlock_compatibility: Landlock,
}

impl Default for OpenShellConfig {
    fn default() -> Self {
        Self {
            endpoint: "https://127.0.0.1:17670".into(),
            tls_server_name: "localhost".into(),
            ca_cert: "/etc/openshell/tls/ca.pem".into(),
            client_cert: "${keys_dir}/openshell-operator.pem".into(),
            client_key: "${keys_dir}/openshell-operator.key".into(),
            connect_timeout: D::from_secs(5),
            rpc_timeout: D::from_secs(10),
            create_timeout: D::from_secs(30),
            retry_max_attempts: 5,
            retry_initial_backoff: D::from_millis(200),
            retry_max_backoff: D::from_secs(5),
            keepalive_interval: D::from_secs(20),
            keepalive_timeout: D::from_secs(10),
            watch_reconnect_max_backoff: D::from_secs(30),
            expected_gateway_version: "0.1.9".into(),
            allow_version_mismatch: false,
            require_extensions: vec!["fort".into(), "fort-audit".into(), "fort-mcp".into()],
            relay_host: "host.openshell.internal".into(),
            relay_port: 7450,
            docker0_ip: String::new(),
            middleware_name: "fort-mcp".into(),
            landlock_compatibility: Landlock::HardRequirement,
        }
    }
}

impl OpenShellConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        c.require(
            self.endpoint
                .strip_prefix("https://")
                .is_some_and(|rest| !rest.is_empty() && !rest.starts_with(['/', ':'])),
            "openshell.endpoint",
            "must be an https:// URL",
        );
        c.non_empty("openshell.tls_server_name", &self.tls_server_name);
        c.absolute("openshell.ca_cert", &self.ca_cert);
        c.absolute("openshell.client_cert", &self.client_cert);
        c.absolute("openshell.client_key", &self.client_key);
        for (key, v) in [
            ("connect_timeout", self.connect_timeout),
            ("rpc_timeout", self.rpc_timeout),
            ("create_timeout", self.create_timeout),
            ("keepalive_interval", self.keepalive_interval),
            ("keepalive_timeout", self.keepalive_timeout),
            (
                "watch_reconnect_max_backoff",
                self.watch_reconnect_max_backoff,
            ),
        ] {
            c.positive(&format!("openshell.{key}"), v);
        }
        c.range(
            "openshell.retry_max_attempts",
            self.retry_max_attempts,
            1,
            10,
        );
        c.require(
            self.retry_initial_backoff <= self.retry_max_backoff,
            "openshell.retry_initial_backoff",
            "must not exceed openshell.retry_max_backoff",
        );
        c.non_empty(
            "openshell.expected_gateway_version",
            &self.expected_gateway_version,
        );
        c.non_empty("openshell.relay_host", &self.relay_host);
        c.require(
            self.relay_port != 0,
            "openshell.relay_port",
            "must not be 0",
        );
        match self.docker0_ip.parse::<std::net::Ipv4Addr>() {
            Ok(ip) => c.require(
                !ip.is_unspecified()
                    && !ip.is_loopback()
                    && !ip.is_multicast()
                    && !ip.is_broadcast(),
                "openshell.docker0_ip",
                "must be the docker0 bridge address",
            ),
            Err(_) => c.fail(
                "openshell.docker0_ip",
                "required: the docker0 IPv4 address (written by `fort up`)",
            ),
        }
        c.non_empty("openshell.middleware_name", &self.middleware_name);
    }
}

/// `reconciler.drift_action` (D16).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum DriftAction {
    /// Re-apply the desired state.
    Correct,
    /// Stop the drifted agent.
    Stop,
}

/// `[reconciler]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ReconcilerConfig {
    /// Worker tasks, 1..=32.
    pub workers: u32,
    /// Full resync cadence, 5s..=10m.
    pub resync_interval: D,
    /// Drift check cadence, 10s..=1h.
    pub drift_interval: D,
    /// What to do on drift (D16).
    pub drift_action: DriftAction,
    /// Crash-loop limit, 1..=1000.
    pub crash_loop_limit: u32,
    /// Recreates per window, 1..=100.
    pub recreate_limit: u32,
    /// The recreate window.
    pub recreate_window: D,
    /// First backoff.
    pub backoff_initial: D,
    /// Largest backoff.
    pub backoff_max: D,
    /// Backoff jitter fraction, 0.0..=0.5.
    pub backoff_jitter: f64,
    /// Create → Ready + Loaded.
    pub ready_timeout: D,
    /// Tool server readiness.
    pub tool_ready_timeout: D,
    /// Waiting for a delete to finish.
    pub delete_wait_timeout: D,
    /// Resume window for an interrupted operation; below OpenShell's 24 h replay window.
    pub op_resume_window: D,
    /// How long an absent create the runtime answered with an unknown outcome stays open before
    /// it is given up and redeployed under a new op (SPA-620, coordinator decisions on #412).
    /// Internal: never read from nor rendered into `fortd.toml`, not in the schema; always the
    /// 60 s default unless code sets it (a test does).
    #[serde(skip)]
    #[schemars(skip)]
    pub uncertain_settle_window: D,
    /// Provider cache lifetime.
    pub provider_cache_ttl: D,
}

impl Default for ReconcilerConfig {
    fn default() -> Self {
        Self {
            workers: 4,
            resync_interval: D::from_secs(30),
            drift_interval: D::from_secs(60),
            drift_action: DriftAction::Correct,
            crash_loop_limit: 10,
            recreate_limit: 5,
            recreate_window: D::from_hours(1),
            backoff_initial: D::from_secs(5),
            backoff_max: D::from_mins(5),
            backoff_jitter: 0.2,
            ready_timeout: D::from_mins(5),
            tool_ready_timeout: D::from_mins(2),
            delete_wait_timeout: D::from_mins(2),
            op_resume_window: D::from_hours(23),
            uncertain_settle_window: D::from_mins(1),
            provider_cache_ttl: D::from_secs(30),
        }
    }
}

impl ReconcilerConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        self.validate_timeouts(c);
        c.range("reconciler.workers", self.workers, 1, 32);
        c.dur(
            "reconciler.uncertain_settle_window",
            self.uncertain_settle_window,
            D::from_secs(1),
            D::from_mins(10),
        );
        c.dur(
            "reconciler.resync_interval",
            self.resync_interval,
            D::from_secs(5),
            D::from_mins(10),
        );
        c.dur(
            "reconciler.drift_interval",
            self.drift_interval,
            D::from_secs(10),
            D::from_hours(1),
        );
        c.range(
            "reconciler.crash_loop_limit",
            self.crash_loop_limit,
            1,
            1000,
        );
        c.range("reconciler.recreate_limit", self.recreate_limit, 1, 100);
        c.require(
            self.backoff_initial <= self.backoff_max,
            "reconciler.backoff_initial",
            "must not exceed reconciler.backoff_max",
        );
        c.finite("reconciler.backoff_jitter", self.backoff_jitter, 0.0, 0.5);
        c.require(
            self.op_resume_window < D::from_hours(24),
            "reconciler.op_resume_window",
            "must stay below OpenShell's 24 h request_id replay window",
        );
    }

    /// Windows, backoffs and waits: zero is never meant.
    fn validate_timeouts(&self, c: &mut Checker) {
        for (key, v) in [
            ("recreate_window", self.recreate_window),
            ("backoff_initial", self.backoff_initial),
            ("ready_timeout", self.ready_timeout),
            ("tool_ready_timeout", self.tool_ready_timeout),
            ("delete_wait_timeout", self.delete_wait_timeout),
            ("provider_cache_ttl", self.provider_cache_ttl),
        ] {
            c.positive(&format!("reconciler.{key}"), v);
        }
    }
}
