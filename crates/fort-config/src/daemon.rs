//! Sections owned by design/06 §5: `[daemon]`, `[log]`, `[store]`, `[api]`, `[metrics]`
//! (`[openshell]` and `[reconciler]` are in [`crate::openshell`]). `[store]` also carries the
//! keys of design/15 §5 whose names do not conflict with design/06 (R37).

use std::net::SocketAddr;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;
use crate::duration::ConfigDuration as D;

/// `[daemon]`: directories, threads and shutdown timing.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonSection {
    /// State directory; must exist, owner `fort`, mode 0750.
    pub data_dir: PathBuf,
    /// systemd `RuntimeDirectory`, mode 0751 (design/11 §3.3).
    pub run_dir: PathBuf,
    /// Key directory, mode 0700; files 0600 (SEC-001).
    pub keys_dir: PathBuf,
    /// TLS leaf directory.
    pub tls_dir: PathBuf,
    /// Tokio worker threads; 0 = min(available parallelism, 8); else 1..=64.
    pub worker_threads: u32,
    /// Orderly shutdown budget, 5s..=60s; systemd's `TimeoutStopSec` is this + 5 s (OPS-003).
    pub shutdown_timeout: D,
    /// How long the API drains on shutdown, 0s..=30s.
    pub api_drain_timeout: D,
    /// Tolerated clock skew, 1s..=1h.
    pub clock_skew_tolerance: D,
}

impl Default for DaemonSection {
    fn default() -> Self {
        Self {
            data_dir: "/var/lib/fort".into(),
            run_dir: "/run/fort".into(),
            keys_dir: "/var/lib/fort/keys".into(),
            tls_dir: "/var/lib/fort/tls".into(),
            worker_threads: 0,
            shutdown_timeout: D::from_secs(25),
            api_drain_timeout: D::from_secs(5),
            clock_skew_tolerance: D::from_secs(60),
        }
    }
}

impl DaemonSection {
    pub(crate) fn validate(&self, c: &mut Checker) {
        c.absolute("daemon.data_dir", &self.data_dir);
        c.absolute("daemon.run_dir", &self.run_dir);
        c.absolute("daemon.keys_dir", &self.keys_dir);
        c.absolute("daemon.tls_dir", &self.tls_dir);
        if self.worker_threads != 0 {
            c.range("daemon.worker_threads", self.worker_threads, 1, 64);
        }
        c.dur(
            "daemon.shutdown_timeout",
            self.shutdown_timeout,
            D::from_secs(5),
            D::from_secs(60),
        );
        c.dur(
            "daemon.api_drain_timeout",
            self.api_drain_timeout,
            D::from_secs(0),
            D::from_secs(30),
        );
        c.dur(
            "daemon.clock_skew_tolerance",
            self.clock_skew_tolerance,
            D::from_secs(1),
            D::from_hours(1),
        );
    }
}

/// `[log]` level.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    /// Errors only.
    Error,
    /// Warnings and errors.
    Warn,
    /// The default.
    Info,
    /// Debugging detail.
    Debug,
    /// Everything.
    Trace,
}

/// `[log]` format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One JSON object per line (journald).
    Json,
    /// Human-readable, for development.
    Text,
}

/// `[log]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    /// Minimum level.
    pub level: LogLevel,
    /// Output format.
    pub format: LogFormat,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: LogLevel::Info,
            format: LogFormat::Json,
        }
    }
}

/// `store.synchronous`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Synchronous {
    /// `synchronous = FULL`: fsync on every commit (the default).
    Full,
    /// `synchronous = NORMAL`.
    Normal,
}

/// `store.backend` (design/15 §5): `postgres` is reserved and refused in v0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum StoreBackend {
    /// SQLite (`state.db`, `ledger.db`).
    Sqlite,
    /// Reserved; refused in v0.
    Postgres,
}

/// `[store]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct StoreConfig {
    /// Storage backend (design/15 §5).
    pub backend: StoreBackend,
    /// `state.db` path.
    pub state_db: PathBuf,
    /// `ledger.db` path; must equal `ledger.path` (design/04 §5 names the same file).
    pub ledger_db: PathBuf,
    /// SQLite busy timeout, 100ms..=60s.
    pub busy_timeout: D,
    /// Reader connections, 1..=64 (the writer pool is always one connection).
    pub read_pool_size: u32,
    /// SQLite `synchronous`.
    pub synchronous: Synchronous,
    /// Migration backups directory.
    pub backups_dir: PathBuf,
    /// Backups kept per database, 1..=100 (OPS-004, OPS-009).
    pub backups_keep: u32,
    /// `[store.maintenance]` (design/15 §5).
    pub maintenance: StoreMaintenance,
    /// `[store.retention]` (design/15 §5).
    pub retention: StoreRetention,
}

impl Default for StoreConfig {
    fn default() -> Self {
        Self {
            backend: StoreBackend::Sqlite,
            state_db: "${data_dir}/state.db".into(),
            ledger_db: "${data_dir}/ledger.db".into(),
            busy_timeout: D::from_secs(5),
            read_pool_size: 8,
            synchronous: Synchronous::Full,
            backups_dir: "${data_dir}/backups".into(),
            backups_keep: 5,
            maintenance: StoreMaintenance::default(),
            retention: StoreRetention::default(),
        }
    }
}

/// `[store.maintenance]` (design/15 §5).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct StoreMaintenance {
    /// `PRAGMA optimize` cadence, 600..=604800 s.
    pub optimize_every_secs: u32,
    /// Vacuum check cadence, 3600..=604800 s.
    pub vacuum_every_secs: u32,
    /// Free-list ratio that triggers a vacuum, 0.01..=0.9.
    pub vacuum_freelist_ratio: f64,
}

impl Default for StoreMaintenance {
    fn default() -> Self {
        Self {
            optimize_every_secs: 21_600,
            vacuum_every_secs: 86_400,
            vacuum_freelist_ratio: 0.10,
        }
    }
}

/// `[store.retention]` (design/15 §5).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct StoreRetention {
    /// Days of runtime operations kept, 1..=3650.
    pub runtime_ops_days: u32,
    /// Days of step-up challenges kept, 1..=3650.
    pub challenges_days: u32,
    /// Days of decided approvals kept; 0 keeps them, else 30..=36500.
    pub approvals_days: u32,
}

impl Default for StoreRetention {
    fn default() -> Self {
        Self {
            runtime_ops_days: 30,
            challenges_days: 30,
            approvals_days: 0,
        }
    }
}

impl StoreConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        c.require(
            self.backend == StoreBackend::Sqlite,
            "store.backend",
            "postgres is not yet supported",
        );
        c.absolute("store.state_db", &self.state_db);
        c.absolute("store.ledger_db", &self.ledger_db);
        c.absolute("store.backups_dir", &self.backups_dir);
        c.dur(
            "store.busy_timeout",
            self.busy_timeout,
            D::from_millis(100),
            D::from_secs(60),
        );
        c.range("store.read_pool_size", self.read_pool_size, 1, 64);
        c.range("store.backups_keep", self.backups_keep, 1, 100);
        let m = &self.maintenance;
        c.range(
            "store.maintenance.optimize_every_secs",
            m.optimize_every_secs,
            600,
            604_800,
        );
        c.range(
            "store.maintenance.vacuum_every_secs",
            m.vacuum_every_secs,
            3600,
            604_800,
        );
        c.finite(
            "store.maintenance.vacuum_freelist_ratio",
            m.vacuum_freelist_ratio,
            0.01,
            0.9,
        );
        let r = &self.retention;
        c.range(
            "store.retention.runtime_ops_days",
            r.runtime_ops_days,
            1,
            3650,
        );
        c.range(
            "store.retention.challenges_days",
            r.challenges_days,
            1,
            3650,
        );
        if r.approvals_days != 0 {
            c.range(
                "store.retention.approvals_days",
                r.approvals_days,
                30,
                36_500,
            );
        }
    }
}

/// `[api]`: the gRPC API on `:7443` and the admin socket.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ApiConfig {
    /// Listen address; never `0.0.0.0` (ARC-007). `fort up --api-addr` sets the VPC IP.
    pub listen: SocketAddr,
    /// Break-glass socket, mode 0660 `fort:fort` (AUTH-004).
    pub admin_socket: PathBuf,
    /// API TLS certificate (design/11 §3.5, R37).
    pub tls_cert: PathBuf,
    /// API TLS key.
    pub tls_key: PathBuf,
    /// The Fort CA certificate, served after the leaf so the CLI can pin it (AUTH-003); root
    /// 0644, checked at start-up (SEC-005).
    pub ca_cert: PathBuf,
    /// Largest request (API-009).
    pub max_request_bytes: u64,
    /// Largest policy bundle (API-009), at most 64 MiB.
    pub max_bundle_bytes: u64,
    /// Unary handler deadline.
    pub request_timeout: D,
    /// HTTP/2 streams per connection.
    pub max_concurrent_streams: u32,
    /// Watch heartbeat, 1s..=60s.
    pub watch_heartbeat: D,
    /// Watch buffer, 16..=65536.
    pub watch_buffer: u32,
    /// `access_denied` ledger entries per principal per minute, then summarised.
    pub access_denied_ledger_per_minute: u32,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 7443)),
            admin_socket: "${run_dir}/admin.sock".into(),
            tls_cert: "${tls_dir}/api.pem".into(),
            tls_key: "${tls_dir}/api.key".into(),
            ca_cert: crate::keys::CA_CERT.into(),
            max_request_bytes: 4_194_304,
            max_bundle_bytes: 16_777_216,
            request_timeout: D::from_secs(30),
            max_concurrent_streams: 256,
            watch_heartbeat: D::from_secs(15),
            watch_buffer: 256,
            access_denied_ledger_per_minute: 10,
        }
    }
}

impl ApiConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        c.specified("api.listen", self.listen.ip());
        c.absolute("api.admin_socket", &self.admin_socket);
        c.absolute("api.tls_cert", &self.tls_cert);
        c.absolute("api.tls_key", &self.tls_key);
        c.absolute("api.ca_cert", &self.ca_cert);
        c.positive("api.max_request_bytes", self.max_request_bytes);
        c.range("api.max_bundle_bytes", self.max_bundle_bytes, 1, 64 << 20);
        c.positive("api.request_timeout", self.request_timeout);
        c.positive("api.max_concurrent_streams", self.max_concurrent_streams);
        c.dur(
            "api.watch_heartbeat",
            self.watch_heartbeat,
            D::from_secs(1),
            D::from_secs(60),
        );
        c.range("api.watch_buffer", self.watch_buffer, 16, 65_536);
    }
}

/// `[metrics]`: Prometheus text, unauthenticated, loopback only (R23, ARC-007).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    /// Serve metrics.
    pub enabled: bool,
    /// Listen address; loopback only.
    pub listen: SocketAddr,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            listen: SocketAddr::from(([127, 0, 0, 1], 7449)),
        }
    }
}

impl MetricsConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        c.loopback("metrics.listen", self.listen);
    }
}
