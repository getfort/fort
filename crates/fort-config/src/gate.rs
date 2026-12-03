//! Sections owned by design/02 §9: `[gate]` (with `[gate.jwt]`, `[gate.limits]`, `[gate.grpc]`)
//! and `[attest]`. The gate's runtime `fort_warden_gate::GateConfig` is filled from these by
//! fortd. `relay.advertised_host`/`relay.port` of design/02 §9 are design/10's section; the gate
//! reads `openshell.relay_host`/`openshell.relay_port` (R37: the owner names the keys).

use std::net::SocketAddr;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;
use crate::duration::ConfigDuration as D;

/// `[gate]`: the supervisor-middleware gRPC listener (`:7444`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GateConfig {
    /// Listen address; loopback only (ARC-007).
    pub listen: SocketAddr,
    /// Gate TLS leaf (design/11 §3.5, R37).
    pub tls_cert_path: PathBuf,
    /// Its key (0600, SEC-001).
    pub tls_key_path: PathBuf,
    /// Middleware registration name: `^[A-Za-z0-9._/-]{1,128}$`, not `openshell/…`.
    pub registration_name: String,
    /// Largest request, 1..=4194304; equals gateway.toml `max_payload_bytes` (doctor).
    pub max_payload_bytes: u64,
    /// Decision deadline, 50ms..=450ms; `store_timeout` plus 10ms must stay below it.
    pub deadline: D,
    /// The store request of a hot-path write (an approval open, a grant consume), 10ms..=350ms;
    /// for an open it starts once the agent's open lock is held.
    pub store_timeout: D,
    /// All signals together, 1ms..=100ms.
    pub signal_budget: D,
    /// Concurrent decisions per sandbox, 1..=96.
    pub max_inflight_per_sandbox: u32,
    /// Concurrent decisions overall, ≥ per sandbox.
    pub max_inflight_total: u32,
    /// Drain on shutdown, 0..=30s.
    pub drain_timeout: D,
    /// `[gate.grpc]`.
    pub grpc: GateGrpc,
    /// `[gate.jwt]`: extension-JWT verification (ENF-002, ENF-014).
    pub jwt: GateJwt,
    /// `[gate.limits]`: strict JSON parser limits.
    pub limits: GateLimits,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 7444)),
            tls_cert_path: "${tls_dir}/mcp-gate.pem".into(),
            tls_key_path: "${tls_dir}/mcp-gate.key".into(),
            registration_name: "fort-mcp".into(),
            max_payload_bytes: 1_048_576,
            deadline: D::from_millis(400),
            store_timeout: D::from_millis(250),
            signal_budget: D::from_millis(50),
            max_inflight_per_sandbox: 32,
            max_inflight_total: 1024,
            drain_timeout: D::from_secs(5),
            grpc: GateGrpc::default(),
            jwt: GateJwt::default(),
            limits: GateLimits::default(),
        }
    }
}

/// `[gate.grpc]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GateGrpc {
    /// HTTP/2 streams per connection, 16..=4096.
    pub max_concurrent_streams: u32,
}

impl Default for GateGrpc {
    fn default() -> Self {
        Self {
            max_concurrent_streams: 256,
        }
    }
}

/// `[gate.jwt]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GateJwt {
    /// Every request carries a valid extension JWT. `false` is accepted only with `FORT_DEV=1`
    /// (ENF-002).
    pub required: bool,
    /// Expected `iss`: `openshell-gateway:<interceptor.gateway_id>`.
    pub issuer: String,
    /// Expected `aud`.
    pub audience: String,
    /// Gateway extension-JWT public key, SPKI Ed25519, root 0644 (R37).
    pub public_key_path: PathBuf,
    /// The key id file (one line).
    pub kid_path: PathBuf,
    /// Clock leeway, 0..=120s.
    pub leeway: D,
    /// Old-key overlap on rotation, ≥ 1h.
    pub rotation_overlap: D,
    /// Gateway JWKS cross-check cadence, 1m..=24h.
    pub jwks_check_interval: D,
    /// One JWKS fetch (connect, TLS, request and body together), 1000..=60000 ms (SPA-339).
    pub jwks_check_timeout_ms: u32,
}

impl Default for GateJwt {
    fn default() -> Self {
        Self {
            required: true,
            issuer: "openshell-gateway:fort".into(),
            audience: "urn:openshell:extension:middleware:fort-mcp".into(),
            public_key_path: "/etc/openshell/jwt/public.pem".into(),
            kid_path: "/etc/openshell/jwt/kid".into(),
            leeway: D::from_secs(30),
            rotation_overlap: D::from_hours(1),
            jwks_check_interval: D::from_mins(10),
            jwks_check_timeout_ms: 10_000,
        }
    }
}

/// `[gate.limits]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct GateLimits {
    /// Largest body, ≤ `gate.max_payload_bytes`.
    pub max_body_bytes: u64,
    /// JSON nesting depth, 8..=128.
    pub max_depth: u16,
    /// Members across the document, ≥ 1000.
    pub max_members: u64,
    /// Largest string, ≤ `max_body_bytes`.
    pub max_string_bytes: u64,
}

impl Default for GateLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: 1_048_576,
            max_depth: 64,
            max_members: 100_000,
            max_string_bytes: 1_048_576,
        }
    }
}

fn registration_name_ok(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
        && !s.starts_with("openshell/")
}

impl GateConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        self.validate_limits(c);
        c.loopback("gate.listen", self.listen);
        c.absolute("gate.tls_cert_path", &self.tls_cert_path);
        c.absolute("gate.tls_key_path", &self.tls_key_path);
        c.require(
            registration_name_ok(&self.registration_name),
            "gate.registration_name",
            "must match ^[A-Za-z0-9._/-]{1,128}$ and not start with openshell/",
        );
        c.range(
            "gate.max_payload_bytes",
            self.max_payload_bytes,
            1,
            4_194_304,
        );
        c.dur(
            "gate.deadline",
            self.deadline,
            D::from_millis(50),
            D::from_millis(450),
        );
        c.dur(
            "gate.store_timeout",
            self.store_timeout,
            D::from_millis(10),
            D::from_millis(350),
        );
        c.require(
            self.store_timeout.get() + std::time::Duration::from_millis(10) < self.deadline.get(),
            "gate.store_timeout",
            "must be at least 10ms below gate.deadline, or the store request can outlast the decision",
        );
        c.dur(
            "gate.signal_budget",
            self.signal_budget,
            D::from_millis(1),
            D::from_millis(100),
        );
    }

    fn validate_limits(&self, c: &mut Checker) {
        c.range(
            "gate.max_inflight_per_sandbox",
            self.max_inflight_per_sandbox,
            1,
            96,
        );
        c.at_least(
            "gate.max_inflight_total",
            self.max_inflight_total,
            self.max_inflight_per_sandbox,
        );
        c.dur(
            "gate.drain_timeout",
            self.drain_timeout,
            D::from_secs(0),
            D::from_secs(30),
        );
        c.range(
            "gate.grpc.max_concurrent_streams",
            self.grpc.max_concurrent_streams,
            16,
            4096,
        );
        self.validate_jwt(c);
        let l = &self.limits;
        c.at_most(
            "gate.limits.max_body_bytes",
            l.max_body_bytes,
            self.max_payload_bytes,
        );
        c.range("gate.limits.max_depth", l.max_depth, 8, 128);
        c.at_least("gate.limits.max_members", l.max_members, 1000);
        c.at_most(
            "gate.limits.max_string_bytes",
            l.max_string_bytes,
            l.max_body_bytes,
        );
    }

    fn validate_jwt(&self, c: &mut Checker) {
        let j = &self.jwt;
        // The JWT requirement is relaxed only for development (ENF-002).
        c.require(
            j.required || c.ctx.dev,
            "gate.jwt.required",
            "false is accepted only with FORT_DEV=1 (ENF-002)",
        );
        c.non_empty("gate.jwt.issuer", &j.issuer);
        c.non_empty("gate.jwt.audience", &j.audience);
        c.absolute("gate.jwt.public_key_path", &j.public_key_path);
        c.absolute("gate.jwt.kid_path", &j.kid_path);
        c.dur(
            "gate.jwt.leeway",
            j.leeway,
            D::from_secs(0),
            D::from_secs(120),
        );
        c.at_least(
            "gate.jwt.rotation_overlap",
            j.rotation_overlap,
            D::from_hours(1),
        );
        c.dur(
            "gate.jwt.jwks_check_interval",
            j.jwks_check_interval,
            D::from_mins(1),
            D::from_hours(24),
        );
        c.range(
            "gate.jwt.jwks_check_timeout_ms",
            j.jwks_check_timeout_ms,
            1_000,
            60_000,
        );
    }
}

/// `[attest]`: relay attestation (design/02 §7; design/10 reads the freshness keys, R49).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AttestConfig {
    /// HMAC key: 32 bytes, 0600.
    pub key_path: PathBuf,
    /// Oldest accepted attestation, 1s..=5m.
    pub max_skew_past: D,
    /// Furthest-future accepted attestation, 0s..=5m.
    pub max_skew_future: D,
    /// Single-use decision ids remembered, ≥ 10000.
    pub replay_cache_capacity: u64,
    /// The relay's clock marks, kept across restarts so a used decision id is never accepted
    /// again after a restart or a clock step (design/10 §3.7, TLH-006); 0600.
    pub high_water_file: PathBuf,
}

impl Default for AttestConfig {
    fn default() -> Self {
        Self {
            key_path: "${keys_dir}/attest.key".into(),
            max_skew_past: D::from_secs(30),
            max_skew_future: D::from_secs(5),
            replay_cache_capacity: 100_000,
            high_water_file: "${data_dir}/relay-high-water".into(),
        }
    }
}

impl AttestConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        c.absolute("attest.key_path", &self.key_path);
        c.absolute("attest.high_water_file", &self.high_water_file);
        // A bounded window keeps decision ids inside the replay cache (owner, 2026-10-28).
        let (zero, five_min) = (D::from_secs(0), D::from_mins(5));
        c.dur(
            "attest.max_skew_past",
            self.max_skew_past,
            D::from_secs(1),
            five_min,
        );
        c.dur(
            "attest.max_skew_future",
            self.max_skew_future,
            zero,
            five_min,
        );
        c.at_least(
            "attest.replay_cache_capacity",
            self.replay_cache_capacity,
            10_000,
        );
    }
}
