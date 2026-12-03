//! `[a2a]`, owned by design/13 §4. Post-v0: `enabled = true` is refused in v0; the keys are
//! validated only when enabled.

use std::net::SocketAddr;
use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;
use crate::duration::ConfigDuration as D;

/// `[a2a]`: agent-to-agent calls (post-v0; read only when enabled).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct A2aConfig {
    /// Enable the feature; refused in v0 ("not yet supported").
    pub enabled: bool,
    /// The gateway's service-routing address; required when enabled, loopback only.
    pub gateway_service_addr: Option<SocketAddr>,
    /// One of the gateway's service-routing base domains.
    pub base_domain: String,
    /// `^[a-z0-9-]{1,32}$`, no `--`.
    pub service_name: String,
    /// Per-callee bearer key (reserved, not created in v0).
    pub key_path: PathBuf,
    /// Call depth, 1..=4.
    pub max_depth: u8,
    /// In-flight calls, 1..=256.
    pub max_total_inflight: u32,
    /// Calls per agent per minute, 1..=6000.
    pub max_calls_per_minute: u32,
    /// Connect timeout, 1s..=30s.
    pub connect_timeout: D,
    /// Header timeout, 1s..=120s.
    pub header_timeout: D,
    /// SSE idle timeout, 10s..=600s.
    pub sse_idle_timeout: D,
    /// Peer-link cache lifetime.
    pub link_cache_ttl: D,
}

impl Default for A2aConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            gateway_service_addr: None,
            base_domain: "openshell.localhost".into(),
            service_name: "a2a".into(),
            key_path: "${keys_dir}/a2a.key".into(),
            max_depth: 3,
            max_total_inflight: 256,
            max_calls_per_minute: 120,
            connect_timeout: D::from_secs(5),
            header_timeout: D::from_secs(30),
            sse_idle_timeout: D::from_secs(120),
            link_cache_ttl: D::from_mins(5),
        }
    }
}

impl A2aConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        if !self.enabled {
            return;
        }
        // A2A is post-v0 (design/13): the section parses, but turning it on is refused.
        c.fail("a2a.enabled", "not yet supported");
        match self.gateway_service_addr {
            Some(a) => c.loopback("a2a.gateway_service_addr", a),
            None => c.fail("a2a.gateway_service_addr", "required when a2a.enabled"),
        }
        c.non_empty("a2a.base_domain", &self.base_domain);
        let s = &self.service_name;
        c.require(
            (1..=32).contains(&s.len())
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !s.contains("--"),
            "a2a.service_name",
            "must match ^[a-z0-9-]{1,32}$ without --",
        );
        c.absolute("a2a.key_path", &self.key_path);
        c.positive("a2a.link_cache_ttl", self.link_cache_ttl);
        c.range("a2a.max_depth", self.max_depth, 1, 4);
        c.range("a2a.max_total_inflight", self.max_total_inflight, 1, 256);
        c.range(
            "a2a.max_calls_per_minute",
            self.max_calls_per_minute,
            1,
            6000,
        );
        c.dur(
            "a2a.connect_timeout",
            self.connect_timeout,
            D::from_secs(1),
            D::from_secs(30),
        );
        c.dur(
            "a2a.header_timeout",
            self.header_timeout,
            D::from_secs(1),
            D::from_secs(120),
        );
        let idle = "a2a.sse_idle_timeout";
        c.dur(
            idle,
            self.sse_idle_timeout,
            D::from_secs(10),
            D::from_secs(600),
        );
    }
}
