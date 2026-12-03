//! `[providers]`, owned by design/08 §5.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;

/// Where the gateway's provider-profile catalogue comes from; must match gateway.toml
/// (checked at start through `GetGatewayInfo`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum CatalogSource {
    /// Served by Fort's interceptor (R20).
    Interceptor,
    /// Imported with `ImportProviderProfiles`.
    Import,
}

/// The refresh wait below which fortd warns (SPA-625): OpenShell (v0.1.5 and v0.1.9 alike)
/// refreshes a credential only on its refresh worker's fixed 60 s sweep, with no call that refreshes at once, so a
/// shorter wait misses the sweep whenever it is far off. 65 s is the sweep plus a margin.
pub const REFRESH_SWEEP_FLOOR_SECS: u32 = 65;

/// `[providers]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ProvidersConfig {
    /// Catalogue source.
    pub catalog_source: CatalogSource,
    /// Registration wait, 5..=300 s.
    pub register_timeout_secs: u32,
    /// Refresh readiness wait, 5..=300 s (default 90). OpenShell refreshes a credential
    /// only on its refresh worker's 60 s sweep, so under 65 s a registration or a refresh
    /// rotation can time out and be undone; fortd warns at start-up (SPA-625). From 120 s up the
    /// CLI's default deadline (`--timeout` + 3 min) can end first: use a larger `--timeout`.
    pub refresh_ready_timeout_secs: u32,
    /// Rotation wait, 0..=3600 s (OpenShell's maximum).
    pub rotation_wait_secs: u32,
    /// Status poll cadence, 10..=3600 s.
    pub status_poll_secs: u32,
    /// Largest provider secret, 1 KiB..=1 MiB.
    pub max_secret_bytes: u32,
    /// Accept static AWS access keys.
    pub allow_static_aws_keys: bool,
    /// Accept plain-HTTP provider endpoints.
    pub allow_insecure_http: bool,
    /// Extra Azure DNS suffixes (≥ 2 labels, no wildcard).
    pub extra_azure_suffixes: Vec<String>,
}

impl Default for ProvidersConfig {
    fn default() -> Self {
        Self {
            catalog_source: CatalogSource::Interceptor,
            register_timeout_secs: 30,
            refresh_ready_timeout_secs: 90,
            rotation_wait_secs: 60,
            status_poll_secs: 60,
            max_secret_bytes: 65_536,
            allow_static_aws_keys: true,
            allow_insecure_http: false,
            extra_azure_suffixes: Vec::new(),
        }
    }
}

fn dns_suffix_ok(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    labels.len() >= 2
        && labels.iter().all(|l| {
            (1..=63).contains(&l.len())
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

impl ProvidersConfig {
    pub(crate) fn validate(&self, c: &mut Checker) {
        let p = "providers.";
        c.range(
            &format!("{p}register_timeout_secs"),
            self.register_timeout_secs,
            5,
            300,
        );
        let refresh = self.refresh_ready_timeout_secs;
        c.range(&format!("{p}refresh_ready_timeout_secs"), refresh, 5, 300);
        c.at_most(
            &format!("{p}rotation_wait_secs"),
            self.rotation_wait_secs,
            3600,
        );
        c.range(
            &format!("{p}status_poll_secs"),
            self.status_poll_secs,
            10,
            3600,
        );
        c.range(
            &format!("{p}max_secret_bytes"),
            self.max_secret_bytes,
            1024,
            1_048_576,
        );
        for s in &self.extra_azure_suffixes {
            c.require(
                dns_suffix_ok(s),
                "providers.extra_azure_suffixes",
                format!("`{s}` must be a DNS suffix with at least two labels and no wildcard"),
            );
        }
    }
}

#[cfg(test)]
#[path = "providers_tests.rs"]
mod tests;
