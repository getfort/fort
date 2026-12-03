//! Rendering of `/etc/openshell/gateway.toml` and the gateway env file from Fort's install
//! inputs (design/11 §3.8). Pure; compiled with the `render` feature for `fort up` and
//! `fort doctor` (config-drift hashes, OPS-007). [`check_forced`] re-reads a rendered file and
//! names every SEC-008 value that differs.

use std::fmt;
use std::net::Ipv4Addr;

use fort_core::policy_ir::ImageRef;
use zeroize::Zeroizing;

pub mod bindings;
mod check;
mod env;
mod gateway;
pub mod gateway_messages;

pub use check::check_forced;

/// Everything the renderer fills in (`<…>` values of design/11 §3.8.1). Every path in the file
/// is design/11 §3.3's (R37), so none is an input. No `Default`: every value is set explicitly.
#[derive(Debug)]
pub struct GatewayInputs {
    /// docker0's IPv4 address: `host_gateway_ip`, which rebinds `host.openshell.internal`.
    pub docker0_ip: Ipv4Addr,
    /// The manifest's `openshell.images.supervisor`.
    pub supervisor_image: ImageRef,
    /// The manifest's `openshell.images.sandbox_runtime`.
    pub sandbox_runtime_image: ImageRef,
    /// The manifest's `openshell.images.default_image`.
    pub default_image: ImageRef,
    /// `[gate].max_payload_bytes`, which the middleware registration must equal (design/02 §2.2).
    pub max_payload_bytes: u64,
    /// The OTLP bearer from `/var/lib/fort/keys/otlp.token`.
    pub otlp_token: OtlpToken,
}

/// The OTLP collector's bearer token. Zeroised on drop, never printed, never cloned.
pub struct OtlpToken(Zeroizing<String>);

impl OtlpToken {
    /// A token of the unreserved URL characters only (`A-Z a-z 0-9 . _ ~ -`), so it needs no
    /// percent-encoding and cannot break the env file; anything else is [`RenderError::Invalid`].
    pub fn new(token: Zeroizing<String>) -> Result<Self, RenderError> {
        let unreserved = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '~' | '-');
        if token.is_empty() || !token.chars().all(unreserved) {
            return Err(RenderError::Invalid {
                key: "OTEL_EXPORTER_OTLP_LOGS_HEADERS",
                reason: "the token must be non-empty unreserved URL characters".into(),
            });
        }
        Ok(Self(token))
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OtlpToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// The inputs cannot be rendered.
#[derive(thiserror::Error, Debug, Clone, PartialEq, Eq)]
pub enum RenderError {
    /// An input is invalid for the gateway's schema.
    #[error("invalid gateway input {key}: {reason}")]
    Invalid {
        /// The `gateway.toml` key.
        key: &'static str,
        /// Why, without the value (inputs include key and token paths, SEC-002).
        reason: String,
    },
    /// Not implemented yet.
    #[error("not implemented: {what}")]
    NotImplemented {
        /// The file.
        what: &'static str,
    },
}

/// The complete `gateway.toml` (schema version 2, design/11 §3.8.1).
pub fn gateway_toml(inputs: &GatewayInputs) -> Result<String, RenderError> {
    gateway::render(inputs)
}

/// The gateway env file (sets `OPENSHELL_TELEMETRY_ENABLED=false`, extension-points §10).
pub fn gateway_env(inputs: &GatewayInputs) -> Result<String, RenderError> {
    Ok(env::render(inputs))
}

#[cfg(test)]
mod check_tests;
#[cfg(test)]
mod tests;
