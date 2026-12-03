//! Suite data: architecture §A's listeners (ARC-007), the egress allowlist and the telemetry
//! hosts (ARC-006). Plain data, so the harness's unit tests and the e2e tests read the same.

/// The product's TCP listeners (architecture §A). `<docker0>` is docker0's address at run time.
/// The fresh OIDC-configured install uses the default-enabled loopback console.
pub const EXPECTED_TCP: &[&str] = &[
    "127.0.0.1:7443",
    "127.0.0.1:7444",
    "127.0.0.1:7417",
    "127.0.0.1:7449",
    "127.0.0.1:7451",
    "<docker0>:7450",
    "127.0.0.1:17670",
    "127.0.0.1:17671",
    "127.0.0.1:17672",
];

/// The product's Unix listeners (architecture §A).
pub const EXPECTED_UNIX: &[&str] = &[
    "/run/fort/icp/validate.sock",
    "/run/fort/icp/audit.sock",
    "/run/fort/admin.sock",
];

/// Every port Fort or its gateway may bind: a listener on one with no owning process is a
/// difference.
pub const FORT_PORTS: &[u16] = &[7417, 7443, 7444, 7449, 7450, 7451, 17670, 17671, 17672];

/// The names the DNS stub forwards (`*.` entries cover names under a suffix). Registries and
/// their CDN names for the pinned images, plus the harness's own. Fort's own traffic needs
/// nothing else: the OIDC issuer and the model provider are the harness's fakes.
pub const ALLOW: &str = include_str!("allow.txt");

/// Hosts the product must never contact (OPS-002, ARC-006).
pub const TELEMETRY_HOSTS: &[&str] = &[
    "events.telemetry.data.nvidia.com",
    "telemetry.data.nvidia.com",
];
